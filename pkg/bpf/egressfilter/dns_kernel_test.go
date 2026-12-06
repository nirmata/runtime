package egressfilter

import (
	"encoding/binary"
	"net/netip"
	"os"
	"testing"

	"github.com/nirmata/runtime/pkg/compiler"
	"github.com/nirmata/runtime/pkg/runtimeevent"

	"github.com/cilium/ebpf"
	"github.com/go-logr/logr"
)

var (
	testPodAddr      = [4]byte{10, 244, 0, 5}
	testResolverAddr = [4]byte{10, 96, 0, 10}
)

const testQueryPort = 12345

// dnsPacket builds a BPF_PROG_TEST_RUN input carrying one DNS message over
// IPv4/UDP. A query goes from the pod's port to the resolver's 53; a response
// comes back the other way with one A record for addr, its owner a compression
// pointer to the question.
func dnsPacket(t *testing.T, response bool, txid uint16, qname string, addr netip.Addr) []byte {
	t.Helper()
	key, err := encodeDomainKey(qname)
	if err != nil {
		t.Fatalf("encoding %q: %v", qname, err)
	}
	end := 0
	for key.Name[end] != 0 {
		end += 1 + int(key.Name[end])
	}

	dns := binary.BigEndian.AppendUint16(nil, txid)
	if response {
		dns = append(dns, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0)
	} else {
		dns = append(dns, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0)
	}
	dns = append(dns, key.Name[:end+1]...)
	dns = append(dns, 0, 1, 0, 1)
	if response {
		a := addr.As4()
		dns = append(dns, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, a[0], a[1], a[2], a[3])
	}

	src, dst := testPodAddr, testResolverAddr
	sport, dport := uint16(testQueryPort), uint16(53)
	if response {
		src, dst, sport, dport = dst, src, dport, sport
	}
	udpLen := 8 + len(dns)
	udp := binary.BigEndian.AppendUint16(nil, sport)
	udp = binary.BigEndian.AppendUint16(udp, dport)
	udp = binary.BigEndian.AppendUint16(udp, uint16(udpLen))
	udp = append(udp, 0, 0)
	totLen := 20 + udpLen
	ip := []byte{0x45, 0, byte(totLen >> 8), byte(totLen), 0, 0, 0, 0, 64, 17, 0, 0}
	ip = append(ip, src[:]...)
	ip = append(ip, dst[:]...)

	pkt := []byte{0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 1, 0x08, 0x00}
	pkt = append(pkt, ip...)
	pkt = append(pkt, udp...)
	return append(pkt, dns...)
}

func runPacket(t *testing.T, prog *ebpf.Program, pkt []byte) uint32 {
	t.Helper()
	got, err := prog.Run(&ebpf.RunOptions{Data: pkt})
	if err != nil {
		t.Fatalf("running a packet: %v", err)
	}
	return got
}

type dnsExchange struct {
	query    bool // whether the pod sent the question first
	answerID uint16
	qname    string
}

// The snooper names a destination the pod resolved even when no policy names
// it, but only while the pod is observed, only from an answer to a query the
// pod sent, and never in place of a policy-named domain for the same address.
func TestDNSSnooperNamesResolvedDestinations(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to load BPF programs")
	}

	dst := netip.MustParseAddr("203.0.113.7")
	tests := []struct {
		name         string
		observe      bool
		policy       []string
		exchanges    []dnsExchange
		wantDomain   string
		wantObserved string
	}{
		{name: "answer to the pod's query", observe: true,
			exchanges:    []dnsExchange{{query: true, answerID: 1, qname: "Example.ORG"}},
			wantObserved: "example.org"},
		{name: "unsolicited answer", observe: true,
			exchanges: []dnsExchange{{answerID: 1, qname: "example.org"}}},
		{name: "answer with another transaction id", observe: true,
			exchanges: []dnsExchange{{query: true, answerID: 2, qname: "example.org"}}},
		{name: "pod not observed",
			exchanges: []dnsExchange{{query: true, answerID: 1, qname: "example.org"}}},
		{name: "policy-named answer wins", observe: true, policy: []string{"api.example.com"},
			exchanges: []dnsExchange{
				{query: true, answerID: 1, qname: "api.example.com"},
				{query: true, answerID: 1, qname: "cdn.example.net"},
			},
			wantDomain: "api.example.com"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			logger := logr.Discard()
			f, err := New(&logger)
			if err != nil {
				t.Fatalf("loading egressblock objects: %+v", err)
			}
			t.Cleanup(func() { _ = f.bpfObjs.Close() })

			if len(tc.policy) > 0 {
				if rejected, err := f.AddIps(&compiler.AllowDenyPair{Allow: tc.policy}); err != nil || len(rejected) != 0 {
					t.Fatalf("programming policy domains: err=%v rejected=%v", err, rejected)
				}
			}
			f.SetObserve(tc.observe)

			for _, x := range tc.exchanges {
				if x.query {
					if v := runPacket(t, f.bpfObjs.CgroupEgress, dnsPacket(t, false, 1, x.qname, dst)); v != 1 {
						t.Fatalf("egress verdict for the query = %d, want 1 (pass)", v)
					}
				}
				if v := runPacket(t, f.bpfObjs.CgroupDnsIngress, dnsPacket(t, true, x.answerID, x.qname, dst)); v != 1 {
					t.Fatalf("snooper verdict for %s = %d, want 1 (pass)", x.qname, v)
				}
			}

			// What the egress program labels the destination with: the
			// policy-named entry first, the resolved one only in its absence.
			a := dst.As4()
			addr := binary.NativeEndian.Uint32(a[:])
			var id uint32
			if err := f.bpfObjs.IpDomain.Lookup(&addr, &id); err != nil {
				_ = f.bpfObjs.IpObservedDomain.Lookup(&addr, &id)
			}
			got := eventKey(ipEventKernelKey{DomainId: id}, f.domainNamer())
			if got.Domain != tc.wantDomain || got.ObservedDomain != tc.wantObserved {
				t.Errorf("destination named Domain=%q ObservedDomain=%q (id %#x), want %q, %q",
					got.Domain, got.ObservedDomain, id, tc.wantDomain, tc.wantObserved)
			}
		})
	}
}

// The egress program falls back to the resolved name only for the label on
// its observation counter.
func TestEgressObservationCarriesTheResolvedName(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to load BPF programs")
	}

	logger := logr.Discard()
	f, err := New(&logger)
	if err != nil {
		t.Fatalf("loading egressblock objects: %+v", err)
	}
	t.Cleanup(func() { _ = f.bpfObjs.Close() })
	f.SetObserve(true)

	dst := netip.MustParseAddr("203.0.113.7")
	runPacket(t, f.bpfObjs.CgroupEgress, dnsPacket(t, false, 1, "example.org", dst))
	runPacket(t, f.bpfObjs.CgroupDnsIngress, dnsPacket(t, true, 1, "example.org", dst))
	if _, err := f.ReadIPEvents(); err != nil {
		t.Fatalf("draining the query's own observation: %v", err)
	}

	if v := runPacket(t, f.bpfObjs.CgroupEgress, testPacket(dst)); v != 1 {
		t.Fatalf("verdict for %s = %d, want 1 (pass)", dst, v)
	}
	events, err := f.ReadIPEvents()
	if err != nil {
		t.Fatalf("reading observations: %v", err)
	}
	key := IPEventKey{Addr: dst, Decision: runtimeevent.DecisionAllow, ObservedDomain: "example.org"}
	if events[key] != 1 || len(events) != 1 {
		t.Errorf("observations = %v, want exactly %v once", events, key)
	}
}
