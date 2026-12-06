package egressfilter

import (
	"encoding/binary"
	"net/netip"
	"os"
	"testing"

	"github.com/nirmata/runtime/pkg/compiler"

	"github.com/cilium/ebpf"
	"github.com/go-logr/logr"
)

// dnsAnswerPacket builds a BPF_PROG_TEST_RUN input for the ingress snooper: an
// IPv4/UDP datagram from port 53 carrying a one-question response with a single
// A record for addr, its owner a compression pointer back to the question.
func dnsAnswerPacket(t *testing.T, qname string, addr netip.Addr) []byte {
	t.Helper()
	key, err := encodeDomainKey(qname)
	if err != nil {
		t.Fatalf("encoding %q: %v", qname, err)
	}
	end := 0
	for key.Name[end] != 0 {
		end += 1 + int(key.Name[end])
	}

	dns := []byte{0, 1, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0}
	dns = append(dns, key.Name[:end+1]...)
	dns = append(dns, 0, 1, 0, 1)
	a := addr.As4()
	dns = append(dns, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, a[0], a[1], a[2], a[3])

	udpLen := 8 + len(dns)
	udp := []byte{0, 53, 0x30, 0x39, byte(udpLen >> 8), byte(udpLen), 0, 0}
	totLen := 20 + udpLen
	ip := []byte{
		0x45, 0, byte(totLen >> 8), byte(totLen),
		0, 0, 0, 0,
		64, 17, 0, 0,
		10, 96, 0, 10,
		10, 244, 0, 5,
	}
	eth := []byte{0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 1, 0x08, 0x00}
	pkt := append(eth, ip...)
	pkt = append(pkt, udp...)
	return append(pkt, dns...)
}

// The snooper names a destination the pod resolved even when no policy names
// it, but only while the pod is observed, and never in place of a
// policy-named domain that answered for the same address.
func TestDNSSnooperNamesResolvedDestinations(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to load BPF programs")
	}

	tests := []struct {
		name    string
		observe bool
		policy  []string
		answers []string
		want    string
	}{
		{name: "unnamed by policy, observed", observe: true, answers: []string{"Example.ORG"}, want: "example.org"},
		{name: "unnamed by policy, not observed", answers: []string{"example.org"}},
		{name: "policy-named answer wins", observe: true, policy: []string{"api.example.com"},
			answers: []string{"api.example.com", "cdn.example.net"}, want: "api.example.com"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			logger := logr.Discard()
			f, err := New(&logger)
			if err != nil {
				t.Fatalf("loading egressblock objects: %+v", err)
			}
			if len(tc.policy) > 0 {
				if rejected, err := f.AddIps(&compiler.AllowDenyPair{Allow: tc.policy}); err != nil || len(rejected) != 0 {
					t.Fatalf("programming policy domains: err=%v rejected=%v", err, rejected)
				}
			}
			f.SetObserve(tc.observe)

			dst := netip.MustParseAddr("203.0.113.7")
			for _, q := range tc.answers {
				got, err := f.bpfObjs.CgroupDnsIngress.Run(&ebpf.RunOptions{Data: dnsAnswerPacket(t, q, dst)})
				if err != nil {
					t.Fatalf("running the answer for %s: %v", q, err)
				}
				if got != 1 {
					t.Fatalf("snooper verdict for %s = %d, want 1 (pass)", q, got)
				}
			}

			// What the egress program would label the destination with: the
			// policy-named entry first, the resolved one only in its absence.
			a := dst.As4()
			addr := binary.NativeEndian.Uint32(a[:])
			var id uint32
			if err := f.bpfObjs.IpDomain.Lookup(&addr, &id); err != nil {
				_ = f.bpfObjs.IpObservedDomain.Lookup(&addr, &id)
			}
			if got := f.domainNamer()(id); got != tc.want {
				t.Errorf("destination %s named %q (id %#x), want %q", dst, got, id, tc.want)
			}
		})
	}
}
