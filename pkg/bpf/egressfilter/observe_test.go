package egressfilter

import (
	"errors"
	"net/netip"
	"os"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"unsafe"

	"github.com/nirmata/runtime/pkg/runtimeevent"

	"github.com/go-logr/logr/funcr"
	"github.com/google/go-cmp/cmp"
)

// TestIPEventKernelKeyMirrorsTheCStruct pins the Go key to `struct
// ip_event_key`. cilium/ebpf marshals a key by its Go memory layout, so a
// drifted field order, width or offset is not a compile error: it silently
// reads and writes the wrong bytes.
func TestIPEventKernelKeyMirrorsTheCStruct(t *testing.T) {
	cFields := cStructFields(t, "ip_event_key")
	if diff := cmp.Diff([]string{"family", "daddr[16]", "decision", "domain_id"}, cFields); diff != "" {
		t.Fatalf("_cprog/maps.h struct ip_event_key fields changed (-want +got):\n%s", diff)
	}

	typ := reflect.TypeOf(ipEventKernelKey{})
	if typ.NumField() != len(cFields) {
		t.Fatalf("ipEventKernelKey has %d fields, struct ip_event_key has %d", typ.NumField(), len(cFields))
	}
	wantTypes := []reflect.Type{
		reflect.TypeOf(uint32(0)), reflect.TypeOf([16]byte{}), reflect.TypeOf(uint32(0)), reflect.TypeOf(uint32(0)),
	}
	wantOffsets := []uintptr{0, 4, 20, 24}
	for i, cName := range cFields {
		f := typ.Field(i)
		if want := goFieldName(strings.TrimSuffix(cName, "[16]")); f.Name != want {
			t.Errorf("field %d is %s, want %s (C field %s)", i, f.Name, want, cName)
		}
		if f.Type != wantTypes[i] {
			t.Errorf("field %s is %s, want %s (C field %s)", f.Name, f.Type, wantTypes[i], cName)
		}
		if f.Offset != wantOffsets[i] {
			t.Errorf("field %s is at offset %d, want %d", f.Name, f.Offset, wantOffsets[i])
		}
	}
	if got := unsafe.Sizeof(ipEventKernelKey{}); got != 28 {
		t.Errorf("sizeof(ipEventKernelKey) = %d, want 28 (no padding)", got)
	}
}

// TestIPEventsMapKeySizeMatchesTheGoKey checks the Go key against the key size
// the committed BPF object declares, which is the size the kernel will enforce
// on every lookup. Reading the ELF needs no kernel, so this runs everywhere.
func TestIPEventsMapKeySizeMatchesTheGoKey(t *testing.T) {
	spec, err := loadEgressBlock()
	if err != nil {
		t.Fatalf("loading the committed egress BPF object: %v", err)
	}
	m, ok := spec.Maps["ip_events"]
	if !ok {
		t.Fatal("the committed BPF object declares no ip_events map")
	}
	if want := uint32(unsafe.Sizeof(ipEventKernelKey{})); m.KeySize != want {
		t.Errorf("ip_events KeySize = %d, sizeof(ipEventKernelKey) = %d", m.KeySize, want)
	}
}

// cStructFields returns the field names of a struct in _cprog/maps.h, in
// declaration order.
func cStructFields(t *testing.T, name string) []string {
	t.Helper()
	data, err := os.ReadFile("_cprog/maps.h")
	if err != nil {
		t.Fatalf("reading _cprog/maps.h: %v", err)
	}
	re := regexp.MustCompile(`(?s)struct\s+` + regexp.QuoteMeta(name) + `\s*\{(.*?)\}`)
	m := re.FindSubmatch(data)
	if m == nil {
		t.Fatalf("struct %s not found in _cprog/maps.h", name)
	}

	var fields []string
	for _, decl := range strings.Split(string(m[1]), ";") {
		parts := strings.Fields(decl)
		if len(parts) < 2 {
			continue
		}
		fields = append(fields, strings.TrimSuffix(parts[len(parts)-1], ","))
	}
	return fields
}

func goFieldName(cName string) string {
	var b strings.Builder
	for _, part := range strings.Split(cName, "_") {
		if part == "" {
			continue
		}
		b.WriteString(strings.ToUpper(part[:1]))
		b.WriteString(part[1:])
	}
	return b.String()
}

func TestDomainNamer(t *testing.T) {
	e := newUnloadedFilter()
	id, ok := e.reserveDomainID("api.example.com")
	if !ok {
		t.Fatal("reserveDomainID reported the table full on an empty filter")
	}

	namer := e.domainNamer()
	tests := []struct {
		name string
		id   uint32
		want string
	}{
		{name: "no domain known", id: 0},
		{name: "interned id", id: id, want: "api.example.com"},
		{name: "id the table cannot name", id: id + 1000},
		{name: "resolved id with no kernel table", id: observedDomainIDBit | id},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := namer(tc.id); got != tc.want {
				t.Errorf("namer(%d) = %q, want %q", tc.id, got, tc.want)
			}
		})
	}
}

// An id the intern table cannot name must not turn into a silent gap: the
// observation keeps its address and the miss is logged.
func TestDomainNamer_LogsAnUnnameableID(t *testing.T) {
	var logged []string
	l := funcr.New(func(prefix, args string) { logged = append(logged, args) }, funcr.Options{})
	e := &EgressFilter{logger: &l}

	if got := e.domainNamer()(42); got != "" {
		t.Errorf("namer(42) = %q, want the empty name", got)
	}
	if len(logged) != 1 || !strings.Contains(logged[0], "42") {
		t.Errorf("log lines = %v, want one naming domain id 42", logged)
	}
}

func TestEventKeyCarriesTheResolvedDomain(t *testing.T) {
	e := newUnloadedFilter()
	id, _ := e.reserveDomainID("api.example.com")
	namer := e.domainNamer()

	family, daddr := familyAddr(netip.MustParseAddr("192.0.2.55"))

	tests := []struct {
		name     string
		domainID uint32
		want     IPEventKey
	}{
		{
			name: "no domain known",
			want: IPEventKey{Addr: netip.MustParseAddr("192.0.2.55"), Decision: runtimeevent.DecisionDeny},
		},
		{
			name:     "known domain",
			domainID: id,
			want: IPEventKey{
				Addr:     netip.MustParseAddr("192.0.2.55"),
				Decision: runtimeevent.DecisionDeny,
				Domain:   "api.example.com",
			},
		},
		{
			name:     "unnameable domain id keeps the address",
			domainID: id + 1000,
			want:     IPEventKey{Addr: netip.MustParseAddr("192.0.2.55"), Decision: runtimeevent.DecisionDeny},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			k := ipEventKernelKey{Family: family, Daddr: daddr, Decision: uint32(runtimeevent.DecisionDeny), DomainId: tc.domainID}
			if diff := cmp.Diff(tc.want, eventKey(k, namer), cmp.Comparer(func(a, b netip.Addr) bool { return a == b })); diff != "" {
				t.Errorf("eventKey mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestReadEventsLostReportsDeltaNotTotal(t *testing.T) {
	e := newUnloadedFilter()

	for _, tc := range []struct {
		total uint64
		want  uint64
	}{
		{total: 0, want: 0},
		{total: 7, want: 7},
		{total: 7, want: 0},
		{total: 10, want: 3},
		{total: 2, want: 0}, // counter reset: baseline follows it down
		{total: 5, want: 3},
	} {
		if got := e.lostSince(tc.total); got != tc.want {
			t.Errorf("lostSince(%d) = %d, want %d", tc.total, got, tc.want)
		}
	}
}

func TestReadEventsLostReportsUnloadedObjectsAsAnError(t *testing.T) {
	e := newUnloadedFilter()
	got, err := e.ReadEventsLost()
	if !errors.Is(err, ErrNotLoaded) {
		t.Errorf("err = %v, want ErrNotLoaded", err)
	}
	if got != 0 {
		t.Errorf("lost = %d, want 0", got)
	}
}

// TestEgressStatKeysMatchKernelEnum guards the Go stat key against the
// committed BPF program, which cannot be regenerated on this host.
func TestEgressStatKeysMatchKernelEnum(t *testing.T) {
	data, err := os.ReadFile("_cprog/maps.h")
	if err != nil {
		t.Fatalf("reading _cprog/maps.h: %v", err)
	}
	m := regexp.MustCompile(`(?m)^\s*EGRESS_STAT_COUNT_MAP_FULL\s*=\s*(\d+)\s*,`).FindSubmatch(data)
	if m == nil {
		t.Fatal("EGRESS_STAT_COUNT_MAP_FULL not found in _cprog/maps.h")
	}
	if got, want := string(m[1]), strconv.FormatUint(uint64(egressStatCountMapFull), 10); got != want {
		t.Errorf("EGRESS_STAT_COUNT_MAP_FULL = %s, Go egressStatCountMapFull = %s", got, want)
	}
}

// The kernel tells a resolved name's id from an interned one by this bit alone,
// so the two sides have to agree on it, and interning must never reach it.
func TestObservedDomainIDBitMatchesTheKernelDefine(t *testing.T) {
	data, err := os.ReadFile("_cprog/maps.h")
	if err != nil {
		t.Fatalf("reading _cprog/maps.h: %v", err)
	}
	m := regexp.MustCompile(`(?m)^#define\s+OBSERVED_DOMAIN_ID_BIT\s+0x([0-9a-fA-F]+)\s*$`).FindSubmatch(data)
	if m == nil {
		t.Fatal("#define OBSERVED_DOMAIN_ID_BIT not found in _cprog/maps.h")
	}
	got, err := strconv.ParseUint(string(m[1]), 16, 32)
	if err != nil || uint32(got) != observedDomainIDBit {
		t.Errorf("OBSERVED_DOMAIN_ID_BIT = 0x%s, Go constant = %#x", m[1], observedDomainIDBit)
	}
	if maxDomains >= int(observedDomainIDBit) {
		t.Errorf("interned ids reach the observed bit: maxDomains = %d", maxDomains)
	}
}

type fakeDomainIDIterator struct {
	keys []domainKey
	ids  []uint32
	i    int
}

func (f *fakeDomainIDIterator) Next(key, value any) bool {
	if f.i >= len(f.keys) {
		return false
	}
	*key.(*domainKey) = f.keys[f.i]
	*value.(*uint32) = f.ids[f.i]
	f.i++
	return true
}

func (f *fakeDomainIDIterator) Err() error { return nil }

// Two names that drew the same random id cannot be told apart, so neither is
// used: an address is a better label than a name that may be the wrong one.
func TestInvertObservedDomainIDsDropsAnIDTwoNamesShare(t *testing.T) {
	key := func(name string) domainKey {
		k, err := encodeDomainKey(name)
		if err != nil {
			t.Fatalf("encodeDomainKey(%q): %v", name, err)
		}
		return k
	}
	shared, own := observedDomainIDBit|7, observedDomainIDBit|9
	it := &fakeDomainIDIterator{
		keys: []domainKey{key("a.example"), key("b.example"), key("c.example")},
		ids:  []uint32{shared, shared, own},
	}

	got, err := invertObservedDomainIDs(it)
	if err != nil {
		t.Fatalf("invertObservedDomainIDs: %v", err)
	}
	if diff := cmp.Diff(map[uint32]string{own: "c.example"}, got); diff != "" {
		t.Errorf("inverted table (-want +got):\n%s", diff)
	}
}

// An observed id fills ObservedDomain, never Domain: Domain is what policy
// matching reads.
func TestEventKeyKeepsObservedNamesOutOfDomain(t *testing.T) {
	family, daddr := familyAddr(netip.MustParseAddr("192.0.2.55"))
	namer := func(uint32) string { return "resolved.example" }

	got := eventKey(ipEventKernelKey{Family: family, Daddr: daddr, DomainId: observedDomainIDBit | 3}, namer)
	if got.Domain != "" || got.ObservedDomain != "resolved.example" {
		t.Errorf("eventKey = %+v, want only ObservedDomain set", got)
	}
	got = eventKey(ipEventKernelKey{Family: family, Daddr: daddr, DomainId: 3}, namer)
	if got.Domain != "resolved.example" || got.ObservedDomain != "" {
		t.Errorf("eventKey = %+v, want only Domain set", got)
	}
}
