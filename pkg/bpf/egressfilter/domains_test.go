package egressfilter

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/nirmata/runtime/pkg/compiler"

	"github.com/google/go-cmp/cmp"
)

// wire builds the expected key bytes from hand-written labels, so the test
// states the encoding rather than re-deriving it from the encoder.
func wire(parts ...string) []byte {
	out := make([]byte, 0, maxDomainKeyLen)
	for _, p := range parts {
		out = append(out, byte(len(p)))
		out = append(out, p...)
	}
	return append(out, 0)
}

func TestEncodeDomainKey_MatchesTheWireFormat(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want []byte
	}{
		{
			name: "three labels",
			in:   "api.example.com",
			want: wire("api", "example", "com"),
		},
		{
			name: "two labels",
			in:   "example.com",
			want: wire("example", "com"),
		},
		{
			name: "uppercase is lowered",
			in:   "API.Example.COM",
			want: wire("api", "example", "com"),
		},
		{
			name: "root dot is dropped",
			in:   "api.example.com.",
			want: wire("api", "example", "com"),
		},
		{
			name: "digits and dashes survive unchanged",
			in:   "s3-eu-west-1.amazonaws.com",
			want: wire("s3-eu-west-1", "amazonaws", "com"),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			key, err := encodeDomainKey(tc.in)
			if err != nil {
				t.Fatalf("encodeDomainKey(%q) err = %v", tc.in, err)
			}

			var want [maxDomainKeyLen]byte
			copy(want[:], tc.want)
			if diff := cmp.Diff(want[:], key.Name[:]); diff != "" {
				t.Errorf("key bytes mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

// The label byte immediately after the terminating zero must stay zero: the
// kernel compares the whole 128-byte key, so a stale byte would split one
// logical name across two entries.
func TestEncodeDomainKey_PadsWithZeros(t *testing.T) {
	key, err := encodeDomainKey("a.io")
	if err != nil {
		t.Fatalf("encodeDomainKey err = %v", err)
	}
	encoded := len(wire("a", "io"))
	for i := encoded; i < maxDomainKeyLen; i++ {
		if key.Name[i] != 0 {
			t.Fatalf("byte %d = %d, want 0", i, key.Name[i])
		}
	}
}

// The widest name that still fits: its wire form is exactly the key width.
func TestEncodeDomainKey_AcceptsTheWidestNameThatFits(t *testing.T) {
	name := strings.Repeat("a", 60) + "." + strings.Repeat("b", 61) + ".com"

	key, err := encodeDomainKey(name)
	if err != nil {
		t.Fatalf("encodeDomainKey err = %v", err)
	}
	want := wire(strings.Repeat("a", 60), strings.Repeat("b", 61), "com")
	if len(want) != maxDomainKeyLen {
		t.Fatalf("expected encoding is %d bytes, want %d", len(want), maxDomainKeyLen)
	}
	if diff := cmp.Diff(want, key.Name[:]); diff != "" {
		t.Errorf("key bytes mismatch (-want +got):\n%s", diff)
	}
}

// A key that does not fit must be rejected: truncating it would silently match
// a different domain.
func TestEncodeDomainKey_RejectsNamesThatOverflowTheKey(t *testing.T) {
	oneOver := strings.Repeat("a", 61) + "." + strings.Repeat("b", 61) + ".com"
	atDNSLimit := strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("a", 61)
	if len(atDNSLimit) != 253 {
		t.Fatalf("fixture is %d characters, want the 253 DNS limit", len(atDNSLimit))
	}

	for _, name := range []string{oneOver, atDNSLimit} {
		key, err := encodeDomainKey(name)
		if !errors.Is(err, errDomainKeyTooLong) {
			t.Errorf("encodeDomainKey(%d chars) err = %v, want errDomainKeyTooLong", len(name), err)
		}
		if key.Name != ([maxDomainKeyLen]byte{}) {
			t.Errorf("encodeDomainKey(%d chars) returned a non-zero key", len(name))
		}
	}
}

func TestEncodeDomainKey_RejectsUnencodableNames(t *testing.T) {
	for _, name := range []string{"", ".", "api..example.com", strings.Repeat("a", 64) + ".com"} {
		if _, err := encodeDomainKey(name); !errors.Is(err, errDomainMalformed) {
			t.Errorf("encodeDomainKey(%q) err = %v, want errDomainMalformed", name, err)
		}
	}
}

func TestReserveDomainID_StartsAtOneAndIsStable(t *testing.T) {
	e := newUnloadedFilter()

	first, ok := e.reserveDomainID("api.example.com")
	if !ok {
		t.Fatal("reserveDomainID reported the table full on the first name")
	}
	if first != 1 {
		t.Errorf("first id = %d, want 1: the kernel reserves 0 for \"no domain known\"", first)
	}

	again, ok := e.reserveDomainID("api.example.com")
	if !ok || again != first {
		t.Errorf("re-interning gave (%d, %v), want (%d, true)", again, ok, first)
	}

	second, ok := e.reserveDomainID("cdn.example.com")
	if !ok || second != 2 {
		t.Errorf("second name gave (%d, %v), want (2, true)", second, ok)
	}
}

func TestReserveDomainID_ExhaustsAtTheMapCapacity(t *testing.T) {
	e := newUnloadedFilter()

	for i := 0; i < maxDomains; i++ {
		if _, ok := e.reserveDomainID(fmt.Sprintf("host-%d.example.com", i)); !ok {
			t.Fatalf("table reported full after %d names, want %d", i, maxDomains)
		}
	}

	if _, ok := e.reserveDomainID("one.too.many"); ok {
		t.Errorf("reserveDomainID accepted name %d, want the table to be full", maxDomains+1)
	}
	// an already interned name still resolves once the table is full
	if id, ok := e.reserveDomainID("host-0.example.com"); !ok || id != 1 {
		t.Errorf("interned name gave (%d, %v), want (1, true)", id, ok)
	}
}

func TestPutDomains_SurfacesExhaustionAsARejectedTarget(t *testing.T) {
	e := newUnloadedFilter()
	for i := 0; i < maxDomains; i++ {
		e.reserveDomainID(fmt.Sprintf("host-%d.example.com", i))
	}

	rejected, _ := e.putDomains(nil, "allowed_domains", []string{"one.too.many"})

	want := []compiler.RejectedTarget{{Value: "one.too.many", Reason: ReasonTooManyDomains}}
	if diff := cmp.Diff(want, rejected); diff != "" {
		t.Errorf("rejected mismatch (-want +got):\n%s", diff)
	}
}

func TestPutDomains_ReportsUnloadedObjectsAsAnError(t *testing.T) {
	e := newUnloadedFilter()

	rejected, err := e.putDomains(nil, "allowed_domains", []string{"api.example.com"})
	if !errors.Is(err, ErrNotLoaded) {
		t.Errorf("err = %v, want ErrNotLoaded", err)
	}
	if len(rejected) != 0 {
		t.Errorf("rejected = %v, want none: an unloaded map is a plumbing failure, not a bad target", rejected)
	}
}

// A name that was never interned was never programmed, so removing it is a
// no-op rather than an error.
func TestDeleteDomains_IgnoresNamesThatWereNeverInterned(t *testing.T) {
	e := newUnloadedFilter()

	if err := e.deleteDomains(nil, "allowed_domains", []string{"api.example.com"}); err != nil {
		t.Errorf("deleteDomains err = %v, want nil", err)
	}
}

// simulateRetire performs only the id bookkeeping half of retireDomain. The
// map deletes and the ip_domain sweep need a kernel and are asserted by
// TestBPFRetiredDomainIDIsReusableWithoutInheritingStaleAttribution in
// test/e2e; what is simulated here is what a completed retire leaves behind, so
// the allocator can be exercised without one.
func simulateRetire(e *EgressFilter, name string) uint32 {
	id, ok := e.domainIDs[name]
	if !ok {
		panic("simulateRetire: " + name + " was never interned")
	}
	delete(e.domainIDs, name)
	e.freeDomainIDs = append(e.freeDomainIDs, id)
	return id
}

func TestReserveDomainID_PrefersARetiredIDOverAFreshOne(t *testing.T) {
	e := newUnloadedFilter()
	for _, name := range []string{"a.example.com", "b.example.com", "c.example.com"} {
		if _, ok := e.reserveDomainID(name); !ok {
			t.Fatalf("reserveDomainID(%q) reported the table full", name)
		}
	}

	retired := simulateRetire(e, "b.example.com")

	got, ok := e.reserveDomainID("d.example.com")
	if !ok {
		t.Fatal("reserveDomainID reported the table full with an id free")
	}
	if got != retired {
		t.Errorf("id = %d, want the retired %d: a fresh id was allocated instead of reusing", got, retired)
	}
	if len(e.freeDomainIDs) != 0 {
		t.Errorf("freeDomainIDs = %v, want empty: the reused id was not taken off the free list", e.freeDomainIDs)
	}
}

// The regression the retire path exists for: before it, a filter could intern
// maxDomains names over the pod's whole life however few were live at once, and
// exhaustion needed a pod restart to clear.
func TestReserveDomainID_ReusesARetiredIDAfterTheTableFilled(t *testing.T) {
	e := newUnloadedFilter()
	for i := 0; i < maxDomains; i++ {
		if _, ok := e.reserveDomainID(fmt.Sprintf("host-%d.example.com", i)); !ok {
			t.Fatalf("table reported full after %d names, want %d", i, maxDomains)
		}
	}
	if _, ok := e.reserveDomainID("before.retiring"); ok {
		t.Fatal("reserveDomainID accepted a name with the table full")
	}

	retired := simulateRetire(e, "host-7.example.com")

	got, ok := e.reserveDomainID("after.retiring")
	if !ok {
		t.Fatal("reserveDomainID still reports the table full after an id was retired")
	}
	if got != retired {
		t.Errorf("id = %d, want the retired %d", got, retired)
	}

	// putDomains is where exhaustion becomes operator-visible: the freed slot
	// must stop it from reporting ReasonTooManyDomains. The unloaded map makes
	// the write itself fail, which is a plumbing error and not a rejection.
	e2 := newUnloadedFilter()
	for i := 0; i < maxDomains; i++ {
		e2.reserveDomainID(fmt.Sprintf("host-%d.example.com", i))
	}
	simulateRetire(e2, "host-7.example.com")

	rejected, err := e2.putDomains(nil, "allowed_domains", []string{"after.retiring"})
	if len(rejected) != 0 {
		t.Errorf("rejected = %v, want none: the retired slot should have accepted the name", rejected)
	}
	if !errors.Is(err, ErrNotLoaded) {
		t.Errorf("err = %v, want ErrNotLoaded", err)
	}
}

func TestReserveDomainID_ConsumesOneSlotPerDistinctName(t *testing.T) {
	e := newUnloadedFilter()

	first, _ := e.reserveDomainID("api.example.com")
	again, _ := e.reserveDomainID("api.example.com")
	if again != first {
		t.Errorf("second reserve of the same name gave %d, want %d", again, first)
	}
	if len(e.domainIDs) != 1 {
		t.Errorf("domainIDs holds %d entries after interning one name twice, want 1", len(e.domainIDs))
	}

	// One slot consumed means maxDomains-1 remain.
	for i := 0; i < maxDomains-1; i++ {
		if _, ok := e.reserveDomainID(fmt.Sprintf("host-%d.example.com", i)); !ok {
			t.Fatalf("table reported full after %d further names, want %d", i, maxDomains-1)
		}
	}
	if _, ok := e.reserveDomainID("one.too.many"); ok {
		t.Error("reserveDomainID accepted a name past maxDomains: the repeat consumed two slots")
	}
}

// 0 is the kernel's "no domain attributed" value in ip_event_key.domain_id, so
// a real id of 0 would be indistinguishable from an unattributed address.
func TestReserveDomainID_NeverHandsOutZero(t *testing.T) {
	e := newUnloadedFilter()

	assert := func(stage, name string, id uint32, ok bool) {
		t.Helper()
		if !ok {
			t.Fatalf("%s: reserveDomainID(%q) reported the table full", stage, name)
		}
		if id == 0 {
			t.Errorf("%s: reserveDomainID(%q) = 0, which the kernel reads as \"no domain attributed\"", stage, name)
		}
	}

	for i := 0; i < maxDomains; i++ {
		name := fmt.Sprintf("host-%d.example.com", i)
		id, ok := e.reserveDomainID(name)
		assert("fresh allocation", name, id, ok)
	}
	for i := 0; i < maxDomains; i++ {
		simulateRetire(e, fmt.Sprintf("host-%d.example.com", i))
	}
	for i := 0; i < maxDomains; i++ {
		name := fmt.Sprintf("reused-%d.example.com", i)
		id, ok := e.reserveDomainID(name)
		assert("after retiring every id", name, id, ok)
	}
}

func TestDecodeDomainKey_InvertsTheEncoding(t *testing.T) {
	for _, name := range []string{"example.com", "a.b.c.example.com", strings.Repeat("a", maxLabelLen) + ".io"} {
		key, err := encodeDomainKey(name)
		if err != nil {
			t.Fatalf("encodeDomainKey(%q): %v", name, err)
		}
		got, err := decodeDomainKey(key)
		if err != nil || got != name {
			t.Errorf("decodeDomainKey(encode(%q)) = %q, %v", name, got, err)
		}
	}
}

// A zero byte inside a label is label data; ending the name there would cut it
// short and name the destination wrongly.
func TestDecodeDomainKey_WalksLengthsNotZeros(t *testing.T) {
	var key domainKey
	copy(key.Name[:], wire("a\x00b", "io"))
	got, err := decodeDomainKey(key)
	if err != nil || got != "a\x00b.io" {
		t.Errorf("decodeDomainKey = %q, %v; want %q", got, err, "a\x00b.io")
	}
}

func TestDecodeDomainKey_RejectsAKeyWithNoTerminator(t *testing.T) {
	var key domainKey
	for i := range key.Name {
		key.Name[i] = 0x3f
	}
	if got, err := decodeDomainKey(key); err == nil {
		t.Errorf("decodeDomainKey = %q, want an error", got)
	}
}
