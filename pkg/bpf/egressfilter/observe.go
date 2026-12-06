package egressfilter

import (
	"errors"
	"fmt"
	"net/netip"

	"github.com/nirmata/runtime/pkg/runtimeevent"

	"github.com/cilium/ebpf"
)

// SetObserve turns the OBSERVE (LEARNING_MODE) flag bit on or off.
func (e *EgressFilter) SetObserve(enabled bool) {
	e.SetFlagIdx(OBSERVE, enabled)
}

// IPEventKey identifies one observation counter: a destination address, the
// enforcement decision the kernel program applied to the flow, and the domain
// the address was attributed to.
type IPEventKey struct {
	Addr     netip.Addr
	Decision runtimeevent.KernelDecision
	// Domain is already resolved: the kernel's numeric id is filter-local, so
	// it never leaves this package. Empty when no policy-named domain was
	// attributed.
	Domain string
	// ObservedDomain is the name an answer to the pod's own query gave for
	// Addr when no policy names it. It must never reach a policy decision.
	ObservedDomain string
}

// ipEventKernelKey mirrors `struct ip_event_key` in _cprog/maps.h. cilium/ebpf
// rejects a key whose Go layout does not match the loaded map's BTF key.
type ipEventKernelKey struct {
	Family   uint32
	Daddr    [16]byte
	Decision uint32
	DomainId uint32
}

// ReadIPEvents reads and resets the ip_events counter map, so each poll reports
// a delta rather than a running total. Entries whose counter is zero are
// omitted.
func (e *EgressFilter) ReadIPEvents() (map[IPEventKey]uint32, error) {
	if e.bpfObjs == nil || e.bpfObjs.IpEvents == nil {
		return nil, ErrNotLoaded
	}
	return readAndResetIPEvents(e.bpfObjs.IpEvents, e.domainNamer())
}

// egressStatCountMapFull mirrors EGRESS_STAT_COUNT_MAP_FULL in _cprog/maps.h.
const egressStatCountMapFull = uint32(0)

// ReadEventsLost reports flows the kernel program could not record because
// ip_events was full. It shares ReadIPEvents' single caller, so statLast needs
// no lock of its own.
func (e *EgressFilter) ReadEventsLost() (uint64, error) {
	if e.bpfObjs == nil || e.bpfObjs.Stats == nil {
		return 0, ErrNotLoaded
	}

	key := egressStatCountMapFull
	var perCPU []uint64
	if err := e.bpfObjs.Stats.Lookup(&key, &perCPU); err != nil {
		return 0, fmt.Errorf("reading lost observation counter: %w", err)
	}

	var sum uint64
	for _, v := range perCPU {
		sum += v
	}
	return e.lostSince(sum), nil
}

// lostSince turns the kernel's cumulative counter into a per-call delta. A
// total below the previous one means the map behind it was replaced, so the
// baseline moves with it rather than reporting a negative interval as a huge
// positive one.
func (e *EgressFilter) lostSince(sum uint64) uint64 {
	last := e.statLast
	e.statLast = sum
	if sum < last {
		return 0
	}
	return sum - last
}

// observedDomainIDBit mirrors OBSERVED_DOMAIN_ID_BIT in _cprog/maps.h: the
// kernel sets it on the id it derives for a name no policy names, and interning
// never hands out an id that large.
const observedDomainIDBit = uint32(0x80000000)

// domainNamer returns the id-to-name lookup used for one read. Interning
// allocates the ids of policy-named domains, and retiring one sweeps the
// counters carrying it, so a name missing from the inverted table means the
// counter outlived its domain rather than that the table is behind. Ids with
// observedDomainIDBit set name a destination the pod resolved itself; their
// table is the kernel's LRU, so a miss there is an eviction.
func (e *EgressFilter) domainNamer() func(uint32) string {
	names := make(map[uint32]string, len(e.domainIDs))
	for name, id := range e.domainIDs {
		names[id] = name
	}
	observed := e.observedDomainNames()
	return func(id uint32) string {
		if id == 0 {
			return ""
		}
		if id&observedDomainIDBit != 0 {
			name, ok := observed[id]
			if !ok && e.logger != nil {
				e.logger.V(2).Info("egress observation names an evicted resolved domain; reporting it by address",
					"domainId", id)
			}
			return name
		}
		name, ok := names[id]
		if ok {
			return name
		}
		// An id the intern table cannot name is an attribution gap, not a
		// reason to lose the observation: it stays, reported by address.
		if e.logger != nil {
			e.logger.Info("egress observation names an unknown domain id; reporting it by address",
				"domainId", id)
		}
		return ""
	}
}

// observedDomainNames inverts observed_domain_ids. A key that does not decode
// is skipped, and so is an id two names drew at random: either way the
// observation keeps its address rather than carrying a name that may be wrong.
func (e *EgressFilter) observedDomainNames() map[uint32]string {
	if e.bpfObjs == nil || e.bpfObjs.ObservedDomainIds == nil {
		return nil
	}
	out, err := invertObservedDomainIDs(e.bpfObjs.ObservedDomainIds.Iterate())
	if err != nil && e.logger != nil {
		e.logger.Error(err, "reading resolved domain names; affected egress observations are reported by address")
	}
	return out
}

type domainIDIterator interface {
	Next(key, value any) bool
	Err() error
}

func invertObservedDomainIDs(it domainIDIterator) (map[uint32]string, error) {
	out := make(map[uint32]string)
	ambiguous := make(map[uint32]struct{})
	var (
		key domainKey
		id  uint32
	)
	for it.Next(&key, &id) {
		name, err := decodeDomainKey(key)
		if err != nil || name == "" {
			continue
		}
		if _, dup := out[id]; dup {
			ambiguous[id] = struct{}{}
			continue
		}
		out[id] = name
	}
	for id := range ambiguous {
		delete(out, id)
	}
	return out, it.Err()
}

func readAndResetIPEvents(m *ebpf.Map, domainOf func(uint32) string) (map[IPEventKey]uint32, error) {
	out := make(map[IPEventKey]uint32)
	keys := make([]ipEventKernelKey, 0, 16)

	var (
		key   ipEventKernelKey
		count uint32
	)
	// Collect first, delete after: deleting during iteration can make the
	// kernel restart the walk and yield duplicates.
	it := m.Iterate()
	for it.Next(&key, &count) {
		keys = append(keys, key)
		if count == 0 {
			continue
		}
		out[eventKey(key, domainOf)] += count
	}
	var errs []error
	if err := it.Err(); err != nil {
		errs = append(errs, fmt.Errorf("iterating ip_events: %w", err))
	}

	for i := range keys {
		if err := m.Delete(&keys[i]); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			errs = append(errs, fmt.Errorf("resetting ip_events entry %s: %w", keyAddr(keys[i].Family, keys[i].Daddr), err))
		}
	}

	return out, errors.Join(errs...)
}

func eventKey(k ipEventKernelKey, domainOf func(uint32) string) IPEventKey {
	key := IPEventKey{
		Addr:     keyAddr(k.Family, k.Daddr),
		Decision: runtimeevent.KernelDecision(k.Decision),
	}
	if k.DomainId&observedDomainIDBit != 0 {
		key.ObservedDomain = domainOf(k.DomainId)
	} else {
		key.Domain = domainOf(k.DomainId)
	}
	return key
}
