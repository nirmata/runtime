package monitor

import (
	"fmt"
	"strings"
	"sync"

	"github.com/nirmata/runtime/pkg/compiler"
	"github.com/nirmata/runtime/pkg/events"
	"github.com/nirmata/runtime/pkg/metrics"
	"github.com/nirmata/runtime/pkg/reporter"
	"github.com/nirmata/runtime/pkg/runtimeevent"
	"github.com/nirmata/runtime/pkg/utils"

	"github.com/go-logr/logr"
	"k8s.io/apimachinery/pkg/util/validation"
)

// Behavior names emitted on findings; they match reporter.Finding.Behavior.
const (
	BehaviorNetwork  = "network"
	BehaviorOpen     = "open"
	BehaviorExec     = "exec"
	BehaviorProtocol = "protocol"
	BehaviorDNS      = "dns"
)

// sinkName is the runtimeevent.Sink name, also used as the metric source label.
const sinkName = "monitor"

// reasonUnattributedKernelDeny labels the EventsDropped bump for a kernel deny
// that no tracked enforce-mode policy explains. Distinct from "unattributed"
// (a finding without a usable namespace) so the two gaps stay tellable apart.
const reasonUnattributedKernelDeny = "unattributed_kernel_deny"

// FindingSink receives the findings monitor mode produces. *reporter.Reporter
// and *pushsink.GRPCSink satisfy it; tests use a recording fake.
type FindingSink interface {
	Report(reporter.Finding)
}

// trackedPolicy is a monitor- or enforce-mode policy in its per-event-ready
// form.
//
// Every field is immutable after construction: RuntimePolicyEvent replaces the
// whole value rather than mutating it, so HandleEvent can read one outside the
// lock. This also isolates monitor from egressmgr, which mutates the
// EvaluationResult it was handed in place — the pairs are copied here.
type trackedPolicy struct {
	uid  string
	name string
	// mode decides what a violation means: compiler.ModeMonitor produces
	// "would have been denied" counterfactuals; compiler.ModeEnforce
	// attributes the kernel's actual denies.
	mode      string
	podTarget compiler.PodTarget
	// filter narrows which of this policy's findings are reported. Nil when
	// the policy sets no monitorFilter, which reports everything.
	filter *compiler.MonitorFilter
	// each is nil when the policy lists nothing for that behavior.
	net      *netBehavior
	open     *pathBehavior
	exec     *pathBehavior
	protocol *protoBehavior
	dns      *nameBehavior
}

// Monitor implements events.RuntimePolicyEventHandler (policy tracking),
// events.NamespaceEventHandler (namespaceSelector input) and runtimeevent.Sink
// (event evaluation). It is not a pod-event handler: events carry their own
// attributed pod identity (filled by pkg/attribution), so monitor keeps no pod
// state at all.
type Monitor struct {
	log     logr.Logger
	sinks   []FindingSink
	metrics *metrics.Metrics

	mu sync.RWMutex
	// policies is keyed by policy uid. Only monitor- and enforce-mode
	// policies with at least one behavior entry are present.
	policies map[string]*trackedPolicy
	// nsLabels is keyed by namespace name. Events carry the namespace but not
	// its labels: a namespace label set is not part of a finding, so it reaches
	// monitor here rather than riding on every event.
	nsLabels map[string]map[string]string
}

// New builds a Monitor. findings may be empty and m may be nil: a daemon with
// nowhere to put findings (or without metrics) still evaluates events, it just
// has fewer places to put the result.
func New(log logr.Logger, findings []FindingSink, m *metrics.Metrics) *Monitor {
	return &Monitor{
		log:      log.WithName(sinkName),
		sinks:    findings,
		metrics:  m,
		policies: make(map[string]*trackedPolicy),
		nsLabels: make(map[string]map[string]string),
	}
}

// Name identifies this sink to the collector.
func (m *Monitor) Name() string { return sinkName }

// RuntimePolicyEvent tracks monitor- AND enforce-mode policies and forgets
// everything else.
//
// Monitor-mode policies are tracked for the counterfactual ("would this have
// been denied"). Enforce-mode policies are tracked so a kernel deny can be
// attributed to the policy whose lists produced it: the kernel maps have no
// policy dimension, so this userspace re-evaluation is what answers "which
// policy denied that". A deleted policy is untracked, as is one whose
// behaviors hold no value at all or whose mode is unknown: none of those
// can ever produce a finding, and keeping them would only slow the event path
// down.
func (m *Monitor) RuntimePolicyEvent(rp *compiler.EvaluationResult, rpEventType string) error {
	if rp == nil {
		return fmt.Errorf("monitor: nil evaluation result for %s event", rpEventType)
	}

	if rpEventType == events.EventTypeDelete {
		m.untrack(rp.UID, "deleted")
		return nil
	}

	if rp.Mode != compiler.ModeMonitor && rp.Mode != compiler.ModeEnforce {
		m.untrack(rp.UID, "mode is neither monitor nor enforce")
		return nil
	}

	tp := &trackedPolicy{
		uid:       rp.UID,
		name:      rp.Name,
		mode:      rp.Mode,
		podTarget: rp.AppliesTo,
		filter:    rp.MonitorFilter,
		net:       compileNetBehavior(rp.IPs),
		open:      compilePathBehavior(rp.Open),
		exec:      compilePathBehavior(rp.Exec),
		protocol:  compileProtocolBehavior(rp.Protocols),
		dns:       compileNameBehavior(rp.DNS),
	}
	if tp.net == nil && tp.open == nil && tp.exec == nil && tp.protocol == nil && tp.dns == nil {
		m.untrack(rp.UID, "policy has no network, open, exec, protocol or dns entries")
		return nil
	}
	if tp.podTarget.Pod == nil {
		// A target that failed to build matches nothing here rather than
		// everything: it must never widen a policy's scope.
		m.untrack(rp.UID, "policy has no usable pod selector")
		return nil
	}

	m.mu.Lock()
	m.policies[tp.uid] = tp
	m.mu.Unlock()

	m.log.V(2).Info("tracking policy", "policy", tp.name, "uid", tp.uid, "mode", tp.mode,
		"network", tp.net != nil, "open", tp.open != nil, "exec", tp.exec != nil,
		"protocol", tp.protocol != nil, "dns", tp.dns != nil)
	return nil
}

// NamespaceEvent keeps the namespace label cache in step. A delete drops the
// entry, which leaves an event from a pod in that namespace matching only the
// policies whose namespaceSelector is empty — the namespace is going away, so
// no policy should keep selecting into it.
func (m *Monitor) NamespaceEvent(name string, nsLabels map[string]string, evType string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if evType == events.EventTypeDelete {
		delete(m.nsLabels, name)
		return
	}
	m.nsLabels[name] = nsLabels
}

func (m *Monitor) namespaceLabels(name string) map[string]string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.nsLabels[name]
}

func (m *Monitor) untrack(uid, reason string) {
	m.mu.Lock()
	_, tracked := m.policies[uid]
	delete(m.policies, uid)
	m.mu.Unlock()
	if tracked {
		m.log.V(2).Info("no longer monitoring policy", "uid", uid, "reason", reason)
	}
}

// tracked returns a snapshot of the tracked policies. The values are immutable,
// so the caller may read them after the lock is released.
func (m *Monitor) tracked() []*trackedPolicy {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if len(m.policies) == 0 {
		return nil
	}
	out := make([]*trackedPolicy, 0, len(m.policies))
	for _, tp := range m.policies {
		out = append(out, tp)
	}
	return out
}

// Len reports how many policies are tracked (test/debug helper).
func (m *Monitor) Len() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.policies)
}

// HandleEvent evaluates ev against every tracked policy that selects the
// event's pod, emitting at most one finding per (policy, pod) for this event.
// Monitor-mode policies produce counterfactual findings for every violation;
// enforce-mode policies produce enforced findings only for events the kernel
// actually denied.
//
// It satisfies runtimeevent.Sink: fast, non-blocking and never panicking
// outward. The whole body runs behind utils.Guard because the finding sink is
// an interface supplied by the daemon.
func (m *Monitor) HandleEvent(ev runtimeevent.Event) {
	if err := utils.Guard("monitor: handling event", func() error {
		m.handleEvent(ev)
		return nil
	}); err != nil {
		m.log.Error(err, "handling event failed", "kind", string(ev.Kind), "podUid", ev.Pod.UID)
	}
}

func (m *Monitor) handleEvent(ev runtimeevent.Event) {
	behavior, target := targetOf(ev)
	if behavior == "" {
		// not an event this sink can decide on: unknown kind, or the facts
		// pointer for the kind is missing or empty
		return
	}

	policies := m.tracked()
	if len(policies) == 0 && !ev.KernelDenied {
		return
	}

	// read once: every policy in the loop matches against the same namespace
	nsLabels := m.namespaceLabels(ev.Pod.Namespace)

	// The activation depends on the event alone, so the loop builds at most the
	// two an event can have: this one, and the monitor-mode counterfactual.
	act := compiler.NewFilterActivation(ev)
	var wouldDenyAct compiler.FilterActivation

	// attributed becomes true when at least one enforce-mode policy's lists
	// explain a kernel deny.
	attributed := false
	for _, tp := range policies {
		if !tp.podTarget.Matches(nsLabels, ev.Pod.Labels) {
			continue
		}
		d := tp.eval(behavior, ev)
		if !d.violation {
			continue
		}
		if behavior == BehaviorDNS {
			// A dns behavior only ever observes, so neither the kernel-deny
			// attribution nor the monitor-mode counterfactual applies to it:
			// there is no enforcing form of this policy that would have blocked
			// the question.
			m.record(tp, behavior, target, d, ev, false, act)
			continue
		}
		switch tp.mode {
		case compiler.ModeMonitor:
			// The counterfactual, independent of KernelDenied: an enforcing
			// form of this policy would have blocked the operation. The sink
			// contract passes the event by value, so this is monitor's
			// per-policy copy; nothing upstream is mutated.
			evc := ev
			evc.WouldDeny = true
			if wouldDenyAct == nil {
				wouldDenyAct = act.WithWouldDeny()
			}
			m.record(tp, behavior, target, d, evc, false, wouldDenyAct)
		case compiler.ModeEnforce:
			// An enforce-mode violation only matters when the kernel actually
			// denied: the kernel is the enforcer, this is the attribution.
			if !ev.KernelDenied {
				continue
			}
			attributed = true
			m.record(tp, behavior, target, d, ev, true, act)
		}
	}

	if ev.KernelDenied && !attributed {
		// A kernel deny must never vanish silently: if no tracked
		// enforce-mode policy's lists explain it (policy churn, an informer
		// lag, or a policy shape monitor cannot evaluate), count and log it.
		if m.metrics != nil {
			m.metrics.EventsDropped.WithLabelValues(sinkName, reasonUnattributedKernelDeny).Inc()
		}
		m.log.V(2).Info("kernel deny could not be attributed to any enforce-mode policy",
			"behavior", behavior, "podUid", ev.Pod.UID, "count", ev.Count)
	}
}

// eval dispatches to the behavior matching the event's kind.
func (tp *trackedPolicy) eval(behavior string, ev runtimeevent.Event) decision {
	switch behavior {
	case BehaviorNetwork:
		return tp.net.eval(ev.Net.DestIP, ev.Net.Domain)
	case BehaviorOpen:
		return tp.open.eval(ev.Open.Path, ev.Open.PolicyPath)
	case BehaviorExec:
		return tp.exec.eval(ev.Exec.Filename, ev.Exec.PolicyPath)
	case BehaviorProtocol:
		return tp.protocol.eval(ev.Protocol.Protocol, ev.Protocol.ALPN)
	case BehaviorDNS:
		return tp.dns.eval(ev.DNS.QName)
	}
	return decision{}
}

// record emits the finding for one (policy, pod). enforced says which kind of
// finding this is: the kernel actually denied the operation and tp explains it
// (true), or tp is a monitor-mode policy that would have denied it (false).
func (m *Monitor) record(tp *trackedPolicy, behavior, target string, d decision, ev runtimeevent.Event, enforced bool, act compiler.FilterActivation) {
	m.log.V(4).Info("policy violation", "policy", tp.name, "uid", tp.uid,
		"behavior", behavior, "podUid", ev.Pod.UID, "count", ev.Count,
		"kernelDenied", ev.KernelDenied, "wouldDeny", ev.WouldDeny)

	// The filter runs ahead of every reason this could return, so a broken
	// expression is counted on a daemon with no sink attached too.
	dec := tp.filter.Decide(act)
	if dec.Err != nil {
		if m.metrics != nil {
			m.metrics.MonitorFilterEvalErrors.WithLabelValues(tp.name, dec.Expression).Inc()
		}
		m.log.Error(dec.Err, "monitor filter expression failed, reporting the finding anyway",
			"policy", tp.name, "expression", dec.Expression)
	}
	if !dec.Report {
		m.log.V(4).Info("finding filtered", "policy", tp.name, "expression", dec.Expression)
		return
	}

	if len(m.sinks) == 0 {
		return
	}
	// A finding without a usable namespace cannot address a namespaced Report
	// and would be dropped by the reporter; count it here so the gap is
	// visible instead of silent.
	if errs := validation.IsDNS1123Label(ev.Pod.Namespace); len(errs) > 0 {
		if m.metrics != nil {
			m.metrics.EventsDropped.WithLabelValues(sinkName, "unattributed").Inc()
		}
		m.log.V(4).Info("dropping finding for unattributed event",
			"policy", tp.name, "uid", tp.uid, "behavior", behavior)
		return
	}

	// A dns finding is advisory: nothing was blocked and nothing would have
	// been, so it warns rather than failing the workload.
	res := reporter.ResultFail
	if behavior == BehaviorDNS {
		res = reporter.ResultWarn
	}
	f := reporter.Finding{
		PolicyName: tp.name,
		PolicyUID:  tp.uid,
		Behavior:   behavior,
		Target:     target,
		Result:     res,
		Enforced:   enforced,
		Message:    message(tp.name, behavior, target, d, ev.Count, enforced),
		Pod:        ev.Pod,
		Timestamp:  ev.Time,
	}
	switch behavior {
	case BehaviorNetwork:
		f.Net = &reporter.NetSummary{DestIP: ev.Net.DestIP.String(), DestHost: destHost(ev.Net)}
	case BehaviorOpen, BehaviorExec:
		f.Process = &reporter.ProcessSummary{Comm: ev.Comm, Argv: argvString(ev)}
		if ev.Exec != nil {
			f.Process.Operand = reporter.ExecOperand(ev.Exec.Argv)
		}
	case BehaviorDNS:
		f.DNS = &reporter.DNSSummary{QName: ev.DNS.QName}
	}

	// One sink's panic must not cost the others the finding, so each is
	// guarded separately rather than the loop as a whole.
	for _, sink := range m.sinks {
		if err := utils.Guard("monitor: reporting finding", func() error {
			sink.Report(f)
			return nil
		}); err != nil {
			m.log.Error(err, "reporting finding failed", "policy", tp.name, "uid", tp.uid)
		}
	}
}

// targetOf maps an event to the behavior it is decided against and the target
// value named in the finding message. It returns "" for kinds monitor mode has
// no allow/deny list for, and for events whose facts pointer is missing.
func targetOf(ev runtimeevent.Event) (behavior, target string) {
	switch ev.Kind {
	case runtimeevent.KindNet:
		if ev.Net == nil || !ev.Net.DestIP.IsValid() {
			return "", ""
		}
		if host := destHost(ev.Net); host != "" {
			return BehaviorNetwork, host
		}
		return BehaviorNetwork, ev.Net.DestIP.String()
	case runtimeevent.KindOpen:
		if ev.Open == nil || ev.Open.Path == "" {
			return "", ""
		}
		return BehaviorOpen, ev.Open.Path
	case runtimeevent.KindExec:
		if ev.Exec == nil || ev.Exec.Filename == "" {
			return "", ""
		}
		return BehaviorExec, ev.Exec.Filename
	case runtimeevent.KindProtocol:
		if ev.Protocol == nil || ev.Protocol.Protocol == "" {
			return "", ""
		}
		target := ev.Protocol.Protocol
		if ev.Protocol.ALPN != "" {
			target += "/" + ev.Protocol.ALPN
		}
		return BehaviorProtocol, target
	case runtimeevent.KindDNS:
		if ev.DNS == nil || ev.DNS.QName == "" {
			return "", ""
		}
		return BehaviorDNS, ev.DNS.QName
	}
	return "", ""
}

// destHost names a destination for the finding only. A policy-named domain
// wins over a name the pod merely resolved; neither is evaluated here.
func destHost(n *runtimeevent.NetFacts) string {
	if n.Domain != "" {
		return n.Domain
	}
	return n.ObservedHost
}

// argvString joins the observed command line for the finding's process summary.
// Only the exec sources carry arguments; the LSM observation counters do not, so
// this is empty for them and the property is omitted.
func argvString(ev runtimeevent.Event) string {
	if ev.Exec == nil || len(ev.Exec.Argv) == 0 {
		return ""
	}
	return strings.Join(ev.Exec.Argv, " ")
}

// message renders the finding message. Every target it names is a value the
// policy listed, an observed path, address or DNS name, or the name a DNS
// answer gave for an address; reporter.sanitize is the backstop for all of them. The
// monitor-mode wording is the counterfactual ("would have been denied"); the
// enforced wording states what the kernel actually did.
func message(policy, behavior, target string, d decision, count uint32, enforced bool) string {
	var b strings.Builder
	if behavior == BehaviorDNS {
		b.WriteString("resolved unexpected DNS name ")
		b.WriteString(target)
		writeOccurrences(&b, count)
		b.WriteString(", not expected by policy ")
		b.WriteString(policy)
		return b.String()
	}
	if enforced {
		b.WriteString("enforced: ")
	} else {
		b.WriteString("monitor mode: ")
	}
	switch behavior {
	case BehaviorNetwork:
		b.WriteString("egress to ")
	case BehaviorOpen:
		b.WriteString("open of ")
	case BehaviorExec:
		b.WriteString("exec of ")
	case BehaviorProtocol:
		b.WriteString("egress protocol ")
	}
	b.WriteString(target)
	writeOccurrences(&b, count)
	if enforced {
		b.WriteString(" was denied by policy ")
	} else {
		b.WriteString(" would have been denied by policy ")
	}
	b.WriteString(policy)
	if d.defaultDeny {
		b.WriteString(" (default deny)")
	}
	return b.String()
}

func writeOccurrences(b *strings.Builder, count uint32) {
	if count > 1 {
		fmt.Fprintf(b, " (%d occurrences)", count)
	}
}
