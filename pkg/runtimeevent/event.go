// Package runtimeevent defines the normalized, attributed runtime event
// plane shared by every producer (the managers' poll sources) and every
// consumer (attribution, monitor sinks, reporters).
//
// The package is deliberately dependency-light and side-effect free: it holds
// the event schema and the source/sink seam interfaces.
package runtimeevent

import (
	"net/netip"
	"time"
)

// LossFunc receives the increase in one kernel-side loss counter since the last
// poll.
type LossFunc func(reason string, delta uint64)

// ReasonCountMapFull is the LossFunc reason for observations a kernel program
// could not record because its per-cgroup count map had no room left.
const ReasonCountMapFull = "count_map_full"

// Kind discriminates which facts pointer on an Event is populated.
type Kind string

const (
	KindNet      Kind = "net"
	KindDNS      Kind = "dns"
	KindExec     Kind = "exec"
	KindOpen     Kind = "open"
	KindProtocol Kind = "protocol"
)

// KernelDecision mirrors the DECISION_ALLOW / DECISION_DENY defines in the C
// programs; keep the values in sync.
type KernelDecision uint32

const (
	DecisionAllow KernelDecision = 0
	DecisionDeny  KernelDecision = 1
)

// Event is one normalized, attributed runtime observation.
// Exactly one facts pointer matching Kind is non-nil.
type Event struct {
	Kind     Kind      `json:"kind"`
	Time     time.Time `json:"time"`
	CgroupID uint64    `json:"cgroupID,omitempty"`
	PID      uint32    `json:"pid,omitempty"`
	Comm     string    `json:"comm,omitempty"`
	// Count > 1 for poll-sourced events that aggregate N kernel occurrences.
	// The decision is part of the counter key, so a Count never mixes allowed
	// and denied occurrences.
	Count uint32 `json:"count,omitempty"`

	// KernelDenied marks events actually denied at the kernel level.
	KernelDenied bool `json:"kernelDenied,omitempty"`

	// WouldDeny marks events that would have been blocked but whose policy is
	// in monitor mode. Written by pkg/monitor.
	WouldDeny bool `json:"wouldDeny,omitempty"`

	Net      *NetFacts      `json:"net,omitempty"`
	DNS      *DNSFacts      `json:"dns,omitempty"`
	Exec     *ExecFacts     `json:"exec,omitempty"`
	Open     *OpenFacts     `json:"open,omitempty"`
	Protocol *ProtocolFacts `json:"protocol,omitempty"`

	// Pod is filled by pkg/attribution. Sources may pre-fill Pod.UID as a
	// hint when they know the pod but not the cgroup (egress poll source).
	Pod PodIdentity `json:"pod,omitempty"`
}

// PodIdentity is the workload attribution attached to an Event.
type PodIdentity struct {
	UID            string            `json:"uid,omitempty"`
	Namespace      string            `json:"namespace,omitempty"`
	Name           string            `json:"name,omitempty"`
	Labels         map[string]string `json:"labels,omitempty"`
	Container      string            `json:"container,omitempty"`
	ContainerID    string            `json:"containerID,omitempty"`
	OwnerKind      string            `json:"ownerKind,omitempty"`
	OwnerName      string            `json:"ownerName,omitempty"`
	NodeName       string            `json:"nodeName,omitempty"`
	ServiceAccount string            `json:"serviceAccount,omitempty"`
}

// NetFacts describes an egress connection attempt.
type NetFacts struct {
	DestIP netip.Addr `json:"destIP"`
	// Domain is the policy-named domain DestIP was resolved from, empty when
	// the kernel never saw the address in a snooped answer for one.
	Domain string `json:"domain,omitempty"`
	// ObservedHost is the name the pod's own DNS answer gave for DestIP when
	// no policy names it. It labels a finding and nothing else: policy
	// matching and kernel-deny attribution read Domain only.
	ObservedHost string `json:"observedHost,omitempty"`
}

// DNSFacts describes an observed DNS question. The name is what the workload
// asked to resolve, which is not proof that it connected: an answer can be
// cached or shared, and a workload dialling a bare address asks nothing.
type DNSFacts struct {
	QName string `json:"qname"`
}

// ExecFacts describes a process execution.
type ExecFacts struct {
	Filename string `json:"filename"`
	// PolicyPath is an internal canonical alias used for matching while
	// Filename remains the resolved value shown to operators.
	PolicyPath string `json:"-"`

	// Argv is empty for sources that observe the exec without its arguments.
	// It is attacker-controlled text and can carry credentials passed as
	// flags, so it must not reach a Report without going through the
	// reporter's redaction.
	Argv []string `json:"argv,omitempty"`
}

// OpenFacts describes a file open.
type OpenFacts struct {
	Path string `json:"path"`
	// PolicyPath has the same internal matching role as ExecFacts.PolicyPath.
	PolicyPath string `json:"-"`
}

// ProtocolFacts describes the application protocol classified from the first
// data segment of an egress flow. ALPN is non-empty only for TLS.
type ProtocolFacts struct {
	Protocol string `json:"protocol"`
	ALPN     string `json:"alpn,omitempty"`
}
