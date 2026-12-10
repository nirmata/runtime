// Package reporter writes kyverno-runtime findings to namespaced OpenReports
// Report resources.
//
// It is the redaction chokepoint of the event plane: this package makes
// leaks structurally impossible on the way out:
//
//  1. Finding is a CLOSED struct — typed scalar fields only. There is no
//     header map, no body field, and no free-form properties passthrough, so
//     an unredacted payload is not even representable at the boundary.
//  2. buildResult emits a FIXED key set into ReportResult.Properties, and
//     every emitted value passes through Sanitize (see redact.go).
//  3. PodIdentity.Labels are deliberately never emitted: arbitrary
//     user-controlled key/values have no place in a Report.
//
// None of this is configurable — there is no option, flag, or field that
// disables or weakens it (DESIGN §4).
package reporter

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/nirmata/runtime/pkg/runtimeevent"
)

// Finding is a CLOSED struct: typed scalar fields only. There is no headers
// map, no body field, no free-form properties passthrough. This is the
// redaction boundary: what is not representable cannot leak.
type Finding struct {
	PolicyName string
	PolicyUID  string
	Behavior   string // "network"|"open"|"exec"|"protocol"|"dns"
	// Target is the behavior's object: the destination, path, executed
	// binary, protocol[/alpn], or question name the message names.
	Target string
	Result string // "fail"|"warn" (observation-only findings are "warn")
	// Enforced is true when the kernel actually denied the operation (an
	// enforce-mode policy's maps blocked it); false for monitor mode's
	// "would have been denied" counterfactual findings.
	Enforced  bool
	Message   string
	Pod       runtimeevent.PodIdentity
	Net       *NetSummary
	DNS       *DNSSummary
	Process   *ProcessSummary
	Timestamp time.Time
}

// NetSummary summarizes the destination of a network finding.
type NetSummary struct {
	DestIP   string
	DestHost string
}

// DNSSummary summarizes the observed question of a dns finding.
type DNSSummary struct {
	QName string
}

// ProcessSummary summarizes the process of an exec/open finding.
type ProcessSummary struct {
	Comm string
	Argv string
	// Operand is ExecOperand of the observed argv: what a launcher was asked
	// to run. Empty when argv was not observed or names no operand.
	Operand string
}

// maxOperandRunes bounds an exec operand; a longer argument is not one.
const maxOperandRunes = 128

// ExecOperand picks the argument that names what an exec ran, so that
// `npx -y @scope/a` and `npx -y @scope/b` are distinct findings while per-run
// arguments (timestamps, paths, URLs, shell scripts) never enter the identity.
//
// Each element is sanitized first, so a redacted secret can never be hashed.
// The operand is the first element after argv[0] that does not start with "-",
// contains no "/" unless it starts with "@", contains no whitespace, is 1 to
// 128 runes long, and is not all digits. "" when none qualifies.
func ExecOperand(argv []string) string {
	for i := 1; i < len(argv); i++ {
		a := Sanitize(argv[i])
		n := utf8.RuneCountInString(a)
		switch {
		case n == 0 || n > maxOperandRunes,
			strings.HasPrefix(a, "-"),
			strings.Contains(a, "/") && !strings.HasPrefix(a, "@"),
			strings.IndexFunc(a, unicode.IsSpace) >= 0,
			strings.Trim(a, "0123456789") == "":
			continue
		}
		return a
	}
	return ""
}

// Result values emitted by this package. Monitor findings are "fail"; "warn"
// is available for advisory findings. No other OpenReports result value is
// ever produced by kyverno-runtime.
const (
	ResultFail = "fail"
	ResultWarn = "warn"
)

// normalizeResult maps res onto the two result values this package emits.
func normalizeResult(res string) string {
	if strings.ToLower(strings.TrimSpace(res)) == ResultWarn {
		return ResultWarn
	}
	return ResultFail
}

// Fingerprint identifies a finding across flushes so repeats merge into one
// Report result with a count instead of growing the report unboundedly.
//
// It deliberately excludes the message, timestamp, and every free-text field:
// two occurrences of the same policy hitting the same target from the same
// pod are the same finding. The exec operand is the exception: for a launcher
// it is the identity, and ExecOperand keeps it low-cardinality.
func (f Finding) Fingerprint() string {
	var destHost, destIP string
	if f.Net != nil {
		destHost, destIP = f.Net.DestHost, f.Net.DestIP
	}
	var comm, operand string
	if f.Process != nil {
		comm, operand = f.Process.Comm, f.Process.Operand
	}
	var qname string
	if f.DNS != nil {
		qname = f.DNS.QName
	}

	// Length-prefixed, not delimited: a path and a comm may each hold any byte,
	// so no delimiter is safe. Joining on one lets a target ending in the
	// delimiter absorb the field after it and collide with a different finding.
	parts := []string{
		f.PolicyUID,
		f.Pod.UID,
		f.Behavior,
		f.Target,
		destHost,
		destIP,
		comm,
		qname,
	}
	// Appended only when present, so a finding without one keeps the
	// fingerprint it had before operands were part of the identity.
	if operand != "" {
		parts = append(parts, operand)
	}
	var raw strings.Builder
	for _, part := range parts {
		fmt.Fprintf(&raw, "%d:%s", len(part), part)
	}

	sum := sha256.Sum256([]byte(raw.String()))
	return hex.EncodeToString(sum[:])
}
