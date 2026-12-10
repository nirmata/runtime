package reporter

import (
	"strings"
	"testing"
	"time"

	"github.com/nirmata/runtime/pkg/runtimeevent"
)

// baseFinding is the reference finding the fingerprint tables mutate.
func baseFinding() Finding {
	return Finding{
		PolicyName: "block-egress",
		PolicyUID:  "policy-uid-1",
		Behavior:   "network",
		Result:     ResultFail,
		Message:    "egress to 1.2.3.4 denied",
		Pod: runtimeevent.PodIdentity{
			UID:       "pod-uid-1",
			Namespace: "default",
			Name:      "app-1",
			Container: "app",
			NodeName:  "node-a",
		},
		Net:       &NetSummary{DestIP: "1.2.3.4", DestHost: "api.example.com"},
		Timestamp: time.Date(2026, 7, 27, 10, 0, 0, 0, time.UTC),
	}
}

func TestFingerprintIsStable(t *testing.T) {
	f := baseFinding()
	want := f.Fingerprint()

	if got := f.Fingerprint(); got != want {
		t.Errorf("Fingerprint() is not deterministic: %q then %q", want, got)
	}
	if len(want) != 64 {
		t.Errorf("Fingerprint() length = %d, want 64 hex chars", len(want))
	}

	// Fields that must NOT participate: two occurrences of the same policy
	// hitting the same destination from the same pod are one finding.
	for _, tc := range []struct {
		name  string
		mutat func(*Finding)
	}{
		{"message", func(f *Finding) { f.Message = "totally different message" }},
		{"timestamp", func(f *Finding) { f.Timestamp = f.Timestamp.Add(time.Hour) }},
		{"result", func(f *Finding) { f.Result = ResultWarn }},
		{"policyName", func(f *Finding) { f.PolicyName = "renamed" }},
		{"podName", func(f *Finding) { f.Pod.Name = "app-2" }},
	} {
		t.Run("ignores_"+tc.name, func(t *testing.T) {
			mutated := baseFinding()
			tc.mutat(&mutated)
			if got := mutated.Fingerprint(); got != want {
				t.Errorf("Fingerprint() changed after mutating %s: %q != %q", tc.name, got, want)
			}
		})
	}
}

func TestFingerprintIsUniquePerIdentity(t *testing.T) {
	tests := []struct {
		name  string
		mutat func(*Finding)
	}{
		{"policyUID", func(f *Finding) { f.PolicyUID = "policy-uid-2" }},
		{"podUID", func(f *Finding) { f.Pod.UID = "pod-uid-2" }},
		{"behavior", func(f *Finding) { f.Behavior = "exec" }},
		{"target", func(f *Finding) { f.Target = "api.other.com" }},
		{"netDestIP", func(f *Finding) { f.Net.DestIP = "5.6.7.8" }},
		{"netDestHost", func(f *Finding) { f.Net.DestHost = "api.other.com" }},
		{"netAbsent", func(f *Finding) { f.Net = nil }},
		{"processComm", func(f *Finding) { f.Process = &ProcessSummary{Comm: "curl"} }},
		{"dnsQName", func(f *Finding) { f.DNS = &DNSSummary{QName: "api.openai.com"} }},
	}

	base := baseFinding().Fingerprint()
	seen := map[string]string{base: "base"}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := baseFinding()
			tc.mutat(&f)
			got := f.Fingerprint()
			if got == base {
				t.Errorf("Fingerprint() unchanged after mutating identity field %s", tc.name)
			}
			if other, dup := seen[got]; dup {
				t.Errorf("Fingerprint() collides between %s and %s", tc.name, other)
			}
			seen[got] = tc.name
		})
	}
}

// TestFingerprintSeparatesTargetsWithinOnePolicyAndPod covers the shape a
// counter-sourced open observation has: no destination, no comm, nothing but
// the path to tell two violations of one policy apart.
func TestFingerprintSeparatesTargetsWithinOnePolicyAndPod(t *testing.T) {
	open := func(path string) Finding {
		return Finding{
			PolicyUID: "policy-uid-1",
			Behavior:  "open",
			Target:    path,
			Pod:       runtimeevent.PodIdentity{UID: "pod-uid-1"},
		}
	}

	if a, b := open("/etc/shadow").Fingerprint(), open("/etc/passwd").Fingerprint(); a == b {
		t.Errorf("distinct paths share a fingerprint: %q", a)
	}
	if a, b := open("/etc/shadow").Fingerprint(), open("/etc/shadow").Fingerprint(); a != b {
		t.Errorf("the same path yields two fingerprints: %q != %q", a, b)
	}
}

// TestFingerprintEncodingIsUnambiguous covers a target that carries whatever
// bytes a delimited encoding would use to separate fields: a path and a comm
// are both attacker-influenced, so shifting the boundary between them must not
// let one finding wear another's fingerprint.
func TestFingerprintEncodingIsUnambiguous(t *testing.T) {
	f := func(target, comm string) Finding {
		return Finding{
			PolicyUID: "policy-uid-1",
			Behavior:  "open",
			Target:    target,
			Pod:       runtimeevent.PodIdentity{UID: "pod-uid-1"},
			Process:   &ProcessSummary{Comm: comm},
		}
	}

	if a, b := f("/a", "b|||c").Fingerprint(), f("/a|||b", "c").Fingerprint(); a == b {
		t.Errorf("a shifted field boundary yields the same fingerprint: %q", a)
	}
	if a, b := f("/a\x00b", "").Fingerprint(), f("/a", "b").Fingerprint(); a == b {
		t.Errorf("a NUL in the target yields the same fingerprint as a split field: %q", a)
	}
}

func TestNormalizeResult(t *testing.T) {
	tests := []struct{ in, want string }{
		{"", ResultFail},
		{"fail", ResultFail},
		{"WARN", ResultWarn},
		{" warn ", ResultWarn},
		{"pass", ResultFail},
		{"anything", ResultFail},
	}
	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			if got := normalizeResult(tc.in); got != tc.want {
				t.Errorf("normalizeResult(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

// These vectors are the contract for anything else that derives the same
// identity from a finding's argv.
func TestExecOperand(t *testing.T) {
	tests := []struct {
		argv []string
		want string
	}{
		{[]string{"/bin/sh", "/usr/local/bin/npx", "-y", "@modelcontextprotocol/server-filesystem", "/data"}, "@modelcontextprotocol/server-filesystem"},
		{[]string{"/usr/local/bin/uvx", "mcp-server-git", "--repository", "/src"}, "mcp-server-git"},
		{[]string{"python3", "-m", "vllm.entrypoints.openai.api_server"}, "vllm.entrypoints.openai.api_server"},
		{[]string{"curl", "https://x.io/a?nonce=1"}, ""},
		{[]string{"/bin/sh", "-c", "echo hi"}, ""},
		{[]string{"backup", "--ts=1733500000"}, ""},
		{[]string{"sleep", "30"}, ""},
		{[]string{}, ""},
		{nil, ""},
		{[]string{"npx"}, ""},
		{[]string{"npx", strings.Repeat("a", 129)}, ""},
		{[]string{"npx", strings.Repeat("a", 128)}, strings.Repeat("a", 128)},
		{[]string{"tool", "sk-abcdefghijklmnop"}, Redacted},
	}
	for _, tc := range tests {
		if got := ExecOperand(tc.argv); got != tc.want {
			t.Errorf("ExecOperand(%q) = %q, want %q", tc.argv, got, tc.want)
		}
	}
}

func TestFingerprintIncludesTheExecOperandOnlyWhenPresent(t *testing.T) {
	exec := func(argv string, operand string) Finding {
		return Finding{
			PolicyUID: "policy-uid-1",
			Behavior:  "exec",
			Target:    "/usr/local/bin/npx",
			Pod:       runtimeevent.PodIdentity{UID: "pod-uid-1"},
			Process:   &ProcessSummary{Comm: "npx", Argv: argv, Operand: operand},
		}
	}

	a := exec("npx -y @scope/a", "@scope/a").Fingerprint()
	b := exec("npx -y @scope/b", "@scope/b").Fingerprint()
	if a == b {
		t.Errorf("distinct operands share a fingerprint: %q", a)
	}
	if got := exec("npx -y @scope/a --port 41234", "@scope/a").Fingerprint(); got != a {
		t.Errorf("per-run arguments changed the fingerprint: %q != %q", got, a)
	}
	if exec("sleep 30", "").Fingerprint() != exec("sleep 60", "").Fingerprint() {
		t.Error("argv without an operand split the finding")
	}
	if exec("", "").Fingerprint() != exec("sleep 30", "").Fingerprint() {
		t.Error("an argv-less finding and one with no operand do not merge")
	}
}
