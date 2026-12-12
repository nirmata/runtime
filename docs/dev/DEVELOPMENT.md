# Development guide

How to build, test, and validate kyverno-runtime locally.

## Prerequisites

| Tool | Notes |
| --- | --- |
| Go | Version from `go.mod` (`go 1.26.0`). [Install Go](https://golang.org/doc/install) |
| Docker | Image builds and the BPF builder container |
| kind | Local cluster: `go install sigs.k8s.io/kind@latest` |
| kubectl | [Install kubectl](https://kubernetes.io/docs/tasks/tools/) |
| Helm 3+ | The chart in `charts/kyverno-runtime/` |
| Chainsaw | `v0.2.15` (pinned as `CHAINSAW_VERSION` in the Makefile) |
| golangci-lint | `v2.11.4` in CI |
| ko | `v0.17.1` in CI |
| Node | `npx` runs `markdownlint-cli2` |

Everything that touches the kernel — attaching programs, draining observation maps, the BPF
smoke test — needs a Linux host. The unit suites, `go build`, and the lint targets all run on
macOS; the kernel-bound tests skip themselves there.

## Build and test targets

| Target | Purpose |
| --- | --- |
| `make build` | `fmt` + `lint`, then build `./cmd/kyverno-runtime` |
| `make fmt` | `gofmt -l -w .` |
| `make lint` | `golangci-lint run ./...` |
| `make lint-docs` | `markdownlint-cli2` over every tracked markdown file |
| `make helm-verify` | `helm lint`, then template the chart with defaults and with the toggles flipped |
| `make helm` | `helm-verify`, then package the chart into `dist/` |
| `make helm-push` | `make helm`, then `helm push` the package to `CHART_REGISTRY` |
| `make test` | Alias for `test-unit` |
| `make test-unit` | `go test -race ./...` |
| `make test-chainsaw` | CRD schema and admission conformance; needs a cluster with the CRDs applied, no daemon |
| `make test-e2e` | Full Chainsaw e2e suite, LSM tests included; needs a host booted with `lsm=...,bpf` |
| `make test-e2e-gate` | Install gate only: image builds, chart installs, DaemonSet Ready, policies accepted |
| `make test-e2e-egress` | Egress allow/deny enforcement behavior |
| `make test-e2e-protocol` | Application-protocol allow/deny enforcement behavior |
| `make test-e2e-lsm` | `open`/`exec` enforcement behavior, through BPF-LSM where the kernel offers it and the `fmod_ret` fallback otherwise |
| `make test-bpf-verify` | Loads every committed BPF object and prints the verifier log on rejection; needs Linux and root |
| `make test-bpf-smoke` | Map round trips and program attach against a live kernel; needs Linux and root |
| `make smoke-quickstart` | Alias for `test-e2e-gate` |
| `make premerge-smoke` | `build` + `kind-install` + `smoke-quickstart` |
| `make run` | `go run ./cmd/kyverno-runtime` |
| `make ko-build` | Build the image locally with ko |
| `make ko-push` | Build and push a multi-arch image |
| `make kind` | Create a kind cluster, then `kind-install` |
| `make kind-load-image` | Load the locally built image into the kind cluster |
| `make kind-install` | `ko-build` + `kind-load-image` + `kind-install-manifests` |
| `make kind-install-prebuilt` | Same, reusing an image already in local Docker |
| `make kind-install-manifests` | Apply the CRDs and `helm upgrade --install` the chart |
| `make kind-push-collector` | End-to-end push sink check: runs the dev collector on the host, points the daemon at it, and confirms a finding round-trips |
| `make kind-push-collector-stop` | Stop the collector process `make kind-push-collector` started |
| `make test-e2e-install` | `kind-install` + `test-e2e` |
| `make test-e2e-install-prebuilt` | `kind-install-prebuilt` + `test-e2e` |
| `make generate-crds`, `make verify-crds` | Regenerate the CRDs from `api/v1alpha1`, or fail on drift |
| `make generate-bpf`, `make verify-bpf` | Regenerate the BPF objects from the C sources under `bpf/`, or fail on drift |
| `make bpf-builder-image` | Build the pinned-clang container `generate-bpf` runs in |
| `make generate-client`, `make generate-listers`, `make generate-informers` | Regenerate `pkg/client/` |

`make run` starts the root command, which prints usage. The daemon is
`kyverno-runtime daemon`, and it requires the `NODE_NAME` environment variable, so running it
outside a pod means setting that yourself.

## Local workflow

```bash
git checkout -b feature/my-change
make build      # fmt, lint, compile
make test       # unit suites with -race
```

For anything that touches the managers, the collector, the monitor, or the reporter, validate on
a cluster before finishing:

```bash
make kind             # first time: create the cluster and install
make kind-install     # subsequent iterations: rebuild, reload, upgrade
make smoke-quickstart # install gate
make test-e2e-egress  # egress enforcement behavior
make test-e2e-protocol # protocol enforcement behavior
```

`make kind-install` rebuilds and reloads the image every time. Running only the Chainsaw suites
validates whatever image was loaded last.

### Validating event source availability

The chart supplies `POD_NAMESPACE` and `DAEMONSET_NAME` and grants read access to DaemonSets.
Custom daemon manifests must supply the same identity and permissions for expected-node
discovery; otherwise relevant monitor policies report `EventSourcesAvailable=Unknown`.

After `make kind-install`, create a monitor policy with exec and DNS behaviors, then inspect
`status.nodes[*].eventSources`, `EventSourcesAvailable`, and the daemon's
`nirmata_runtime_source_available` metrics. In an isolated kind cluster, temporarily removing
the daemon's BPF privileges exercises constructor failures without a production fault flag;
restore its exact security context and wait for rollout before checking recovery. Constructor
failures require restarting the daemon, while reader failures are covered by the collector's
deterministic retry tests. Dependency tests cover every behavior's poll or ring-buffer producer,
empty rules, expression-backed rules, and internal specs without a defaulted mode. The placement
tests cover pending target affinity, DaemonSet ownership,
rollout deduplication, deletion, and unobserved placement generations.

### Validating the push sink

`hack/pushsink-testcollector` is a dev-only test double for the findings push sink
(`pkg/pushsink`): a standalone gRPC server you run locally to watch the daemon's mTLS handshake,
backoff, and drop-oldest queue paths on the wire. It is not a reference collector for production.

Generate a throwaway CA and a server and client certificate, then run the collector against them:

```bash
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
  -subj "/CN=pushsink-test-ca" -keyout ca.key -out ca.crt

openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
  -keyout server.key -out server.csr
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -days 1 -copy_extensions copy -out server.crt

openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -subj "/CN=kyverno-runtime-daemon" -keyout client.key -out client.csr
openssl x509 -req -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -days 1 -out client.crt

go run ./hack/pushsink-testcollector \
  --listen :9444 --tls-cert server.crt --tls-key server.key --tls-client-ca ca.crt
```

The server certificate needs a subject alternative name because Go's TLS client verifies the
server against it, not the certificate's common name; `-copy_extensions copy` carries the `-addext`
SAN from the certificate request into the certificate `x509 -req` issues, which otherwise drops it.
The client certificate needs no SAN: the collector's `RequireAndVerifyClientCert` checks the
certificate chain, not a hostname.

Point a daemon at it with the `--push-target`, `--push-tls-ca`, `--push-tls-cert`, and
`--push-tls-key` flags (or the chart's equivalent Helm values), using `ca.crt`, `client.crt`, and
`client.key` from above.

Add `--refuse-after 10` to fail the stream once the collector has accepted 10 findings, which
drives the daemon's reconnect backoff and its `nirmata_runtime_events_dropped_total{source="pushsink",reason="queue_full"}`
counter. Add `--delay 500ms` to sleep before every read, which exercises live-stream backpressure
instead.

For an end-to-end check with no manual cert juggling, run `make kind-push-collector`. It generates
the certificates above, builds and starts the collector as a background process on the host (so
iterating on it needs no image rebuild or reload), points the daemon in kind at it over
`PUSH_HOST:9444` (`PUSH_HOST` defaults to `host.docker.internal`, which Docker Desktop resolves
from every container it runs; override it, for example to the docker bridge gateway IP, on a
Linux setup where that name is not resolved from pods), and confirms at least one finding
round-trips by polling the collector's log. Stop the background collector with
`make kind-push-collector-stop`.

Documentation-only changes need `make lint-docs`, not `make build` or `make test`.

Commits are signed: `git commit -s`.

## Test layout

`test/chainsaw/` — CRD schema and admission conformance. It needs `charts/kyverno-runtime/crds`
applied to a cluster and nothing else: no image, no daemon, no eBPF-capable kernel. Everything
asserted there is decided by the apiserver from the generated OpenAPI schema and its CEL rules.
`runtimepolicy-valid/` holds manifests that must be accepted, `runtimepolicy-invalid/` those that
must be rejected. Config: `test/chainsaw/.chainsaw.yaml`.

`test/e2e/` — needs the chart installed on a kind cluster. Config: `test/e2e/.chainsaw.yaml`; the
cluster shape it expects is `test/e2e/kind-config.yaml`.

| Directory | What it covers | In `make test-e2e` |
| --- | --- | --- |
| `install-gate/` | Image builds, chart installs, DaemonSet Ready, policies accepted. Asserts nothing about eBPF. | yes |
| `egress-enforce/` | Default-deny with a single allow-listed pod IP: the allowed target stays reachable **and** the denied one does not. | yes |
| `dispatch-only/lsm-enforce/` | `open` and `exec` deny/allow, through whichever hook set the host offers. | yes |
| `bpfverify_test.go` | Go test that loads every committed BPF object into the kernel. Skips off-Linux and without root. | no, run it with `make test-bpf-verify` |
| `bpfsmoke_test.go` | Go test that programs the maps and attaches the programs. Skips off-Linux and without root. | no, run it with `make test-bpf-smoke` |

`open` and `exec` enforce on any host that can load the programs: through the BPF-LSM hooks
where `bpf` appears in `/sys/kernel/security/lsm`, and through `fmod_ret` on
`security_file_open` otherwise. The daemon does not take either from the file alone: at startup
it attaches the suggested hook type, performs one controlled open and exec, and keeps the type
only if the kernel's run counter shows its programs executed, falling back to the other otherwise
(`docs/dev/DESIGN.md`, "Attach success is not proof"). GitHub-hosted `ubuntu-latest` reports
`lockdown,capability,landlock,yama,apparmor,ima,evm` — no `bpf` — so hosted lanes enforce through
the fallback. Such a kernel still *accepts* a BPF-LSM attach and never calls the program;
`TestExecutedMatchesActiveLSMList` (`pkg/bpf/openexec`, root) attaches both hook types there and
asserts exactly that: the BPF-LSM programs do not execute, the `fmod_ret` one does. What hosted
lanes cannot cover is BPF-LSM *enforcing*: an exec is matched against both rule sets on BPF-LSM and
against `exec` alone on the fallback. Docker Desktop's LinuxKit VM does boot with BPF-LSM, so a
developer machine covers that, and the same test expects both hook types to execute there.

Network egress enforcement and observation require only a cgroup v2 host and BPF support; a
stock kind cluster on a Linux host qualifies.

Run one directory directly:

```bash
chainsaw test --config test/e2e/.chainsaw.yaml --test-dir test/e2e/egress-enforce/
```

Keep resources around to inspect a failure, then clear them before rerunning — a stale Pod or
`RuntimePolicy` causes immutable-field patch failures and false negatives:

```bash
chainsaw test --config test/e2e/.chainsaw.yaml --test-dir test/e2e/egress-enforce/ --skip-delete
kubectl -n kyverno-runtime logs -l app.kubernetes.io/name=kyverno-runtime --tail=400
kubectl get reports -A
kubectl delete runtimepolicy --all
```

## Two Go modules

`pkg/proto/finding` (the generated `finding.pb.go` / `finding_grpc.pb.go` wire contract that
`pkg/pushsink` sends findings over) is its own Go module, module path
`github.com/nirmata/runtime/pkg/proto/finding`, with its own `go.mod`/`go.sum` depending on
nothing but `google.golang.org/protobuf` and `google.golang.org/grpc`. This is why `go build ./...`
and `go test ./...` at the repo root never touch it: a nested `go.mod` is a hard module boundary,
and Go excludes everything below it from the root module's package tree.

The root `go.mod` requires `github.com/nirmata/runtime/pkg/proto/finding` like any external module
and pairs it with `replace github.com/nirmata/runtime/pkg/proto/finding => ./pkg/proto/finding`, so
`pkg/pushsink` and `hack/pushsink-testcollector` resolve it from this checkout instead of a
published tag. Build, vet, and test the submodule from inside it:

```bash
cd pkg/proto/finding
go build ./...
go vet ./...
go test ./...
```

The split exists so a consumer that only wants the wire contract (for example a gRPC server
implementing `finding.FindingServiceServer`) can depend on just that module, without pulling in
this repo's BPF/Kubernetes/kyverno-sdk dependency graph. There is no root-level `go.work`: it would
make `go build ./...` reach across both modules for local development, but CI and any external
consumer resolve the submodule only through the `replace` directive, and a `go.work` file changes
`go` command behavior for everyone under it unless `GOWORK=off` is set — a divergence between local
and CI/consumer resolution that isn't worth the convenience.

## Generated artifacts

Every committed generated file must be reproducible by a pinned toolchain from committed source,
and CI checks it.

- **CRDs** (`charts/kyverno-runtime/crds/`): `make generate-crds` runs `controller-gen` at the
  version pinned in the Makefile, which stamps itself into a version annotation on every CRD — an
  unpinned run makes that annotation flap. `make verify-crds` fails on any diff.
- **BPF objects** (`pkg/bpf/*/*_bpfe*.{go,o}`): `make generate-bpf` compiles the `bpf/*/*.c`
  sources inside `hack/bpf-builder`, whose pinned clang is the reproducibility contract; the
  container runs as the invoking user so nothing ends up root-owned. `make verify-bpf` fails on
  any byte difference. Never hand-edit `*_bpfel.go`, `*_bpfeb.go`, or `.o` files — add
  `bpf/<pkg>/*.c` with a `go:generate` line in `pkg/bpf/<pkg>` instead.
  - The kernel type definitions live in one shared, hand-maintained
    `bpf/include/vmlinux.h`, pulled in via `-I../../../bpf/include`. It is committed, never generated
    or gitignored, and stays minimal: add only the types and fields your program reads (CO-RE
    relocations tolerate the missing rest).
  - Editing that shared header changes the size of committed `.o` files for programs that did
    not change, because clang emits BTF only for the types a program references. Before pushing
    such a diff, prove it is BTF-only: `llvm-objdump -d` the old and new objects (the builder
    image ships `llvm-objdump-19`) and state in the PR whether the instruction stream changed
    or only BTF.
  - Before you copy a constant or struct into a second program, put it in a header under
    `bpf/lib/` and include it from both. A program reaches `bpf/lib/` through
    `-I../../../bpf/lib` on its `go:generate` line. `bpf/lib/decision.h` includes nothing, so
    that programs built on `vmlinux.h` and programs built on `linux/bpf.h` can both include it;
    keep it that way.
  - Every new BPF program must be registered in the verifier lane: add an entry with an
    instruction budget to the table in `test/e2e/bpfverify_test.go`, which `make test-bpf-verify`
    and the `BPF verifier smoke` CI job load-test on a real kernel.
- **Typed client** (`pkg/client/`): `make generate-client`, `make generate-listers`,
  `make generate-informers`.

## CI workflows

Four workflows in `.github/workflows/`. Each job name says whether it is an assertion (it fails
when the product misbehaves) or a gate (it fails when the build or install breaks).

### `ci.yml`

Runs on pushes to `main`, pull requests targeting `main`, and manual dispatch.

| Job | Kind | What it runs |
| --- | --- | --- |
| `Build & Unit Test` | assertion | `go build ./...`, `make test-unit`, plus `go build`/`go vet`/`go test` for the `pkg/proto/finding` submodule |
| `Assert: format, lint and vet` | assertion | `gofmt -l`, golangci-lint (root and `pkg/proto/finding`), `markdownlint-cli2`, `go vet ./...` |
| Helm and CRD drift | gate | `make helm-verify`, `make verify-crds` |
| BPF object drift | gate | `make verify-bpf` |
| CRD conformance | assertion | `make test-chainsaw` on a bare kind cluster |
| BPF verifier smoke | assertion | Kernel preconditions, then `make test-bpf-verify` and `make test-bpf-smoke` as root |
| Egress and protocol enforcement | assertion | `make kind-install`, `make test-e2e-gate`, `make test-e2e-egress`, `make test-e2e-protocol` |
| Open/exec enforcement | assertion | `make test-bpf-verify`, `make test-bpf-smoke`, `make kind-install-prebuilt`, `make test-e2e-lsm`. Runs on every PR against `ubuntu-latest`, which exercises the `fmod_ret` fallback; pass `lsm_runner` on `workflow_dispatch` to point it at a runner booted with `lsm=...,bpf` and cover the BPF-LSM hooks instead |

`Build & Unit Test` is the required status check in the repository ruleset for `main`, matched by
job name. Renaming it leaves pull requests permanently unmergeable with no failure anywhere to
explain why; if it is renamed, the ruleset changes in the same commit.

### `nightly.yml`

Runs on a nightly schedule and manual dispatch. `lsm-behavior` duplicates the job of the same
name in `ci.yml`, which since it no longer needs a dedicated runner also runs on every PR.
`egress-load` has no job-level counterpart in `ci.yml`: it mirrors `test-e2e-egress-load`, a
`workflow_dispatch`-gated step inside `ci.yml`'s always-on `e2e-egress` job. Both are duplicated
here rather than shared because `ci.yml`'s triggers are not factored for reuse and this workflow's
schedule must not put every hosted PR job on a nightly cadence it does not need.

| Job | Kind | What it runs | Runner |
| --- | --- | --- | --- |
| `lsm-behavior` | assertion | `make test-bpf-verify`, `make test-bpf-smoke`, `make kind-install-prebuilt`, `make test-e2e-lsm` | `ubuntu-latest` |
| `egress-load` | assertion | `make kind-install`, `make test-e2e-egress-load` (k6) | `ubuntu-latest` |

**Optional: covering the BPF-LSM hooks.** On a hosted runner these lanes exercise the `fmod_ret`
fallback, because no GitHub-hosted kernel is booted with `bpf` in `/sys/kernel/security/lsm` (see
the BPF-LSM section above). The `BPF_PROG_TYPE_LSM` hooks stay uncovered, and the two hook sets do
not enforce identically — an exec is matched against both rule sets on BPF-LSM and against `exec`
alone on the fallback, so a `spec.open.deny` path is only unexecutable on a BPF-LSM node. To cover
them:

1. Provision a Linux host (or VM) booted with `bpf` present in `/sys/kernel/security/lsm` — set
   via the `lsm=` kernel boot parameter, for example `lsm=lockdown,capability,landlock,yama,apparmor,bpf`.
2. Register it as a GitHub Actions self-hosted runner
   ([docs](https://docs.github.com/en/actions/hosting-your-own-runners)) with a custom label.
3. Run `ci.yml` via `workflow_dispatch` with `lsm_runner` set to that label. Setting
   `NIRMATA_RUNTIME_REQUIRE_BPF_LSM=1` turns the LSM-only skips in `make test-bpf-verify` into
   failures, so a runner that does not qualify says so instead of reporting green.

`egress-load` needs no special runner: it is dispatch-gated in `ci.yml` only because a k6 load run
is slower than the correctness suite it would otherwise join, not because hosted runners lack
something it needs.

**A red nightly is release-blocking.** `release.yml`'s `nightly-gate` job queries the most recent
completed run of this workflow on `main` via the GitHub API and fails the release if it is not
`success` — including if no completed run exists yet, so a repository that has never registered
the LSM runner cannot tag a release either. See `release.yml` below.

### `release.yml`

Runs on tag pushes (`v*`):

- `nightly-gate` queries the most recent completed run of `nightly.yml` on `main` and fails the
  release if it did not succeed (or does not exist). This is the actual enforcement behind "a red
  nightly blocks a release" — not a documented expectation, a status this workflow checks itself.
- `lint-test` gates everything downstream: `gofmt`, `make lint`, `make lint-docs`, a build of
  `./cmd/kyverno-runtime`, `make test`, and the same drift checks the PR lane runs —
  `make verify-crds` and `make verify-bpf` — so a tag cannot ship CRDs or BPF bytecode that
  have drifted from their committed source.
- `publish-candidate` needs both `lint-test` and `nightly-gate`, and pushes
  `ghcr.io/nirmata/kyverno-runtime:candidate-<sha>` for `linux/amd64,linux/arm64`.
- `release-e2e` pulls that candidate, installs it into kind with `make kind-install-prebuilt`,
  and runs `make test-e2e-gate` and `make test-e2e-egress`. BPF-LSM `open`/`exec` behavior is
  not covered, for the same reason it is not covered in `ci.yml`: hosted runners are not booted
  with `lsm=...,bpf`.
- `promote-image` retags the tested digest with the git tag using
  `docker buildx imagetools create`, so the released image is the exact artifact e2e ran
  against and the manifest list keeps both platforms. There is no `latest` tag. It then signs
  the image keyless with cosign (by digest, via GitHub OIDC), generates an SPDX SBOM for each
  platform manifest, attaches both to their respective platform images with
  `cosign attach sbom`, and attests build provenance with `actions/attest-build-provenance`.
- Derives the chart version from the tag (`v0.2.0` → `0.2.0`), updates
  `charts/kyverno-runtime/Chart.yaml` `version` and `appVersion`, then runs `helm lint` and
  `helm package`.
- Pushes the packaged chart to `oci://ghcr.io/nirmata/charts`, which resolves to
  `ghcr.io/nirmata/charts/kyverno-runtime` and keeps the chart package separate from the
  `ghcr.io/nirmata/kyverno-runtime` image package, then signs the chart digest with cosign
  and attests its build provenance the same way as the image.
- `publish-release` waits on both `promote-image` and `publish-chart`, then creates the
  GitHub Release for the tag with both platform SBOMs attached as assets. Gating the release
  page on both jobs means it only appears once every supply-chain artifact it links actually
  exists.

### Publishing a chart by hand

`make helm` packages into `dist/`; `make helm-push` publishes it. Both read `version` and
`appVersion` from `Chart.yaml` and accept an override, so a release can be cut without
editing the file:

```bash
helm registry login ghcr.io -u <username>
make helm-push CHART_VERSION=0.1.0 CHART_APP_VERSION=v0.1.0
```

`appVersion` is the image tag the DaemonSet pulls when `image.tag` is unset. Point it at a
tag that exists in `ghcr.io/nirmata/kyverno-runtime`, or the chart installs and every daemon
pod then fails `ImagePullBackOff`.

A chart pushed from a private repository is a private GHCR package: `helm install` returns
401 or 404 for anyone who has not run `helm registry login`. Make the package public in its
GHCR settings to publish it, or document the login step for consumers.

Override `CHART_REGISTRY` to publish somewhere else, which is also how to rehearse the push
against a local registry:

```bash
docker run -d -p 5000:5000 registry:2
make helm-push CHART_REGISTRY=oci://localhost:5000/nirmata/charts
```

### `ghcr-candidate-cleanup.yml`

Prunes the `candidate-<sha>` tags `release.yml` produces. Weekly schedule and manual
dispatch: deletes older `candidate-*` container versions from GHCR,
keeping a configurable number of the newest, with a `dry_run` mode for preview.

All actions are pinned to commit hashes with the semantic version as a trailing comment. To
update one, replace the hash in every workflow that uses it and keep the comment in sync.

## Project structure

```text
kyverno-runtime/
├── cmd/kyverno-runtime/     # main, root command, and the daemon subcommand
├── api/v1alpha1/            # the RuntimePolicy CRD types
├── pkg/                     # see the package map in Agents.md
├── charts/kyverno-runtime/  # Helm chart: DaemonSet, RBAC, and crds/
├── hack/bpf-builder/        # pinned-clang container used by generate-bpf
├── test/chainsaw/           # CRD schema and admission conformance
├── test/e2e/                # cluster e2e suites plus the BPF smoke test
├── examples/                # runnable scenario manifests, validated in CI
├── docs/users/              # user documentation
├── docs/dev/                # this guide and DESIGN.md
└── Makefile
```

The one-line-per-package index is the package map in [Agents.md](../../Agents.md); read it before
deciding where new code goes. [DESIGN.md](DESIGN.md) has the architecture behind it.

## Code conventions

### Naming

- Files and packages use `snake_case`.
- Exported types and functions use `PascalCase`.
- Interface names end with `-er` (`Source`, `Sink`, `Compiler`).

### Testing

- Unit tests live in the same package as the code, `*_test.go`.
- Tests are table-driven, stdlib `testing` plus `github.com/google/go-cmp/cmp` for struct diffs.
  No testify.
- Inject time (`Clock func() time.Time`) and filesystem roots (`procRoot`). Never sleep in a test
  and never touch the real `/proc`. Kernel-touching code goes behind the managers' seam
  interfaces so its bookkeeping is testable off-kernel.
- Cluster-level tests are Chainsaw suites under `test/`.

### Error handling

- Wrap errors: `fmt.Errorf("context: %w", err)`.
- Anything a user authored that cannot be honored must reach a `V(0)` log **and** a status
  condition. "Silently skipped" is the forbidden failure mode.
- Do not add a `recover()` barrier around library or internal calls — a panic there is a bug and
  should surface. `utils.Guard` belongs at fan-out boundaries only.

### Documentation

- The default is no comment. Write one where a competent reader of the code would
  still get it wrong — a non-blocking handoff, a padding-free BPF map key, a
  parameter that takes a raw value and escapes it internally.
- Never narrate history: no "no longer", "used to", "previously", no changelog
  prose, no GitHub issue or PR numbers. Git blame and the tracker hold that.
- No package doc comments. No error-handling narration. No ALL-CAPS
  MUST/NEVER/ALWAYS. A comment must carry more than the signature below it, and a
  comment block longer than the body it explains is a smell.
- When a test pins a regression, encode the *invariant* in the test name and doc
  comment, not the ticket number — the invariant outlives the tracker.
- Full rules and the review history behind them: [CLAUDE.md](../../CLAUDE.md).
- Architecture context: [DESIGN.md](DESIGN.md).

### Markdown

- `make lint-docs` must pass. Keep tables compact (`| --- | --- |`), give every fenced block a
  language, use markdown links rather than bare URLs, and avoid duplicate headings in a file.
- Every fenced `yaml` block declaring `apiVersion: runtime.nirmata.io/v1alpha1` is validated, so
  an inline snippet has to be a complete manifest with `spec.mode` set.

## Troubleshooting builds and tests

**golangci-lint failures.**

```bash
golangci-lint run ./... --fix
```

**Image build fails, or the build picks up a stale layer.**

```bash
docker system prune -a
make ko-build
```

**e2e tests fail with `ImagePullBackOff`.** The image was not loaded into the kind cluster:

```bash
make kind-load-image
kubectl -n kyverno-runtime rollout restart daemonset/kyverno-runtime
```

**Tests time out.** Raise the timeout in the relevant `.chainsaw.yaml`, or check the daemon is
healthy:

```bash
kubectl -n kyverno-runtime logs -f -l app.kubernetes.io/name=kyverno-runtime
```

**A Chainsaw assertion misbehaves.** The embedded evaluator does not support every CEL
feature — `exists(...)` in particular. Prefer portable checks such as
`contains(to_string(...), ...)` for list membership.

**Cleanup hangs on namespace or resource deletion after the assertions passed.** Capture the
assertion evidence, rerun with a controlled cleanup strategy, and treat it as an environment
issue rather than a product regression.

## Getting help

- [DESIGN.md](DESIGN.md) for architectural context.
- [Agents.md](../../Agents.md) for the package map and task workflow.
- [GitHub Issues](https://github.com/nirmata/runtime/issues).

## License

[Apache License 2.0](../../LICENSE). Contributions are accepted under the same terms.
