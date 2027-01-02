# Copyright (c) 2026 Erick Bourgeois, mediatore
# SPDX-License-Identifier: Apache-2.0
#
# All CI logic lives here (rules/github-workflows.md): workflows install tools
# and call these targets, and every target runs identically locally.

.PHONY: all help fmt fmt-check lint test deny audit openapi adr-numbers adr-numbers-test risk-ids attest-verify-check pqc-check pqc-check-test spire-pq-check spire-pq-check-test release-cache-check release-cache-check-test base-pin-check base-pin-check-test release-tag-test version-line-check version-line-check-test release-on-main release-on-main-test automerge-owner-check automerge-owner-check-test tool-pin-check tool-pin-check-test ci-apt-install ci-apt-install-test set-version-from-tag release-assets-from-tag static-base-verify image-scan jail-live-test workflow-checks check ci-preempt ci-preempt-test ci-darwin-rerun ci-darwin-rerun-test darwin-needed darwin-needed-test sbom dist dist-e2e dist-chmod image base-image guest-image guest-image-check crds e2e live-admission-test release-assets release-assets-test dist-darwin set-version set-version-test \
        kind-install kind-create kind-delete kind-down kind-spire kind-deploy kind-up \
        kind-images kind-dex kind-openbao kind-broker kind-banlieue-crds kind-e2e-entries kind-e2e-mtls kind-e2e-watcher kind-e2e-sandbox \
        kind-e2e-dex kind-e2e-teams kind-e2e kind-e2e-ci kind-e2e-logs \
        kind-spire-render kind-vtpm kind-e2e-tpm kind-e2e-x509pop kind-rehearse-migration calm-install calm-validate calm-diagrams docs docs-serve docs-clean clean manifests dist-tpm-plugin

# VERSION is substituted into the text of the set-version and release-assets recipes, so it
# may hold only digits, letters, '.' and '-'. Checked here on its unexpanded text, before any
# recipe line or $(shell) expands it. A release takes it from its tag through
# set-version-from-tag and release-assets-from-tag (scripts/release-tag.sh), never from the
# command line; RELEASE_TAG itself is read from the environment alone.
ifneq ($(filter set-version release-assets,$(MAKECMDGOALS)),)
_version_raw  := $(value VERSION)
_version_rest := $(_version_raw)
$(foreach c,0 1 2 3 4 5 6 7 8 9 a b c d e f g h i j k l m n o p q r s t u v w x y z A B C D E F G H I J K L M N O P Q R S T U V W X Y Z . -,$(eval _version_rest := $$(subst $(c),,$$(_version_rest))))
ifneq ($(strip $(_version_rest))$(filter-out 0 1,$(words $(_version_raw))),)
$(error VERSION may hold only digits, letters, '.' and '-')
endif
endif
ifeq ($(origin RELEASE_TAG),command line)
$(error RELEASE_TAG is read from the environment alone: RELEASE_TAG=vX.Y.Z make <target>)
endif

# kind: a throwaway cluster with SPIRE for the live tests (docs/guides/testing.md).
KIND_VERSION       ?= 0.33.0
# Same Kubernetes minor as the measured homelab cluster (ADR-0005 appendix); digest-pinned.
KIND_NODE_IMAGE    ?= kindest/node:v1.36.4@sha256:099e049362a1526b2db71494e1947aae99bd16290d7c895f2b7ea312e3cbfaed
# The node image's Kubernetes version, what `kind-spire-render` tells the chart engine.
KIND_K8S_VERSION   ?= 1.36.4
KIND_CLUSTER_NAME  ?= mediatore
KIND_BIN_DIR       ?= /usr/local/bin
KIND_DIR           := .kind
KIND_KUBECONFIG    := $(KIND_DIR)/kubeconfig
KIND_SA_KUBECONFIG := $(KIND_DIR)/mediatore-sa.yaml
# The vTPM behind the node (make kind-vtpm): swtpm's state, device path and EK material.
KIND_VTPM_DIR      := $(KIND_DIR)/vtpm
# What kind-e2e-ci runs; the TPM tier is run by hand where the host has the vtpm proxy module.
KIND_E2E_SUITES    ?= kind-e2e
# Empty (the default): the kind targets compile what they need, kind-images building dist/
# first and the fixture helpers going through `cargo run`. Set (KIND_PREBUILT=1, what CI's
# shards pass after downloading the kind-build job's dist/ and `make dist-chmod`): dist/ is
# taken as it is, on a linux/amd64 host, kind-images builds nothing and the helpers run
# from dist/, so a shard whose suites compile no test needs no Rust toolchain.
KIND_PREBUILT      ?=
KIND_KUBECTL       := kubectl --kubeconfig $(KIND_KUBECONFIG)
# SPIRE in kind comes from manifests rendered once (`make kind-spire-render`, the only
# target that runs helm) from the same distribution and versions as the homelab, into
# dev/kind/spire, applied with kustomize together with the TPM attestor component
# (ADR-0018) and the x509pop one (ADR-0049). Release name `spire` in namespace `spire-server` gives the controller
# manager the className `spire-server-spire`. Bump a version here, re-render, read the
# diff. SPIRE_TRUST_DOMAIN must agree with dev/kind/spire/values.yaml.
SPIRE_CHART_REPO    ?= https://spiffe.github.io/helm-charts-hardened/
SPIRE_CHART_VERSION ?= 0.31.1
SPIRE_CRDS_VERSION  ?= 0.6.1
SPIRE_KUSTOMIZATION := dev/kind/spire
SPIRE_TRUST_DOMAIN  ?= sandbox.test
SPIRE_NAMESPACE     := spire-server
SPIRE_CLASS_NAME    := spire-server-spire
# The kind OpenBao as the server's upstream authority sees it (ADR-0031; dev/kind/openbao).
KIND_OPENBAO_ADDR   := https://mediatore-openbao.mediatore-system.svc:8200
# Images: `docker` or `podman` (kind follows KIND_EXPERIMENTAL_PROVIDER). The kind tags
# are loaded into the cluster with `kind load`, never pulled, never pushed.
CONTAINER_CLI      ?= docker
MUSL_TARGET        := x86_64-unknown-linux-musl
# The cargo profile `dist` and `dist-e2e` build with. `release` is what ships; `dist-fast`
# (Cargo.toml) is the same with parallel codegen, for a kind loop on a build host.
DIST_PROFILE       ?= release
KIND_IMAGE         := ghcr.io/firestoned/mediatore:kind
# Test-only: the binary plus the testkit's dex-driver, for the Dex tier's user-side pod.
KIND_E2E_IMAGE     := localhost/mediatore-e2e:kind
# The testkit binaries `make dist-e2e` builds: the two the e2e image carries, and the
# fixture helpers the kind targets run on the host (certificates, banlieue's CRDs, the EK).
DIST_E2E_BINS      := dex-driver gateway-probe tls-fixture banlieue-crds ek-fixture
# $(call testkit,<bin>,<args>): a testkit helper, through cargo or prebuilt from dist/ (KIND_PREBUILT).
testkit             = $(if $(KIND_PREBUILT),./dist/$(1)$(if $(2), $(2)),cargo run -q -p mediatore-testkit --bin $(1)$(if $(2), -- $(2)))
# notaio in kind (ADR-0026), installed from its release manifests as an operator would:
# the version, and the SHA-256 of each manifest from the release's checksums.sha256
# (itself sigstore-signed; `cosign verify-blob` by hand after a bump, notaio's install
# guide has the identity). A bump is these three lines.
NOTAIO_VERSION         ?= 0.18.0
NOTAIO_CRDS_SHA256     := 6cf8d4e47b083906419eb888bbec9acdd82800b036f889201827b2f57744b4ec
NOTAIO_MANIFEST_SHA256 := f18e2555ce521b8ff1edee03af8ba81f8c6cd1851cc8731f7c4ef91a624df1f6

# cargo-cyclonedx, what `make sbom` installs when the host has none: an exact version,
# built with its own lockfile, in the job that uploads the release binary.
CARGO_CYCLONEDX_VERSION ?= 0.5.9

# cargo-audit, what `make audit` installs when the host has none: an exact version with its own
# lockfile, the one CI's security-scan composite is given (cargo-audit-version in build.yaml).
CARGO_AUDIT_VERSION ?= 0.22.0

# CALM (FINOS Common Architecture Language Model) configuration
# The CLI and its whole npm graph are pinned by tools/calm/package-lock.json (exact versions and
# integrity hashes) and installed with npm ci, never resolved at run time by npx. Bump it with
# `npm install --package-lock-only --ignore-scripts --save-exact @finos/calm-cli@<version>` in tools/calm.
CALM_TOOLS         := tools/calm
CALM               := $(CALM_TOOLS)/node_modules/.bin/calm
CALM_ARCH          := docs/architecture/calm/architecture.json
CALM_TEMPLATES     := docs/architecture/calm/templates/mermaid
CALM_DIAGRAMS_OUT  := docs/architecture/diagrams
CALM_PKI           := docs/architecture/calm/pki.calm.json
CALM_PKI_TEMPLATES := docs/architecture/calm/templates/pki

all: check

help: ## Show this help
	@echo 'Usage: make [target] [VAR=value ...]'
	@echo ''
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z0-9_.-]+:.*## / {printf "  %-20s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

# ----- Quality gate ----------------------------------------------------------

fmt: ## Format the workspace
	cargo fmt --all

fmt-check: ## Check formatting without writing
	cargo fmt --all -- --check

lint: ## Clippy, warnings are errors (pedantic is on via workspace lints)
	cargo clippy --workspace --all-targets --all-features -- -D warnings

test: ## Run the whole test suite (unit + dev-mode e2e), then the binary's unit tests without the dev feature
	cargo test --workspace --all-features
	@# The binary as it ships (no `dev`): the tests that pin what the feature adds run both ways.
	cargo test -p mediatore --bin mediatore

deny: ## License / advisory / source checks
	cargo deny check

audit: ## cargo-audit advisory scan (CI uses the security-scan composite action)
	@command -v cargo-audit >/dev/null 2>&1 || cargo install cargo-audit --locked --version $(CARGO_AUDIT_VERSION)
	cargo audit

openapi: ## Regenerate docs/api/openapi.json from the code (the test fails when the file is stale)
	UPDATE_OPENAPI=1 cargo test -p mediatore-api --lib openapi::tests::the_committed_file_is_the_generated_document

check: fmt lint test deny adr-numbers risk-ids pqc-check spire-pq-check workflow-checks ## The pre-commit gate: fmt + clippy + test + deny + one file per ADR number + one row per accepted-risk id + no unregistered classical crypto + SPIRE's require_pq_kem in step + the release and base-image checks

risk-ids: ## Refuse an accepted-risk id (R-NN) used by two rows of docs/security/threat-model.md section 8
	@d=$$(grep -o '^| R-[0-9]* ' docs/security/threat-model.md | sort | uniq -d | tr -d '| '); \
	  test -z "$$d" || { echo "accepted-risk ids used by two rows: $$d"; exit 1; }

adr-numbers: ## Refuse an ADR number used by two files in docs/adr (two pairs grandfathered by name)
	./scripts/check-adr-numbers.sh docs/adr

adr-numbers-test: ## Prove adr-numbers passes the tree and refuses a new duplicate and a third file on a grandfathered number
	@tmp=$$(mktemp -d); trap 'rm -f "$$tmp"/*.md; rmdir "$$tmp"' EXIT; \
	  cp docs/adr/[0-9][0-9][0-9][0-9]-*.md "$$tmp/" && \
	  ./scripts/check-adr-numbers.sh "$$tmp" >/dev/null || { echo "adr-numbers-test: the tree itself was refused"; exit 1; }; \
	  touch "$$tmp/0001-a-second-first-decision.md"; \
	  if ./scripts/check-adr-numbers.sh "$$tmp" >/dev/null; then echo "adr-numbers-test: a new duplicate passed"; exit 1; fi; \
	  rm -f "$$tmp/0001-a-second-first-decision.md"; touch "$$tmp/0049-a-third.md"; \
	  if ./scripts/check-adr-numbers.sh "$$tmp" >/dev/null; then echo "adr-numbers-test: a third 0049 passed"; exit 1; fi; \
	  echo "adr-numbers-test: ok"

pqc-check: ## Refuse a classical crypto identifier outside scripts/pqc-allowlist.txt, whose every entry names its roadmap 19 register row
	./scripts/pqc-check.sh

pqc-check-test: ## Prove pqc-check passes the tree and refuses a new classical identifier, an entry with no register row, and a stale entry
	./scripts/pqc-check-test.sh

spire-pq-check: ## Refuse drift in SPIRE's require_pq_kem between deploy/spire-pq, the kind SPIRE and the guest images (roadmap 19, K-4)
	./scripts/spire-pq-check.sh

spire-pq-check-test: ## Prove spire-pq-check passes the tree and refuses a source set to false, unset, set twice or missing
	./scripts/spire-pq-check-test.sh

workflow-checks: release-cache-check release-cache-check-test base-pin-check base-pin-check-test release-tag-test version-line-check version-line-check-test release-on-main-test automerge-owner-check automerge-owner-check-test tool-pin-check tool-pin-check-test ci-apt-install-test darwin-needed-test ci-darwin-rerun-test ci-preempt-test ## The supply-chain checks of the workflows and Dockerfiles, and their self-tests (seconds, no network)

release-cache-check: ## Refuse a cache restored on the release path: no cargo cache, actions/cache or cache-from in a job that runs on release
	python3 -I ./scripts/release-cache-check.py

release-cache-check-test: ## Prove release-cache-check passes the tree and refuses each way a release could restore a cache
	./scripts/release-cache-check-test.sh

base-pin-check: ## Refuse a container base taken by a moving tag: every FROM and base ARG of a tracked Dockerfile pinned by digest
	python3 -I ./scripts/base-pin-check.py

base-pin-check-test: ## Prove base-pin-check passes the tree and refuses a FROM or a base ARG by tag, an undeclared ARG and a stale allowance
	./scripts/base-pin-check-test.sh

release-tag-test: ## Prove a release tag reaches no shell: release-tag.sh takes vX.Y.Z[-rc.N] alone, set-version refuses any other VERSION before a recipe runs
	./scripts/release-tag-test.sh

ci-apt-install: ## Install APT_PACKAGES on a CI runner: drop the packages.microsoft.com sources nothing here installs from (a 403 there fails apt-get update), then update and install with retries
	@[ -n "$(APT_PACKAGES)" ] || { echo "ci-apt-install: set APT_PACKAGES" >&2; exit 2; }
	./scripts/ci-apt-install.sh $(APT_PACKAGES)

ci-apt-install-test: ## Prove ci-apt-install drops only the Microsoft sources, refuses a source that mixes hosts and refuses anything but a package name (dry run, no network)
	@./scripts/ci-apt-install-test.sh

release-on-main: ## Refuse a release whose commit is not on main (RELEASE_SHA from the environment; the release run passes github.sha and fetches main)
	./scripts/release-on-main.sh $(RELEASE_ON_MAIN_ARGS)

release-on-main-test: ## Prove release-on-main passes a commit on main and refuses one off it, a tag off it, an unknown commit and a malformed RELEASE_SHA or MAIN_REF
	./scripts/release-on-main-test.sh

tool-pin-check: ## Refuse a tool installed at a version chosen when it runs, in the Makefile and the workflows (the forms: scripts/tool-pin-check.sh)
	./scripts/tool-pin-check.sh

tool-pin-check-test: ## Prove tool-pin-check passes the tree, refuses each floating install form and passes the pinned ones
	./scripts/tool-pin-check-test.sh

automerge-owner-check: ## Refuse a Dependabot auto-merge workflow that takes a held major's approval from anyone but the repository owner
	./scripts/automerge-owner-check.sh

automerge-owner-check-test: ## Prove automerge-owner-check passes the tree and refuses MEMBER or COLLABORATOR in either approval filter
	./scripts/automerge-owner-check-test.sh

ci-preempt: ## Cancel the CI runs CI_PREEMPT_EVENT supersedes (push: the runs of the PR that GITHUB_SHA merged; release: main's runs but the documentation one, which deploys the site); needs gh and GH_REPO
	./scripts/ci-preempt.sh $(CI_PREEMPT_EVENT)

ci-preempt-test: ## Prove ci-preempt leaves main's documentation run on a release, and cancels the rest and a merged PR's runs (a stub gh, no network)
	./scripts/ci-preempt-test.sh

ci-darwin-rerun: ## Rerun Build run CI_DARWIN_RUN_ID's darwin job when it was cancelled for want of a macOS runner, the run is still the newest, and attempts remain; needs gh and GH_REPO
	./scripts/ci-darwin-rerun.sh $(CI_DARWIN_RUN_ID)

ci-darwin-rerun-test: ## Prove ci-darwin-rerun reruns only a darwin job not acquired by a runner, on the newest run, within its attempts (a stub gh, no network)
	./scripts/ci-darwin-rerun-test.sh

darwin-needed: ## Print build=true|false: does this run need the macOS CLI build (a pull request only when what the binary is built from changed; the changed paths on stdin)
	./scripts/darwin-needed.sh $(DARWIN_NEEDED_EVENT)

darwin-needed-test: ## Prove darwin-needed builds every event but a pull request, and a pull request only when the crates, lock, Makefile or build workflow change
	./scripts/darwin-needed-test.sh

# ----- Supply chain ----------------------------------------------------------

sbom: ## Generate CycloneDX SBOM(s) for the workspace (*.cdx.json per crate)
	@command -v cargo-cyclonedx >/dev/null 2>&1 || cargo install cargo-cyclonedx --locked --version $(CARGO_CYCLONEDX_VERSION)
	cargo cyclonedx --format json
	@echo "✓ CycloneDX SBOM(s) generated"

# ----- Artifacts ---------------------------------------------------------------

dist: ## The one static musl binary into dist/ (ADR-0014): what the server image copies with BINARY_FROM=host and what the VM image bakes in
	cargo build --locked --profile $(DIST_PROFILE) --target $(MUSL_TARGET) -p mediatore
	@mkdir -p dist
	cp target/$(MUSL_TARGET)/$(DIST_PROFILE)/mediatore dist/

dist-darwin: ## The CLI for a Mac (the same binary, every role) into dist/mediatore-darwin-arm64; runs on a macOS arm64 host, native, no cross-compile
	@test "$$(uname -s)-$$(uname -m)" = "Darwin-arm64" || { echo "dist-darwin runs on a macOS arm64 host, this is $$(uname -s)-$$(uname -m)"; exit 1; }
	cargo build --locked --release -p mediatore
	@mkdir -p dist
	cp target/release/mediatore dist/mediatore-darwin-arm64

dist-e2e: ## The testkit's dex-driver and gateway-probe (musl) into dist/, for the test-only e2e image, and its fixture helpers (tls-fixture, banlieue-crds, ek-fixture), for KIND_PREBUILT
	cargo build --profile $(DIST_PROFILE) --target $(MUSL_TARGET) -p mediatore-testkit $(addprefix --bin ,$(DIST_E2E_BINS))
	@mkdir -p dist
	cp $(addprefix target/$(MUSL_TARGET)/$(DIST_PROFILE)/,$(DIST_E2E_BINS)) dist/

# An Actions artifact drops mode bits, and COPY keeps what it finds: a job that downloaded
# dist/ runs this before an image build with BINARY_FROM=host or a kind tier with KIND_PREBUILT.
dist-chmod: ## Restore the executable bit on dist/mediatore and the dist-e2e binaries present (all of them required with KIND_PREBUILT), after a CI artifact download
	@test -f dist/mediatore || { echo "dist/mediatore missing: download the artifact into dist/ (or make dist) first"; exit 1; }
	chmod +x dist/mediatore $(if $(KIND_PREBUILT),$(addprefix dist/,$(DIST_E2E_BINS)),$(wildcard $(addprefix dist/,$(DIST_E2E_BINS))))

image: ## Build the server container image locally (the binary is compiled inside the image)
	$(CONTAINER_CLI) build -t ghcr.io/firestoned/mediatore:dev .

# The example workload (docs/guides/research-agent-walkthrough.md): python, git, curl and
# the Anthropic SDK, the agent at /usr/local/bin/research-agent; nothing of the sandbox
# machinery. Published as ghcr.io/firestoned/research-agent for the live proofs.
EXAMPLE_IMAGE ?= ghcr.io/firestoned/research-agent:dev
example-image: ## Build the example research-agent workload image (examples/research-agent)
	$(CONTAINER_CLI) build --platform linux/amd64 -t $(EXAMPLE_IMAGE) examples/research-agent
	$(CONTAINER_CLI) run --rm $(EXAMPLE_IMAGE) python3 -c 'import anthropic; print("anthropic", anthropic.__version__)'
	$(CONTAINER_CLI) run --rm $(EXAMPLE_IMAGE) sh -c 'test ! -e /usr/bin/mediatore && ! find / -xdev -perm -4000 -type f 2>/dev/null | grep -q . && echo "no mediatore binary, no setuid file"'

# Claude Code as a workload (ADR-0035, examples/claude-code): the requester's own session,
# placed by the proxy; the image carries Claude Code and the one script that points it at
# the proxy. Published beside the research agent for the live proofs.
CLAUDE_CODE_IMAGE ?= ghcr.io/firestoned/claude-code:dev
claude-code-image: ## Build the example Claude Code workload image (examples/claude-code)
	$(CONTAINER_CLI) build --platform linux/amd64 -t $(CLAUDE_CODE_IMAGE) examples/claude-code
	$(CONTAINER_CLI) run --rm $(CLAUDE_CODE_IMAGE) claude --version
	$(CONTAINER_CLI) run --rm $(CLAUDE_CODE_IMAGE) sh -c 'test ! -e /usr/bin/mediatore && ! find / -xdev -perm -4000 -type f 2>/dev/null | grep -q . && echo "no mediatore binary, no setuid file"'

# The VM base image (ADR-0067): Kairos, Debian 13 and the OS layer the two VM images share,
# nothing of mediatore's; image/base/Dockerfile. The guest and gateway images are overlays
# FROM it (VM_BASE, which defaults to BASE_IMAGE here); a site builds them on its own base
# with VM_BASE=<its image>.
BASE_IMAGE ?= ghcr.io/firestoned/mediatore-vm-base:dev
VM_BASE    ?= $(BASE_IMAGE)
# The overlays build the base first when they overlay this repository's own (a local tag
# nothing has pushed); a site's VM_BASE is pulled as it is.
VM_BASE_DEP = $(if $(filter $(BASE_IMAGE),$(VM_BASE)),base-image)
base-image: ## Build the VM base image (ADR-0067): Kairos + Debian 13 + the shared OS layer, what the guest and gateway overlays build FROM
	$(CONTAINER_CLI) build -f image/base/Dockerfile -t $(BASE_IMAGE) .

# The sandbox VM image (ADR-0023): a Kairos derivative with the guest software in the
# immutable rootfs, an overlay on VM_BASE (ADR-0067). The SPIRE agent, the plugin and the
# mediatore image are pinned by digest in image/Dockerfile. BINARY_FROM: `container`
# compiles the tree, `host` reuses dist/mediatore (make dist) as the kind tier does, `image`
# copies the binary out of MEDIATORE_IMG (the Dockerfile's pinned default when empty).
GUEST_IMAGE ?= ghcr.io/firestoned/mediatore-guest:dev
BINARY_FROM ?= container
MEDIATORE_IMG ?=
VM_IMAGE_ARGS = --build-arg BINARY_FROM=$(BINARY_FROM) --build-arg VM_BASE=$(VM_BASE) $(if $(MEDIATORE_IMG),--build-arg MEDIATORE_IMG=$(MEDIATORE_IMG))
guest-image: $(VM_BASE_DEP) ## Build the sandbox VM image, an overlay on VM_BASE (ADR-0023, ADR-0067); BINARY_FROM=host copies dist/mediatore, BINARY_FROM=image takes it from MEDIATORE_IMG
	$(CONTAINER_CLI) build -f image/Dockerfile $(VM_IMAGE_ARGS) -t $(GUEST_IMAGE) .

guest-image-check: host-table-test bundle-fetch-test ## Check the built VM image carries what ADR-0023 says, and no listener
	CONTAINER_CLI=$(CONTAINER_CLI) ./image/check.sh $(GUEST_IMAGE)

# The server image's runtime base (Dockerfile STATIC_BASE, pinned by digest) is verified
# against its publisher's keyless Sigstore signature before CI builds on it.
STATIC_BASE_IDENTITY ?= https://github.com/chainguard-images/images/.github/workflows/release.yaml@refs/heads/main
STATIC_BASE_ISSUER   ?= https://token.actions.githubusercontent.com
static-base-verify: ## Verify the Sigstore signature of the server image's pinned runtime base (cosign on PATH)
	@ref=$$(sed -n 's/^ARG STATIC_BASE=//p' Dockerfile); \
	  echo "$$ref" | grep -Eq '@sha256:[0-9a-f]{64}$$' || { echo "Dockerfile: STATIC_BASE is not pinned by digest: '$$ref'"; exit 1; }; \
	  cosign verify --certificate-identity "$(STATIC_BASE_IDENTITY)" --certificate-oidc-issuer "$(STATIC_BASE_ISSUER)" "$$ref" >/dev/null && \
	  echo "static-base-verify: $$ref signed by $(STATIC_BASE_IDENTITY)"

# grype over a built image: fails on a finding of SCAN_FAIL_ON or worse that has a fix, with
# every OpenVEX statement in .vex/ applied (none yet: release-prep's VEX loop is not ported).
# SCAN_FAIL_ON empty reports and never fails. SCAN_IMAGE takes grype's schemes, e.g.
# registry:<ref>@sha256:<digest> for a pushed image. The scanner's image is pinned by digest.
GRYPE_IMG     ?= docker.io/anchore/grype:v0.104.0@sha256:e4e8ddb34f01da61a7b25155dcd71a1851802077a564b624c61f2f534d9c9c0b
SCAN_FAIL_ON  ?= high
SCAN_IMAGE    ?=
image-scan: ## Scan SCAN_IMAGE with grype: fail on SCAN_FAIL_ON (default high) or worse with a fix available, .vex/ applied; SCAN_FAIL_ON= reports only
	@test -n "$(SCAN_IMAGE)" || { echo "set SCAN_IMAGE to an image reference"; exit 1; }
	@vex=""; for f in .vex/*.json; do [ -f "$$f" ] && vex="$$vex$${vex:+,}/src/$$f"; done; \
	  $(CONTAINER_CLI) run --rm -v "$(CURDIR)":/src:ro $(if $(filter docker,$(CONTAINER_CLI)),-v /var/run/docker.sock:/var/run/docker.sock) \
	    $(GRYPE_IMG) "$(SCAN_IMAGE)" --only-fixed $(if $(SCAN_FAIL_ON),--fail-on "$(SCAN_FAIL_ON)") $${vex:+--vex "$$vex"}

jail-live-test: ## The jail's kernel controls on this host, as root in throwaway namespaces: every ignored jail, Landlock, seccomp, nft, tmpfs and teardown test (Linux; scripts/jail-live-test.sh)
	./scripts/jail-live-test.sh

bundle-fetch-test: ## Pin the pool VM's boot-time bundle fetch (ADR-0037): the exact curl against the gateway's bundle leg, the atomic write, what it refuses
	@./image/spire-bundle-fetch-test.sh

host-table-test: ## Pin the pool VM's host table (ADR-0029): the exact render from a pool's files, names and missing inputs refused
	@./image/host-table-test.sh

# The egress gateway VM image (ADR-0028 decision 10): an overlay on the same VM base with Envoy
# (pinned by digest, the digest the kind tier runs), the authorizer, the agent, the two
# bootstrap templates and the host table; image/gateway/Dockerfile.
GATEWAY_IMAGE ?= ghcr.io/firestoned/mediatore-gateway:dev
gateway-image: $(VM_BASE_DEP) ## Build the egress gateway VM image, an overlay on VM_BASE with Envoy (ADR-0028 decision 10, ADR-0067); BINARY_FROM as for guest-image
	$(CONTAINER_CLI) build -f image/gateway/Dockerfile $(VM_IMAGE_ARGS) -t $(GATEWAY_IMAGE) .

gateway-image-check: gateway-render-check ## Check the built gateway image carries what ADR-0028 decision 8 and ADR-0027 say: both Envoys unprivileged, the relay without the agent's socket, the table, no sshd, no forwarding
	CONTAINER_CLI=$(CONTAINER_CLI) ./image/gateway/check.sh $(GATEWAY_IMAGE)

# The kind tier's Envoy bootstrap is the image's template rendered with the tier's values
# (dev/kind/gateway/envoy.env), so what the tier proves is what the image carries.
kind-gateway-envoy: ## Render dev/kind/gateway/envoy.yaml from image/gateway/envoy/gateway.yaml.in and the tier's env
	./image/gateway/render image/gateway/envoy/gateway.yaml.in dev/kind/gateway/envoy.yaml dev/kind/gateway/envoy.env

attest-verify-check: ## Every documented `gh attestation verify` names the Build workflow and a release tag, never the repository alone
	@fail=0; for f in $$(grep -rl 'gh attestation verify' docs deploy image README.md); do \
	  v=$$(grep -c 'gh attestation verify' $$f); \
	  w=$$(grep -c -- '--signer-workflow firestoned/mediatore/.github/workflows/build.yaml' $$f); \
	  r=$$(grep -c -- '--source-ref refs/tags/v' $$f); \
	  if [ $$w -lt $$v ] || [ $$r -lt $$v ]; then echo "$$f: gh attestation verify without --signer-workflow and --source-ref refs/tags/v<version>"; fail=1; fi; \
	done; exit $$fail

gateway-ephemeral-test: ## Run image/gateway/ephemeral-persistent on loop devices as three boots and its refusals (ADR-0105 decision 4); needs root, cryptsetup and sfdisk: run with sudo on the build host
	@./image/gateway/ephemeral-persistent-test.sh

gateway-render-check: attest-verify-check ## Fail when dev/kind/gateway/envoy.yaml drifted from the image's template, an example env leaves a placeholder unfilled, an env file holds a key the gateway does not read, or the host table's drop counters (ADR-0070) changed a verdict
	@./image/gateway/render image/gateway/envoy/gateway.yaml.in - dev/kind/gateway/envoy.env | diff -u dev/kind/gateway/envoy.yaml - \
	  || { echo "dev/kind/gateway/envoy.yaml drifted from image/gateway/envoy/gateway.yaml.in: run make kind-gateway-envoy"; exit 1; }
	@for t in envoy/gateway.yaml.in envoy/relay.yaml.in envoy/inject.yaml.in nftables.conf.in network.in authorizer.in; do \
	  ./image/gateway/render image/gateway/$$t - image/gateway/env.example image/gateway/vm.env.example > /dev/null || exit 1; \
	done
	@r=$$(./image/gateway/render image/gateway/envoy/relay.yaml.in - image/gateway/env.example image/gateway/vm.env.example); \
	  test "$$(printf '%s\n' "$$r" | grep -c 'stat_prefix: relay_')" = 3 \
	  && printf '%s\n' "$$r" | grep -q 'upstream=bundle' && printf '%s\n' "$$r" | grep -q 'name: spire_bundle' \
	  && ! printf '%s\n' "$$r" | grep -v '^[[:space:]]*#' | grep -qi 'registry' \
	  && ./image/gateway/render image/gateway/nftables.conf.in - image/gateway/env.example image/gateway/vm.env.example | grep -q 'elements = { 3129, 3130, 3131 }' \
	  || { echo "the relay must render three listeners (SPIRE, broker, bundle: ADR-0037), no registry leg (ADR-0063 decision 4), and the host table admit 3129, 3130 and 3131"; exit 1; }
	@# The inject Envoy (ADR-0040 decision 3): off by default (the example env renders no inject port), and
	@# its bootstrap has the shape the ADR says. The assertions ignore comment lines: the comments name what is forbidden.
	@r=$$(./image/gateway/render image/gateway/envoy/inject.yaml.in - image/gateway/env.example image/gateway/vm.env.example | grep -v '^[[:space:]]*#'); \
	  test "$$(printf '%s\n' "$$r" | grep -c '^    - name: inject$$')" = 1 \
	  && printf '%s\n' "$$r" | grep -q 'require_client_certificate: true' && printf '%s\n' "$$r" | grep -q 'tls_minimum_protocol_version: TLSv1_3' \
	  && printf '%s\n' "$$r" | grep -q 'prefix: "spiffe://sandbox.home.example/banlieue/claim/"' \
	  && printf '%s\n' "$$r" | grep -q 'domains: \["api.upstream.example.com"\]' && printf '%s\n' "$$r" | grep -q 'sni: api.upstream.example.com' \
	  && printf '%s\n' "$$r" | grep -q 'mode: inject' && printf '%s\n' "$$r" | grep -q 'failure_mode_allow: false' \
	  && printf '%s\n' "$$r" | grep -q 'pipe: { path: /run/mediatore-gateway/inject/inject.sock }' \
	  && printf '%s\n' "$$r" | grep -q 'suppress_envoy_headers: true' && printf '%s\n' "$$r" | grep -q 'REQ_WITHOUT_QUERY(:PATH)' \
	  && printf '%s\n' "$$r" | grep -q 'max_stream_duration: { max_stream_duration: 3600s }' \
	  && printf '%s\n' "$$r" | grep -qx '                          response_headers_to_remove: \["x-mediatore-refusal"\]' \
	  && ! printf '%s\n' "$$r" | grep -Eq 'request_headers_to_(add|remove)|response_headers_to_add|strip_any_host_port|connect_matcher|upgrade_configs|dynamic_forward_proxy|^admin:' \
	  && ! printf '%s\n' "$$r" | grep -Eqi 'authorization|x-api-key' \
	  || { echo "the inject bootstrap must carry the claim mutual TLS, a bare-host route, TLS origination with SNI and a DNS SAN, ext_authz to the inject socket with mode inject, and no header mutation, CONNECT, strip_any_host_port or admin block (ADR-0040 decisions 3 and 4)"; exit 1; }
	@# The data plane's bounds on a source with no claim: a handshake timeout, a header timeout, an idle timeout, the overload manager's connection
	@# limit, and a tunnel no longer than the claim SVID by default. The assertions ignore comment lines.
	@d=$$(./image/gateway/render image/gateway/envoy/gateway.yaml.in - image/gateway/env.example image/gateway/vm.env.example | grep -v '^[[:space:]]*#'); \
	  printf '%s\n' "$$d" | grep -qx '        - transport_socket_connect_timeout: 5s' \
	  && printf '%s\n' "$$d" | grep -qx '                request_headers_timeout: 10s' \
	  && printf '%s\n' "$$d" | grep -qx '                common_http_protocol_options: { max_connection_duration: 900s, idle_timeout: 60s }' \
	  && printf '%s\n' "$$d" | grep -qx '        max_active_downstream_connections: 16384' \
	  && printf '%s\n' "$$d" | grep -qx '    - name: envoy.resource_monitors.global_downstream_max_connections' \
	  && grep -qx 'LimitNOFILE=65536' image/gateway/systemd/envoy-gateway.service \
	  || { echo "the data plane must time out a handshake (5s) and a CONNECT's headers (10s), close a connection with no tunnel (60s), cap its downstream connections (overload manager), set LimitNOFILE, and default TUNNEL_MAX_SECS to 900"; exit 1; }
	@# The tunnel check (ADR-0053 open question 7): the CHECK socket by default, with or without inject, and no loopback exception in the default
	@# table; loopback TCP only for an env file that names it in both keys. The assertions ignore comment lines.
	@d=$$(./image/gateway/render image/gateway/envoy/gateway.yaml.in - image/gateway/env.example image/gateway/vm.env.example | grep -v '^[[:space:]]*#'); \
	  n=$$(./image/gateway/render image/gateway/nftables.conf.in - image/gateway/env.example image/gateway/vm.env.example | grep -v '^[[:space:]]*#'); \
	  printf '%s\n' "$$d" | sed -n '/^    - name: authorizer$$/,/^    - name: destinations$$/p' | grep -qx '                    pipe: { path: /run/mediatore-gateway/check/check.sock }' \
	  && ! printf '%s\n' "$$d" | grep -Eq '127\.0\.0\.1|port_value: 9001' \
	  && printf '%s\n' "$$n" | grep -qx '  set check_tcp { type inet_service;  }' && ! printf '%s\n' "$$n" | grep -q '9001' \
	  && test "$$(printf '%s\n' "$$n" | grep -c '@check_tcp')" = 1 \
	  && printf '%s\n' "$$n" | grep -q 'elements = { 3129, 3130, 3131 } }' \
	  || { echo "by default (the example env) the data plane asks the authorizer's CHECK socket over a pipe, the host table has no loopback exception for the tunnel Envoy (check_tcp empty, port 9001 nowhere) and admits only the three relay ports (ADR-0053 open question 7)"; exit 1; }
	@d=$$(./image/gateway/render image/gateway/envoy/gateway.yaml.in - image/gateway/env.inject.example image/gateway/env.example image/gateway/vm.env.example); \
	  n=$$(./image/gateway/render image/gateway/nftables.conf.in - image/gateway/env.inject.example image/gateway/env.example image/gateway/vm.env.example); \
	  test "$$d" = "$$(./image/gateway/render image/gateway/envoy/gateway.yaml.in - image/gateway/env.example image/gateway/vm.env.example)" \
	  && test "$$(grep -c '^[A-Z]' image/gateway/env.inject.example)" = 1 && grep -qx 'INJECT_PORT_ELEMENT=, 3133' image/gateway/env.inject.example \
	  && printf '%s\n' "$$n" | grep -q 'elements = { 3129, 3130, 3131, 3133 } }' && ! printf '%s\n' "$$n" | grep -v '^[[:space:]]*#' | grep -q '9001' \
	  && c=$$(printf '%s\n' "$$d" | sed -n 's/^ *pipe: { path: \(.*check\.sock\) }$$/\1/p') \
	  && i=$$(./image/gateway/render image/gateway/envoy/inject.yaml.in - image/gateway/env.inject.example image/gateway/env.example image/gateway/vm.env.example | sed -n 's/^ *pipe: { path: \(.*inject\.sock\) }$$/\1/p') \
	  && test -n "$$c" && test -n "$$i" && test "$$(dirname "$$c")" != "$$(dirname "$$i")" \
	  || { echo "with inject on (env.inject.example in front of the example) the one thing that changes is the inject port in the host table, under the relay's cap: the data plane is on the CHECK socket already, no loopback TCP, and the CHECK and INJECT sockets are in two directories (ADR-0040 decisions 6 and 7)"; exit 1; }
	@# The authorizer listens where the data plane dials (image/gateway/authorizer-start, the unit's ExecStartPre and ExecStart): the same keys, read
	@# by the same renderer, with the same defaults as the bootstrap and the table; an env file updated by half is refused with the reason. The three
	@# scratch env files are removed by name and their directory with rmdir.
	@tmp=$$(mktemp -d); trap 'rm -f "$$tmp/neither.env" "$$tmp/tcp.env" "$$tmp/half.env"; rmdir "$$tmp"' EXIT; a=./image/gateway/authorizer-start; g=image/gateway; \
	  s='--check-socket /run/mediatore-gateway/check/check.sock --socket-dir-mode 2750'; \
	  t='socket_address: { address: 127.0.0.1, port_value: 9001 }'; p='pipe: { path: /run/mediatore-gateway/check/check.sock }'; \
	  grep -vE '^(AUTHORIZER_ENDPOINT|CHECK_TCP_ELEMENTS)=' $$g/env.example > "$$tmp/neither.env"; \
	  no() { printf '%s\n' "$$@" > "$$tmp/half.env"; ! $$a check "$$tmp/half.env" "$$tmp/neither.env" $$g/vm.env.example 2>/dev/null; }; \
	  test "$$($$a print $$g/env.example $$g/vm.env.example)" = "$$s" \
	  && test "$$($$a print $$g/env.inject.example $$g/env.example $$g/vm.env.example)" = "$$s" \
	  && test "$$($$a print "$$tmp/neither.env" $$g/vm.env.example)" = "$$s" \
	  && for f in envoy/gateway.yaml.in nftables.conf.in authorizer.in; do \
	       test "$$($$g/render $$g/$$f - "$$tmp/neither.env" $$g/vm.env.example)" = "$$($$g/render $$g/$$f - $$g/env.example $$g/vm.env.example)" || exit 1; \
	     done \
	  && printf '%s\n' "AUTHORIZER_ENDPOINT=$$t" 'CHECK_TCP_ELEMENTS=elements = { 9001 }' > "$$tmp/tcp.env" \
	  && test "$$($$a print "$$tmp/tcp.env" "$$tmp/neither.env" $$g/vm.env.example)" = '--listen 127.0.0.1:9001' \
	  && $$g/render $$g/envoy/gateway.yaml.in - "$$tmp/tcp.env" "$$tmp/neither.env" $$g/vm.env.example | grep -qx "                    $$t" \
	  && $$g/render $$g/nftables.conf.in - "$$tmp/tcp.env" "$$tmp/neither.env" $$g/vm.env.example | grep -q 'set check_tcp { type inet_service; elements = { 9001 } }' \
	  && no "AUTHORIZER_ENDPOINT=$$t" \
	  && no "AUTHORIZER_ENDPOINT=$$t" 'CHECK_TCP_ELEMENTS=' \
	  && no 'CHECK_TCP_ELEMENTS=elements = { 9001 }' \
	  && no "AUTHORIZER_ENDPOINT=$$p" 'CHECK_TCP_ELEMENTS=elements = { 9001 }' \
	  && no 'AUTHORIZER_ENDPOINT=socket_address: { address: 127.0.0.1, port_value: 9002 }' 'CHECK_TCP_ELEMENTS=elements = { 9001 }' \
	  && no 'AUTHORIZER_ENDPOINT=socket_address: { address: 0.0.0.0, port_value: 9001 }' 'CHECK_TCP_ELEMENTS=elements = { 9001 }' \
	  && no 'AUTHORIZER_ENDPOINT=pipe: { path: /run/mediatore-gateway/inject/inject.sock }' \
	  && no "AUTHORIZER_ENDPOINT=$$p" "AUTHORIZER_ENDPOINT=$$t" 'CHECK_TCP_ELEMENTS=elements = { 9001 }' \
	  && grep -qx 'ExecStartPre=/usr/libexec/mediatore-gateway/authorizer-start check /etc/mediatore-gateway/env /etc/mediatore-gateway/vm.env' $$g/systemd/mediatore-gateway.service \
	  && grep -qx 'ExecStart=/usr/libexec/mediatore-gateway/authorizer-start exec /etc/mediatore-gateway/env /etc/mediatore-gateway/vm.env' $$g/systemd/mediatore-gateway.service \
	  && grep -qx 'ExecStartPre=+/usr/bin/install -d -m 2750 -o mediatore-gateway -g envoy /run/mediatore-gateway/check' $$g/systemd/mediatore-gateway.service \
	  && sed -n 's/^ *AUTHORIZER_ENDPOINT=//p' $$g/cloud-config-deployment.example.yaml | grep -qx "$$p" \
	  && grep -qx ' *CHECK_TCP_ELEMENTS=' $$g/cloud-config-deployment.example.yaml \
	  && grep -qx "AUTHORIZER_ENDPOINT=$$t" dev/kind/gateway/envoy.env \
	  || { echo "the authorizer's unit must listen where the data plane dials: the check socket for the example env, for an env file with neither key and with inject in front, loopback TCP only for an env file that names it in AUTHORIZER_ENDPOINT and CHECK_TCP_ELEMENTS both, and a refusal for one updated by half (image/gateway/authorizer-start); the deployment example carries the socket, the kind tier loopback TCP on purpose"; exit 1; }
	@# ADR-0068: the cloud platform's addresses, for every user and ahead of every user's row: IMDS dropped, root included;
	@# WireServer root's at TCP 80 and 32526 and systemd-networkd's DHCP renewal, its port 53 back to the rows, anything else dropped.
	@n=$$(./image/gateway/render image/gateway/nftables.conf.in - image/gateway/env.example image/gateway/vm.env.example | grep -v '^[[:space:]]*#'); \
	  o=$$(printf '%s\n' "$$n" | sed -n '/chain output {/,/^  }/p'); \
	  i=$$(printf '%s\n' "$$o" | grep -nx '    ip daddr 169.254.169.254 counter name "gateway_output_imds" log prefix "mediatore-gateway out imds: " drop' | cut -d: -f1); \
	  j=$$(printf '%s\n' "$$o" | grep -nx '    ip daddr 168.63.129.16 jump output_wireserver' | cut -d: -f1); \
	  k=$$(printf '%s\n' "$$o" | grep -n 'meta skuid' | head -1 | cut -d: -f1); \
	  w=$$(printf '%s\n' "$$n" | sed -n '/chain output_wireserver {/,/^  }/p' | sed '1d;$$d'); \
	  test -n "$$i" && test -n "$$j" && test -n "$$k" && test "$$i" -lt "$$k" && test "$$j" -lt "$$k" \
	  && test "$$w" = "$$(printf '%s\n' '    meta l4proto { tcp, udp } th dport 53 return' '    meta skuid 0 tcp dport { 80, 32526 } accept' '    meta skuid "systemd-network" udp sport 68 udp dport 67 accept' '    counter name "gateway_output_wireserver" log prefix "mediatore-gateway out wireserver: " drop')" \
	  && test "$$(printf '%s\n' "$$n" | grep -c '168\.63\.129\.16')" = 1 && test "$$(printf '%s\n' "$$n" | grep -c '169\.254\.169\.254')" = 1 \
	  || { echo "the gateway's output chain must drop IMDS for every user and send WireServer to output_wireserver before any user's row, which admits root at TCP 80 and 32526 and systemd-networkd's DHCP renewal alone (ADR-0068)"; exit 1; }
	@echo "✓ the kind bootstrap is the image's template, the example env files fill every template, the relay has its three legs, the inject Envoy is off by default and shaped by ADR-0040, the tunnel check is the CHECK socket by default with no loopback exception and the authorizer listens where the data plane dials (ADR-0053), the platform addresses kept to root (ADR-0068)"
	@# ADR-0070 decision 4: the named counters on the table's dropping rules and the reader's unit. Without the counters the table is
	@# byte for byte the one before them: no verdict changed, nothing new accepted.
	@./image/gateway/table-test.sh
	@# The keys an env file may hold (image/gateway/env.keys): an unknown or misspelt key is refused by name.
	@./image/gateway/render-test.sh
	@# ADR-0087, roadmap 19 K-1: every listener whose clients are all ours offers X25519MLKEM768 alone.
	@./image/gateway/key-exchange-check.sh

crds: ## Render mediatore's CRDs from their Rust types into deploy/base/crds/ (ADR-0008; never hand-edited, a unit test fails on a stale file)
	cargo run -q -p mediatore-claims --bin crdgen -- --out-dir deploy/base/crds

# ----- End to end --------------------------------------------------------------

e2e: ## Front-to-back dev-mode loop with the real binary (fake IdP; mediatore serve, guest and token as separate processes)
	./dev/demo.sh

# The TPM attestor plugin (ADR-0018): the release deploy/spire-tpm runs on the server and
# the VM image runs on the agent, pinned by image digest and by the checksum of the static
# binary inside. deploy/spire-tpm and image/spire/agent.conf carry the same checksums.
TPM_PLUGIN_VERSION     := v1.11.3
TPM_PLUGIN_SERVER_IMG  := ghcr.io/spiffe/spire-tpm-plugin-tpm-attestor-server:$(TPM_PLUGIN_VERSION)@sha256:2fec80b2db3171af5bb54312c4ad75187e430b635df6adc7ea4116a863ce0084
TPM_PLUGIN_AGENT_IMG   := ghcr.io/spiffe/spire-tpm-plugin-tpm-attestor-agent:$(TPM_PLUGIN_VERSION)@sha256:4dba6dc77fcec06b66962b632b6453636d49d51a38946efb0bc6fed29e4b75b1
TPM_PLUGIN_SERVER_SHA  := 5f32c3e8cc6c81fa1060a9155eea0a455935d199278406384567ffa125127d83
TPM_PLUGIN_AGENT_SHA   := ffb7e266c7a10a7b1bdb349409d6c2ded8090715770287813055431cb692575c

dist-tpm-plugin: ## Extract the pinned tpm attestor binaries (server and agent) from their images into dist/ and verify their checksums (ADR-0018)
	@mkdir -p dist
	@for pair in server:$(TPM_PLUGIN_SERVER_IMG):$(TPM_PLUGIN_SERVER_SHA) agent:$(TPM_PLUGIN_AGENT_IMG):$(TPM_PLUGIN_AGENT_SHA); do \
	  role=$${pair%%:*}; rest=$${pair#*:}; img=$${rest%:*}; sha=$${rest##*:}; bin=tpm_attestor_$$role; \
	  $(CONTAINER_CLI) pull -q "$$img" >/dev/null; id=$$($(CONTAINER_CLI) create "$$img"); \
	  $(CONTAINER_CLI) cp "$$id:/app/$$bin" dist/$$bin; $(CONTAINER_CLI) rm "$$id" >/dev/null; \
	  echo "$$sha  dist/$$bin" | sha256sum -c - >/dev/null || { echo "dist/$$bin: checksum mismatch"; exit 1; }; \
	  echo "✓ dist/$$bin ($$sha)"; \
	done

manifests: ## Render deploy/base, the example overlay, the per-namespace bundle RBAC, a team's objects and the gateway's objects with kustomize, as a check that all still build
	@command -v kubectl >/dev/null 2>&1 || { echo "Error: kubectl not found"; exit 1; }
	kubectl kustomize deploy/base > /dev/null
	kubectl kustomize deploy/overlays/homelab-example > /dev/null
	kubectl kustomize deploy/overlays/reference-example > /dev/null
	kubectl kustomize deploy/policy-bundles > /dev/null
	kubectl kustomize deploy/team > /dev/null
	kubectl kustomize deploy/trap-catalogue > /dev/null
	kubectl kustomize deploy/gateway > /dev/null
	kubectl kustomize dev/kind/broker > /dev/null
	kubectl kustomize dev/kind/store-in-home > /dev/null
	@# deploy/components/broker-egress renders through the two overlays that take it, the reference example and dev/kind/broker.
	@echo "✓ deploy/base, deploy/overlays/homelab-example, deploy/overlays/reference-example (with deploy/components/broker-egress), deploy/policy-bundles, deploy/team, deploy/trap-catalogue and deploy/gateway render"

# ----- Release assets: what the release page carries beside the two images --------------
#
# The images are the install's blobs (the server image for the Deployment, the guest image
# banlieue-imagebuilder turns into the pool's disk, ADR-0023). A release also attaches the
# static binary (the CLI, the same file every role runs from), the install manifest with the
# server image pinned by digest, the VMImage pinned to the guest digest, the two cloud-config
# layers it names, the SBOMs, and checksums; the workflow attests every file.
RELEASE_DIR    ?= release
RELEASE_IMAGE  := ghcr.io/firestoned/mediatore
RELEASE_GUEST  := ghcr.io/firestoned/mediatore-guest
RELEASE_GATEWAY := ghcr.io/firestoned/mediatore-gateway
RELEASE_BINARY ?= dist/mediatore
RELEASE_BINARY_DARWIN ?= dist/mediatore-darwin-arm64

release-assets: ## Gather RELEASE_DIR for VERSION: the linux and darwin binaries (+ SBOMs staged in dist/), mediatore-VERSION.yaml pinned to IMAGE_DIGEST, the VMImages pinned to GUEST_DIGEST and GATEWAY_DIGEST, the cloud-config layers, checksums
	@test -n "$(VERSION)" || { echo "set VERSION, e.g. 0.1.0"; exit 1; }
	@echo "$(IMAGE_DIGEST)" | grep -Eq '^sha256:[0-9a-f]{64}$$' || { echo "set IMAGE_DIGEST to sha256:<64 hex>, got '$(IMAGE_DIGEST)'"; exit 1; }
	@echo "$(GUEST_DIGEST)" | grep -Eq '^sha256:[0-9a-f]{64}$$' || { echo "set GUEST_DIGEST to sha256:<64 hex>, got '$(GUEST_DIGEST)'"; exit 1; }
	@echo "$(GATEWAY_DIGEST)" | grep -Eq '^sha256:[0-9a-f]{64}$$' || { echo "set GATEWAY_DIGEST to sha256:<64 hex>, got '$(GATEWAY_DIGEST)'"; exit 1; }
	@test -x "$(RELEASE_BINARY)" || { echo "$(RELEASE_BINARY) missing or not executable: make dist first"; exit 1; }
	@test -x "$(RELEASE_BINARY_DARWIN)" || { echo "$(RELEASE_BINARY_DARWIN) missing or not executable: make dist-darwin on a Mac, or stage the artifact"; exit 1; }
	@command -v kubectl >/dev/null 2>&1 || { echo "Error: kubectl not found"; exit 1; }
	@got=$$("$(RELEASE_BINARY)" --version 2>/dev/null); test "$$got" = "mediatore $(VERSION)" || \
	  { echo "$(RELEASE_BINARY) reports '$$got', the release is $(VERSION): run make set-version VERSION=$(VERSION) before building"; exit 1; }
	@mkdir -p "$(RELEASE_DIR)"
	@cp "$(RELEASE_BINARY)" "$(RELEASE_DIR)/mediatore-$(VERSION)-linux-amd64"
	@cp "$(RELEASE_BINARY_DARWIN)" "$(RELEASE_DIR)/mediatore-$(VERSION)-darwin-arm64"
	@if [ -f dist/mediatore.cdx.json ]; then cp dist/mediatore.cdx.json "$(RELEASE_DIR)/mediatore-$(VERSION)-linux-amd64.cdx.json"; fi
	@if [ -f dist/docker-sbom.json ]; then cp dist/docker-sbom.json "$(RELEASE_DIR)/mediatore-$(VERSION)-image.sbom.spdx.json"; fi
	@if [ -f dist/guest-image-sbom.json ]; then cp dist/guest-image-sbom.json "$(RELEASE_DIR)/mediatore-guest-$(VERSION)-image.sbom.spdx.json"; fi
	@if [ -f dist/gateway-image-sbom.json ]; then cp dist/gateway-image-sbom.json "$(RELEASE_DIR)/mediatore-gateway-$(VERSION)-image.sbom.spdx.json"; fi
	@{ printf '# mediatore %s: the CRD, the broker Deployment, RBAC, the admission policies, the services, the image pinned by digest.\n' "$(VERSION)"; \
	   printf '# Rendered from deploy/base. What is yours is an overlay (deploy/overlays/homelab-example): mediatore.yaml, the Secrets, the ingress.\n'; \
	   kubectl kustomize deploy/base; } \
	  | sed -E 's#(image: )$(RELEASE_IMAGE):[^[:space:]]+#\1$(RELEASE_IMAGE)@$(IMAGE_DIGEST)#' > "$(RELEASE_DIR)/mediatore-$(VERSION).yaml"
	@sed -E -e 's#$(RELEASE_GUEST)@sha256:[0-9a-f]{64} *(\# placeholder:[^\n]*)?#$(RELEASE_GUEST)@$(GUEST_DIGEST)#' deploy/overlays/homelab-example/vmimage.yaml > "$(RELEASE_DIR)/mediatore-guest-$(VERSION)-vmimage.yaml"
	@cp image/cloud-config.yaml "$(RELEASE_DIR)/mediatore-guest-$(VERSION)-cloud-config-base.yaml"
	@cp image/cloud-config-deployment.example.yaml "$(RELEASE_DIR)/mediatore-guest-$(VERSION)-cloud-config-deployment.example.yaml"
	@sed -E -e 's#$(RELEASE_GATEWAY)@sha256:[0-9a-f]{64} *(\# placeholder:[^\n]*)?#$(RELEASE_GATEWAY)@$(GATEWAY_DIGEST)#' deploy/gateway/vmimage.yaml > "$(RELEASE_DIR)/mediatore-gateway-$(VERSION)-vmimage.yaml"
	@cp image/gateway/cloud-config.yaml "$(RELEASE_DIR)/mediatore-gateway-$(VERSION)-cloud-config-base.yaml"
	@cp image/gateway/cloud-config-deployment.example.yaml "$(RELEASE_DIR)/mediatore-gateway-$(VERSION)-cloud-config-deployment.example.yaml"
	@cd "$(RELEASE_DIR)" && rm -f checksums.sha256 && shasum -a 256 ./* > checksums.sha256
	@echo "✓ $(RELEASE_DIR): $$(ls "$(RELEASE_DIR)" | wc -l | tr -d ' ') files; $(RELEASE_IMAGE)@$(IMAGE_DIGEST); $(RELEASE_GUEST)@$(GUEST_DIGEST); $(RELEASE_GATEWAY)@$(GATEWAY_DIGEST)"

release-assets-from-tag: ## release-assets for the release tag in RELEASE_TAG, read from the environment alone (scripts/release-tag.sh); the digests as for release-assets
	@v=$$(./scripts/release-tag.sh) && VERSION="$$v" $(MAKE) --no-print-directory release-assets

release-assets-test: ## Prove release-assets pins the three images by digest, keeps every kind the install needs, and checksums every file
	@tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	  printf '#!/bin/sh\necho "mediatore 0.0.0-test"\n' > "$$tmp/mediatore" && chmod +x "$$tmp/mediatore"; cp "$$tmp/mediatore" "$$tmp/mediatore-darwin"; \
	  d1=sha256:$$(printf 'release-assets-test-image' | shasum -a 256 | cut -d' ' -f1); \
	  d2=sha256:$$(printf 'release-assets-test-guest' | shasum -a 256 | cut -d' ' -f1); \
	  d3=sha256:$$(printf 'release-assets-test-gateway' | shasum -a 256 | cut -d' ' -f1); \
	  $(MAKE) --no-print-directory -s release-assets VERSION=0.0.0-test IMAGE_DIGEST=$$d1 GUEST_DIGEST=$$d2 GATEWAY_DIGEST=$$d3 RELEASE_DIR="$$tmp/release" RELEASE_BINARY="$$tmp/mediatore" RELEASE_BINARY_DARWIN="$$tmp/mediatore-darwin" >/dev/null && \
	  python3 scripts/check_release_assets.py "$$tmp/release" 0.0.0-test "$(RELEASE_IMAGE)@$$d1" "$(RELEASE_GUEST)@$$d2" "$(RELEASE_GATEWAY)@$$d3" && \
	  echo "release-assets-test: ok"

# The binary reports the release's version (`mediatore --version`, clap's `version` reads
# CARGO_PKG_VERSION). The committed workspace version is the release line, MAJOR.MINOR.0
# (version-line-check), and the tag's full version is set over it in every job that compiles
# the binary (the musl and darwin builds; the three images copy the musl build), so the
# tag, the two binaries and the SBOMs agree; release-assets refuses a binary that reports
# anything else.
VERSION_FILE ?= Cargo.toml

set-version: ## Set [workspace.package] version in VERSION_FILE to VERSION; fails if the file does not then say so
	@test -n "$(VERSION)" || { echo "set VERSION, e.g. make set-version VERSION=1.2.3"; exit 1; }
	@perl -i -pe 's/^version = ".*"/version = "$(VERSION)"/ if /^\[workspace\.package\]/ ... /^\[/' $(VERSION_FILE)
	@got=$$(awk -F'"' '/^\[workspace\.package\]/ { p = 1; next } /^\[/ { p = 0 } p && /^version *=/ { print $$2; exit }' $(VERSION_FILE)); \
	  if [ "$$got" != "$(VERSION)" ]; then echo "$(VERSION_FILE): workspace version is '$$got', expected '$(VERSION)'"; exit 1; fi; \
	  echo "$(VERSION_FILE): workspace version $(VERSION)"
	@# The lock names every workspace crate at its version, and the builds are --locked: bring
	@# those entries, and only those, to the new version. A copy elsewhere (VERSION_FILE) has
	@# no lock beside it to move.
	@if [ "$(VERSION_FILE)" = "Cargo.toml" ]; then cargo update --workspace --quiet && echo "Cargo.lock: workspace crates at $(VERSION)"; fi

set-version-from-tag: ## set-version to the version of the release tag in RELEASE_TAG, read from the environment alone (scripts/release-tag.sh: vX.Y.Z or vX.Y.Z-rc.N), after refusing a tag on another line than Cargo.toml's
	@VERSION_FILE="$(VERSION_FILE)" ./scripts/version-line-check.sh
	@v=$$(./scripts/release-tag.sh) && VERSION="$$v" $(MAKE) --no-print-directory set-version

version-line-check: ## Refuse a workspace version that is not MAJOR.MINOR.0: patches and rcs are stamped from the tag, never committed (rules/release-prep.md); with RELEASE_TAG, also a tag on another line
	@VERSION_FILE="$(VERSION_FILE)" ./scripts/version-line-check.sh

version-line-check-test: ## Prove version-line-check passes X.Y.0 and refuses a patch, a pre-release and a tag on another line
	@./scripts/version-line-check-test.sh

set-version-test: ## Prove set-version changes the workspace version, and only it, and the workspace still resolves
	@tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	  cp Cargo.toml "$$tmp/Cargo.toml"; \
	  $(MAKE) --no-print-directory -s set-version VERSION=0.0.0-set-version-test VERSION_FILE="$$tmp/Cargo.toml" >/dev/null && \
	  changed=$$(diff Cargo.toml "$$tmp/Cargo.toml" | grep -c '^>'); \
	  if [ "$$changed" != "1" ]; then echo "set-version changed $$changed lines, expected exactly 1"; exit 1; fi; \
	  grep -q '^version = "0.0.0-set-version-test"' "$$tmp/Cargo.toml" || { echo "set-version did not set the version"; exit 1; }; \
	  cp -R Cargo.toml Cargo.lock crates "$$tmp/" && \
	  $(MAKE) --no-print-directory -s set-version VERSION=9.8.7 VERSION_FILE="$$tmp/Cargo.toml" >/dev/null && \
	  ( cd "$$tmp" && cargo metadata --format-version 1 >/dev/null 2>"$$tmp/metadata.err" ) || \
	    { cat "$$tmp/metadata.err"; echo "the workspace does not resolve at a new version: does an internal dependency pin one?"; exit 1; }; \
	  echo "set-version-test: ok"

live-admission-test: ## ClusterStaticEntry round trip as the mediatore ServiceAccount against a real cluster (MEDIATORE_LIVE_KUBECONFIG, MEDIATORE_LIVE_TRUST_DOMAIN, MEDIATORE_LIVE_CLASS_NAME; MEDIATORE_LIVE_IDENTITY=impersonate|self)
	cargo test -p mediatore-spire --test live_kube -- --ignored

# ----- kind: SPIRE in a throwaway cluster, the live tests against it -----------

kind-install: ## Install the pinned kind CLI into $(KIND_BIN_DIR) if missing or another version
	@if command -v kind >/dev/null 2>&1 && kind version | grep -q "v$(KIND_VERSION) "; then \
		echo "✓ kind v$(KIND_VERSION) present"; \
	else \
		echo "Installing kind v$(KIND_VERSION) into $(KIND_BIN_DIR)..."; \
		OS=$$(uname -s | tr '[:upper:]' '[:lower:]'); ARCH=$$(uname -m); \
		case "$$ARCH" in x86_64) ARCH=amd64 ;; aarch64|arm64) ARCH=arm64 ;; esac; \
		BIN="kind-$${OS}-$${ARCH}"; URL="https://github.com/kubernetes-sigs/kind/releases/download/v$(KIND_VERSION)"; \
		TMP=$$(mktemp -d); cd $$TMP && \
		curl -sSLf -o $$BIN "$$URL/$$BIN" && curl -sSLf -o $$BIN.sha256sum "$$URL/$$BIN.sha256sum" && \
		EXPECTED=$$(awk '{print $$1}' $$BIN.sha256sum) && \
		if command -v sha256sum >/dev/null 2>&1; then ACTUAL=$$(sha256sum $$BIN | awk '{print $$1}'); else ACTUAL=$$(shasum -a 256 $$BIN | awk '{print $$1}'); fi && \
		[ "$$EXPECTED" = "$$ACTUAL" ] || { echo "ERROR: kind checksum mismatch"; exit 1; }; \
		chmod +x $$BIN; \
		if [ -w "$(KIND_BIN_DIR)" ]; then mv $$BIN $(KIND_BIN_DIR)/kind; else sudo mv $$BIN $(KIND_BIN_DIR)/kind; fi; \
		rm -rf $$TMP; echo "✓ kind v$(KIND_VERSION) installed"; \
	fi
	@command -v kubectl >/dev/null 2>&1 || { echo "ERROR: kubectl not found on PATH"; exit 1; }

kind-create: kind-install ## Create the kind cluster (no-op if it exists) and write $(KIND_KUBECONFIG)
	@mkdir -p $(KIND_DIR)
	@cp dev/kind/cluster.yaml $(KIND_DIR)/cluster.yaml
	@# With a vTPM up (make kind-vtpm), its device goes into the node as /dev/tpmrm0.
	@if [ -r $(KIND_VTPM_DIR)/device ]; then \
		printf '    extraMounts:\n      - hostPath: %s\n        containerPath: /dev/tpmrm0\n' "$$(cat $(KIND_VTPM_DIR)/device)" >> $(KIND_DIR)/cluster.yaml; \
	fi
	@if kind get clusters 2>/dev/null | grep -qx $(KIND_CLUSTER_NAME); then \
		echo "✓ kind cluster '$(KIND_CLUSTER_NAME)' already exists"; \
	else \
		kind create cluster --name $(KIND_CLUSTER_NAME) --image $(KIND_NODE_IMAGE) --config $(KIND_DIR)/cluster.yaml --wait 120s --kubeconfig $(KIND_KUBECONFIG); \
	fi
	@kind get kubeconfig --name $(KIND_CLUSTER_NAME) > $(KIND_KUBECONFIG)
	@$(KIND_KUBECTL) cluster-info

kind-delete: ## Delete the kind cluster, the vTPM behind it if any, and its kubeconfigs
	@if kind get clusters 2>/dev/null | grep -qx $(KIND_CLUSTER_NAME); then \
		kind delete cluster --name $(KIND_CLUSTER_NAME); \
	else \
		echo "✓ no kind cluster named '$(KIND_CLUSTER_NAME)'"; \
	fi
	@./dev/kind/vtpm.sh down $(KIND_VTPM_DIR)
	@rm -rf $(KIND_DIR)

kind-vtpm: ## A swtpm behind the kernel's vtpm proxy as a device for the kind node (sudo, swtpm, swtpm_setup); before the cluster exists
	@./dev/kind/vtpm.sh up $(KIND_VTPM_DIR)
	@# The device goes in at creation: a node without it is recreated, not patched.
	@if kind get clusters 2>/dev/null | grep -qx $(KIND_CLUSTER_NAME); then \
		$(CONTAINER_CLI) exec $(KIND_CLUSTER_NAME)-control-plane test -c /dev/tpmrm0 2>/dev/null \
		  || { echo "ERROR: kind cluster '$(KIND_CLUSTER_NAME)' has no /dev/tpmrm0; run make kind-delete first"; exit 1; }; \
	fi

kind-down: kind-delete ## Alias for kind-delete

kind-spire-render: ## Render SPIRE's distribution (hardened charts, pinned versions) into $(SPIRE_KUSTOMIZATION); needs helm and jq; after a version bump, read the diff
	@command -v helm >/dev/null 2>&1 || { echo "ERROR: helm not found on PATH"; exit 1; }
	@command -v jq >/dev/null 2>&1 || { echo "ERROR: jq not found on PATH"; exit 1; }
	helm template spire-crds spire-crds --repo $(SPIRE_CHART_REPO) --version $(SPIRE_CRDS_VERSION) \
	  -n $(SPIRE_NAMESPACE) --kube-version $(KIND_K8S_VERSION) > $(SPIRE_KUSTOMIZATION)/crds.yaml
	helm template spire spire --repo $(SPIRE_CHART_REPO) --version $(SPIRE_CHART_VERSION) \
	  -n $(SPIRE_NAMESPACE) --kube-version $(KIND_K8S_VERSION) --no-hooks --skip-tests \
	  -f $(SPIRE_KUSTOMIZATION)/values.yaml > $(SPIRE_KUSTOMIZATION)/spire.yaml
	./$(SPIRE_KUSTOMIZATION)/render-server-conf-patch.sh $(SPIRE_KUSTOMIZATION)/spire.yaml deploy/spire-tpm/server.conf.fragment.hcl \
	  deploy/spire-x509pop/server.conf.fragment.hcl deploy/spire-upstream/server.conf.fragment.hcl $(KIND_OPENBAO_ADDR) > $(SPIRE_KUSTOMIZATION)/server-conf-patch.yaml
	@kubectl kustomize $(SPIRE_KUSTOMIZATION) >/dev/null
	@echo "✓ rendered spire-crds $(SPIRE_CRDS_VERSION) and spire $(SPIRE_CHART_VERSION) into $(SPIRE_KUSTOMIZATION)"

kind-spire: kind-create kind-openbao ## Apply SPIRE (server, controller manager, agent, CSI driver), the TPM attestor, the x509pop attestor and the OpenBao upstream authority components from the rendered manifests
	@$(KIND_KUBECTL) get ns $(SPIRE_NAMESPACE) >/dev/null 2>&1 || $(KIND_KUBECTL) create ns $(SPIRE_NAMESPACE)
	@$(KIND_KUBECTL) get ns spire-system >/dev/null 2>&1 || $(KIND_KUBECTL) create ns spire-system
	@# The server signs its CA at OpenBao before it serves anything (ADR-0031), so OpenBao's CA is in place first.
	$(KIND_KUBECTL) -n $(SPIRE_NAMESPACE) create configmap spire-upstream-ca --from-file=ca.pem=$(KIND_DIR)/openbao/ca.pem --dry-run=client -o yaml | $(KIND_KUBECTL) apply -f -
	$(KIND_KUBECTL) apply -f $(SPIRE_KUSTOMIZATION)/crds.yaml
	@$(KIND_KUBECTL) wait --for=condition=established --timeout=60s -f $(SPIRE_KUSTOMIZATION)/crds.yaml >/dev/null
	$(KIND_KUBECTL) apply -k $(SPIRE_KUSTOMIZATION)
	@$(KIND_KUBECTL) -n $(SPIRE_NAMESPACE) rollout status statefulset/spire-server --timeout=600s
	@$(KIND_KUBECTL) -n spire-system rollout status daemonset/spire-agent --timeout=300s
	@# What the chart's post-install hook did: the webhook is applied lenient so the chart's own
	@# ClusterSPIFFEIDs go in before the controller manager answers, then fails closed.
	@$(KIND_KUBECTL) patch validatingwebhookconfiguration $(SPIRE_CLASS_NAME)-controller-manager-webhook --type=strategic \
	  -p '{"webhooks":[{"name":"vclusterfederatedtrustdomain.kb.io","failurePolicy":"Fail"},{"name":"vclusterspiffeid.kb.io","failurePolicy":"Fail"}]}' >/dev/null
	@$(KIND_KUBECTL) -n $(SPIRE_NAMESPACE) logs statefulset/spire-server -c spire-server | grep -Eq 'Plugin loaded.*plugin_name=tpm' \
	  || { echo "ERROR: the tpm node attestor (deploy/spire-tpm) did not load"; $(KIND_KUBECTL) -n $(SPIRE_NAMESPACE) logs statefulset/spire-server -c spire-server --tail=60; exit 1; }
	@$(KIND_KUBECTL) -n $(SPIRE_NAMESPACE) logs statefulset/spire-server -c spire-server | grep -Eq 'Plugin loaded.*plugin_name=x509pop' \
	  || { echo "ERROR: the x509pop node attestor (deploy/spire-x509pop) did not load"; $(KIND_KUBECTL) -n $(SPIRE_NAMESPACE) logs statefulset/spire-server -c spire-server --tail=60; exit 1; }
	@echo "✓ SPIRE $(SPIRE_CHART_VERSION) up from $(SPIRE_KUSTOMIZATION); controller manager className $(SPIRE_CLASS_NAME); tpm and x509pop node attestors loaded"

kind-deploy: kind-create ## Apply the broker's CRD, ServiceAccount, RBAC and admission policies; mint its kubeconfig
	@# The base's own Namespace (Pod Security restricted, ADR-0056), not a bare `create ns`.
	@# And the store's (ADR-0096): its two Roles are in it, so rbac.yaml is applied with the namespaces it names.
	$(KIND_KUBECTL) apply -f deploy/base/namespace.yaml -f deploy/base/store-namespace.yaml
	$(KIND_KUBECTL) apply -f deploy/base/rbac.yaml
	$(KIND_KUBECTL) apply -n mediatore-system -f deploy/base/crds -f deploy/base/serviceaccount.yaml -f deploy/base/admission/clusterstaticentry-mediatore.yaml -f deploy/base/admission/clusterstaticentry-gateway.yaml -f deploy/base/admission/agentsandbox-subject.yaml -f deploy/base/admission/agentsandbox-status.yaml -f deploy/base/admission/clusterspiffeid.yaml
	@# The ClusterSPIFFEID policy's binding as kind runs it: the tiers' fixtures excluded by name (ADR-0075 decision 7).
	$(KIND_KUBECTL) apply -f dev/kind/broker/clusterspiffeid-fixtures.yaml
	@./dev/kind/sa-kubeconfig.sh $(KIND_KUBECONFIG) $(KIND_SA_KUBECONFIG)
	@./dev/kind/admission-settled.sh $(KIND_SA_KUBECONFIG) $(SPIRE_TRUST_DOMAIN)

kind-up: kind-create kind-spire kind-deploy ## Cluster + SPIRE + the broker's identity, ready for the live tests

kind-images: kind-create $(if $(KIND_PREBUILT),,dist dist-e2e) ## The server image (the shipped Dockerfile's runtime stage over dist/) and the test-only e2e image, loaded into the cluster; the node and workload pods run the server image too (ADR-0014); KIND_PREBUILT=1 takes dist/ as it is
	$(CONTAINER_CLI) build --build-arg BINARY_FROM=host -t $(KIND_IMAGE) .
	$(CONTAINER_CLI) build -f dev/kind/Dockerfile.e2e -t $(KIND_E2E_IMAGE) .
	@# One image per call: under the podman provider a multi-image load ends up with one manifest.
	kind load docker-image --name $(KIND_CLUSTER_NAME) $(KIND_IMAGE)
	kind load docker-image --name $(KIND_CLUSTER_NAME) $(KIND_E2E_IMAGE)

kind-dex: kind-create ## Dex over TLS with a glauth directory behind it (ADR-0013), and the broker's STS signing key, minted by this target
	@$(KIND_KUBECTL) get ns mediatore-system >/dev/null 2>&1 || $(KIND_KUBECTL) apply -f deploy/base/namespace.yaml
	$(call testkit,tls-fixture,--out-dir $(KIND_DIR)/dex --dns mediatore-dex.mediatore-system.svc)
	$(KIND_KUBECTL) -n mediatore-system create secret generic mediatore-dex-tls --from-file=$(KIND_DIR)/dex/server.pem --from-file=$(KIND_DIR)/dex/server-key.pem --dry-run=client -o yaml | $(KIND_KUBECTL) apply -f -
	$(KIND_KUBECTL) -n mediatore-system create configmap mediatore-dex-ca --from-file=$(KIND_DIR)/dex/ca.pem --dry-run=client -o yaml | $(KIND_KUBECTL) apply -f -
	$(KIND_KUBECTL) -n mediatore-system create configmap mediatore-glauth-config --from-file=dev/kind/dex/glauth.cfg --dry-run=client -o yaml | $(KIND_KUBECTL) apply -f -
	@[ -f $(KIND_DIR)/sts.pem ] || openssl ecparam -name prime256v1 -genkey -noout | openssl pkcs8 -topk8 -nocrypt -out $(KIND_DIR)/sts.pem
	$(KIND_KUBECTL) -n mediatore-system create secret generic mediatore-sts --from-file=sts.pem=$(KIND_DIR)/sts.pem --dry-run=client -o yaml | $(KIND_KUBECTL) apply -f -
	$(KIND_KUBECTL) apply -f dev/kind/dex/glauth.yaml -f dev/kind/dex/dex.yaml
	@# A new certificate needs a new pod.
	$(KIND_KUBECTL) -n mediatore-system rollout restart deploy/mediatore-dex
	$(KIND_KUBECTL) -n mediatore-system rollout status deploy/mediatore-glauth --timeout=300s
	$(KIND_KUBECTL) -n mediatore-system rollout status deploy/mediatore-dex --timeout=300s

kind-openbao: kind-create ## OpenBao over TLS (ADR-0015, ADR-0031): minted certificate, initialised and unsealed, transit with a derived key and a role for the broker, a PKI root and a role for the SPIRE server
	@$(KIND_KUBECTL) get ns mediatore-system >/dev/null 2>&1 || $(KIND_KUBECTL) apply -f deploy/base/namespace.yaml
	@# Minted once per cluster: a new certificate would need a new pod, and in-memory storage would start over, with the root the SPIRE server chains to (ADR-0031).
	@if ! $(KIND_KUBECTL) -n mediatore-system get secret mediatore-openbao-tls >/dev/null 2>&1; then \
	  $(call testkit,tls-fixture,--out-dir $(KIND_DIR)/openbao --dns mediatore-openbao.mediatore-system.svc --dns localhost) && \
	  $(KIND_KUBECTL) -n mediatore-system create secret generic mediatore-openbao-tls --from-file=$(KIND_DIR)/openbao/server.pem --from-file=$(KIND_DIR)/openbao/server-key.pem && \
	  $(KIND_KUBECTL) -n mediatore-system create configmap mediatore-openbao-ca --from-file=$(KIND_DIR)/openbao/ca.pem && \
	  rm -f $(KIND_DIR)/openbao/init.json; \
	fi
	$(KIND_KUBECTL) apply -f dev/kind/openbao/openbao.yaml
	$(KIND_KUBECTL) -n mediatore-system rollout status deploy/mediatore-openbao --timeout=300s
	./dev/kind/openbao-setup.sh $(KIND_KUBECONFIG) $(KIND_DIR)/openbao $(SPIRE_TRUST_DOMAIN)

kind-broker: kind-up kind-images kind-dex kind-openbao ## deploy/base in kind on the CSI driver's socket, the kind Dex and OpenBao (dev/kind/broker overlay), rolled out; its egress policies probed from its pod (ADR-0007) and its Secret reach checked (ADR-0096)
	$(KIND_KUBECTL) apply -k dev/kind/broker
	@# Same tag, new image: a restart is what makes the loaded image the running one.
	$(KIND_KUBECTL) -n mediatore-system rollout restart deploy/mediatore
	$(KIND_KUBECTL) -n mediatore-system rollout status deploy/mediatore --timeout=300s
	@# ADR-0007 decision 7: the broker-egress component admits what the broker dials and nothing else.
	./dev/kind/broker-egress-e2e.sh $(KIND_KUBECONFIG) $(KIND_E2E_IMAGE)
	@# ADR-0096 decision 5: the keys mounted at home are out of the ServiceAccount's reach; the store's namespace is in it.
	@[ "$$($(KIND_KUBECTL) auth can-i get secret/mediatore-sealing -n mediatore-system --as=system:serviceaccount:mediatore-system:mediatore)" = no ]
	@[ "$$($(KIND_KUBECTL) auth can-i get secret/mediatore-sts -n mediatore-system --as=system:serviceaccount:mediatore-system:mediatore)" = no ]
	@[ "$$($(KIND_KUBECTL) auth can-i list secrets -n mediatore-system --as=system:serviceaccount:mediatore-system:mediatore)" = no ]
	@[ "$$($(KIND_KUBECTL) auth can-i create secrets -n mediatore-store --as=system:serviceaccount:mediatore-system:mediatore)" = yes ]
	@echo "✓ the broker reads no Secret in mediatore-system through the API; the store's Secrets are in mediatore-store"

kind-e2e-entries: kind-up ## Live entries round trip (ADR-0006) as the broker ServiceAccount against SPIRE in kind; the ClusterSPIFFEID policy's dry runs (ADR-0075)
	MEDIATORE_LIVE_KUBECONFIG=$(CURDIR)/$(KIND_SA_KUBECONFIG) MEDIATORE_LIVE_IDENTITY=self \
	MEDIATORE_LIVE_ADMIN_KUBECONFIG=$(CURDIR)/$(KIND_KUBECONFIG) \
	MEDIATORE_LIVE_TRUST_DOMAIN=$(SPIRE_TRUST_DOMAIN) MEDIATORE_LIVE_CLASS_NAME=$(SPIRE_CLASS_NAME) \
	$(MAKE) live-admission-test
	./dev/kind/clusterspiffeid-admission.sh $(KIND_KUBECONFIG)

kind-e2e-mtls: kind-broker ## ADR-0007 live: broker SVID over the CSI driver, agent-issued client SVIDs over SPIFFE mTLS, the refusals
	./dev/kind/mtls-e2e.sh $(KIND_KUBECONFIG) $(SPIRE_TRUST_DOMAIN)

kind-banlieue-crds: kind-create ## banlieue's VirtualMachine and VirtualMachineClaim CRDs, rendered from the pinned banlieue-api, applied
	$(call testkit,banlieue-crds) > $(KIND_DIR)/banlieue-crds.json
	@# A nullable enum carries `null`, which kubectl's client-side check refuses and the API server's structural validation accepts (banlieue applies the same file).
	$(KIND_KUBECTL) apply --validate=false -f $(KIND_DIR)/banlieue-crds.json
	$(call testkit,ek-fixture) > $(KIND_DIR)/ek.pem
	$(call testkit,ek-fixture,--hash) > $(KIND_DIR)/ek.hash

kind-e2e-watcher: kind-banlieue-crds kind-broker ## ADR-0011 live: the Lease, a member's certificate becoming a node entry, a claim without a record binding nothing
	@# The controllers must start against existing CRDs: a broker that came up before them backs off for minutes.
	$(KIND_KUBECTL) -n mediatore-system rollout restart deploy/mediatore
	$(KIND_KUBECTL) -n mediatore-system rollout status deploy/mediatore --timeout=300s
	./dev/kind/watcher-e2e.sh $(KIND_KUBECONFIG) $(SPIRE_TRUST_DOMAIN) $(KIND_DIR)/ek.pem $(KIND_DIR)/ek.hash

kind-e2e-sandbox: kind-banlieue-crds kind-broker ## ADR-0008 live: the subject policy, an AgentSandbox becoming an owned claim and a record, bound to a claim entry, deleted through the finalizer
	$(KIND_KUBECTL) -n mediatore-system rollout restart deploy/mediatore
	$(KIND_KUBECTL) -n mediatore-system rollout status deploy/mediatore --timeout=300s
	./dev/kind/sandbox-e2e.sh $(KIND_KUBECONFIG) $(KIND_SA_KUBECONFIG) $(SPIRE_TRUST_DOMAIN) $(KIND_DIR)/ek.pem $(KIND_DIR)/ek.hash

kind-notaio: kind-create kind-openbao ## notaio from its release manifests (version and checksums pinned above), signing with the kind OpenBao; the public key the broker trusts into .kind/notaio
	./dev/kind/notaio-install.sh $(KIND_KUBECONFIG) $(KIND_DIR) $(NOTAIO_VERSION) $(NOTAIO_CRDS_SHA256) $(NOTAIO_MANIFEST_SHA256)

kind-e2e-policy: kind-banlieue-crds kind-broker kind-notaio ## ADR-0026 live: notaio's signed bundle (schema v4, its groups asserted) admitted and recorded, the PolicyConformant verdicts and codes, a newer version followed, a replay refused by the floor across a restart, nothing refused
	./dev/kind/policy-e2e.sh $(KIND_KUBECONFIG) $(KIND_SA_KUBECONFIG) $(KIND_DIR)

kind-e2e-teams: kind-banlieue-crds kind-broker kind-notaio ## ADR-0121 live: a team onboarded by one SandboxNamespace, changed and removed on one broker pod, its signed policy read as it comes, the object written by the configured writers alone
	./dev/kind/teams-e2e.sh $(KIND_KUBECONFIG) $(KIND_SA_KUBECONFIG) $(KIND_DIR)

kind-gateway: kind-broker gateway-render-check ## The egress gateway in kind (ADR-0028): Envoy from its official image, pinned by digest in dev/kind/gateway, on the gateway SVID over SDS, mediatore gateway beside it, and the TLS destination the tier reaches through it (its certificate minted here)
	$(call testkit,tls-fixture,--out-dir $(KIND_DIR)/gateway --dns destination.mediatore-e2e-gateway.svc.cluster.local)
	@$(KIND_KUBECTL) get ns mediatore-e2e-gateway >/dev/null 2>&1 || $(KIND_KUBECTL) create ns mediatore-e2e-gateway
	$(KIND_KUBECTL) -n mediatore-e2e-gateway create secret generic destination-tls --from-file=$(KIND_DIR)/gateway/server.pem --from-file=$(KIND_DIR)/gateway/server-key.pem --dry-run=client -o yaml | $(KIND_KUBECTL) apply -f -
	$(KIND_KUBECTL) apply -k dev/kind/gateway
	@# Same tag, new image: a restart is what makes the loaded image the running one.
	$(KIND_KUBECTL) -n mediatore-e2e-gateway rollout restart deploy/gateway deploy/destination
	$(KIND_KUBECTL) -n mediatore-e2e-gateway rollout status deploy/gateway --timeout=300s
	$(KIND_KUBECTL) -n mediatore-e2e-gateway rollout status deploy/destination --timeout=300s

kind-e2e-gateway: kind-banlieue-crds kind-broker kind-gateway ## ADR-0028 live: the real egress proxy tunnelling a claim's requests through a real Envoy to its one destination and nothing else, a node SVID refused by the validator, the cache standing in through a broker outage then denying, a released claim cut off
	$(KIND_KUBECTL) -n mediatore-system rollout restart deploy/mediatore
	$(KIND_KUBECTL) -n mediatore-system rollout status deploy/mediatore --timeout=300s
	./dev/kind/gateway-e2e.sh $(KIND_KUBECONFIG) $(KIND_SA_KUBECONFIG) $(SPIRE_TRUST_DOMAIN) $(KIND_DIR)/ek.pem $(KIND_DIR)/ek.hash $(KIND_DIR)/gateway/ca.pem

kind-e2e-gateway-policy: kind-banlieue-crds kind-broker kind-notaio kind-gateway ## ADR-0030 live: the gateway tier under a notaio bundle whose direct egress names the destination's second port; refused under policy.egress shadow (the broker logging what it would add, P006), opened at the real Envoy under enforce (P007 for an entry with rules, the audience endpoints unchanged)
	$(KIND_KUBECTL) -n mediatore-system rollout restart deploy/mediatore
	$(KIND_KUBECTL) -n mediatore-system rollout status deploy/mediatore --timeout=300s
	./dev/kind/gateway-e2e.sh $(KIND_KUBECONFIG) $(KIND_SA_KUBECONFIG) $(SPIRE_TRUST_DOMAIN) $(KIND_DIR)/ek.pem $(KIND_DIR)/ek.hash $(KIND_DIR)/gateway/ca.pem $(KIND_DIR)

kind-e2e-gateway-audience: kind-banlieue-crds kind-broker kind-notaio kind-gateway ## ADR-0055 live: the gateway-policy tier, then the broker in policy.audience_definitions.mode: bundles; a team SandboxAudience's Secret placed on the claim's tunnel and rotated with no broker restart, a platform audience read from OpenBao KV, the team audience refused from another namespace; then ADR-0061: what the guest was handed recorded at its first answer, a narrowing it rendered wider logged under policy.follow shadow, refused at the mint and the gateway under enforce, final until shadow
	$(KIND_KUBECTL) -n mediatore-system rollout restart deploy/mediatore
	$(KIND_KUBECTL) -n mediatore-system rollout status deploy/mediatore --timeout=300s
	./dev/kind/gateway-e2e.sh $(KIND_KUBECONFIG) $(KIND_SA_KUBECONFIG) $(SPIRE_TRUST_DOMAIN) $(KIND_DIR)/ek.pem $(KIND_DIR)/ek.hash $(KIND_DIR)/gateway/ca.pem $(KIND_DIR) audiences

kind-e2e-dex: kind-banlieue-crds kind-broker ## ADR-0013 live: the real CLI logs in at a real Dex and delegates the session, every token issue refreshes it, a group removal and a revocation at Dex release the claim
	$(KIND_KUBECTL) -n mediatore-system rollout restart deploy/mediatore
	$(KIND_KUBECTL) -n mediatore-system rollout status deploy/mediatore --timeout=300s
	./dev/kind/dex-e2e.sh $(KIND_KUBECONFIG) $(SPIRE_TRUST_DOMAIN) $(KIND_DIR)/ek.pem $(KIND_DIR)/ek.hash

kind-e2e-tpm: kind-vtpm kind-banlieue-crds kind-broker ## ADR-0018 live: an agent attesting with the vTPM behind the node on the image's agent.conf, the EK CA fail-closed, the node entry under that agent, re-attestation
	$(KIND_KUBECTL) -n mediatore-system rollout restart deploy/mediatore
	$(KIND_KUBECTL) -n mediatore-system rollout status deploy/mediatore --timeout=300s
	TPM_PLUGIN_AGENT_IMG=$(TPM_PLUGIN_AGENT_IMG) UPSTREAM_ROOT=$(KIND_DIR)/openbao/upstream-root.pem ./dev/kind/tpm-e2e.sh $(KIND_KUBECONFIG) $(SPIRE_TRUST_DOMAIN) $(KIND_VTPM_DIR)

kind-rehearse-migration: kind-banlieue-crds kind-broker ## ADR-0096's store move rehearsed by the copy path: the broker with its store at home (dev/kind/store-in-home, store.namespace: mediatore-system), a claim bound there, the store moved to mediatore-store with the guide's commands, the same claim's token issued after, a floor, a ban and a block carried unchanged; the ADR-0056 namespace move half retired for v0.6.4 (git history); not part of kind-e2e
	$(KIND_KUBECTL) -n mediatore-system rollout restart deploy/mediatore
	$(KIND_KUBECTL) -n mediatore-system rollout status deploy/mediatore --timeout=300s
	./dev/kind/migration-rehearsal.sh $(KIND_KUBECONFIG) $(SPIRE_TRUST_DOMAIN) $(KIND_DIR)/ek.pem $(KIND_DIR)/ek.hash $(KIND_DIR)

# No vTPM, no sudo, no kernel module: the script is the provider and the kind OpenBao the
# signer, so the tier runs wherever the others do and is part of kind-e2e and of CI's core
# shard. It restarts the SPIRE server three times (the bundle) and the broker twice (watcher.x509pop_pools for the run, the overlay's after).
kind-e2e-x509pop: kind-banlieue-crds kind-broker ## ADR-0049 and ADR-0104 live: OpenBao signing a guest's leaf for a provider's ServiceAccount (audience openbao, its own name in the URI SAN, one signing per login, refusals for anything else), the agent attesting on the image's agent-x509pop.conf as x509pop/<provider>/<machine UID>, refused without OpenBao's CA in the bundle, for another CA's leaf and for a leaf with no SAN, the node entry from the Provider's class and the machine's subject for a listed pool, the guest registering with --node-attestation x509pop, re-attestation, an unlisted pool still tpm
	UPSTREAM_ROOT=$(KIND_DIR)/openbao/upstream-root.pem ./dev/kind/x509pop-e2e.sh $(KIND_KUBECONFIG) $(SPIRE_TRUST_DOMAIN) $(KIND_DIR)/x509pop $(KIND_DIR)/ek.pem $(KIND_DIR)/ek.hash

kind-e2e-trap-catalogue: kind-create ## ADR-0080 live: the broker's token reads the one Secret <name>-traps in notaio's namespace through deploy/trap-catalogue and admits it with its own reader, verifier and floor; another Secret, a list, a write and a policy bundle in its place refused; a tenant's ServiceAccount refused
	$(KIND_KUBECTL) apply -f deploy/base/namespace.yaml -f deploy/base/store-namespace.yaml
	$(KIND_KUBECTL) apply -n mediatore-system -f deploy/base/serviceaccount.yaml
	$(KIND_KUBECTL) apply -f deploy/base/rbac.yaml
	@for ns in notaio-system sandboxes; do $(KIND_KUBECTL) create namespace $$ns --dry-run=client -o yaml | $(KIND_KUBECTL) apply -f -; done
	$(KIND_KUBECTL) apply -k deploy/trap-catalogue
	@./dev/kind/sa-kubeconfig.sh $(KIND_KUBECONFIG) $(KIND_SA_KUBECONFIG)
	@# The Role reaches one name; a tenant reaches nothing there (the API server's own answer).
	@[ "$$($(KIND_KUBECTL) auth can-i get secret/deployment-traps -n notaio-system --as=system:serviceaccount:mediatore-system:mediatore)" = yes ]
	@[ "$$($(KIND_KUBECTL) auth can-i get secret/deployment-traps -n notaio-system --as=system:serviceaccount:sandboxes:default)" = no ]
	@[ "$$($(KIND_KUBECTL) auth can-i list secrets -n notaio-system --as=system:serviceaccount:mediatore-system:mediatore)" = no ]
	MEDIATORE_LIVE_KUBECONFIG=$(CURDIR)/$(KIND_SA_KUBECONFIG) MEDIATORE_LIVE_ADMIN_KUBECONFIG=$(CURDIR)/$(KIND_KUBECONFIG) \
	  cargo test -p mediatore --test live_trap_catalogue -- --ignored --test-threads=1

kind-e2e: kind-e2e-entries kind-e2e-mtls kind-e2e-watcher kind-e2e-sandbox kind-e2e-dex kind-e2e-policy kind-e2e-teams kind-e2e-trap-catalogue kind-e2e-x509pop kind-e2e-gateway kind-e2e-gateway-audience ## Every live suite against kind that needs nothing of the host (grows with the roadmap); kind-e2e-tpm needs a vTPM

kind-e2e-ci: ## CI shape: $(KIND_E2E_SUITES), cluster state on failure, cluster deleted after
	@$(MAKE) $(KIND_E2E_SUITES) || { $(MAKE) kind-e2e-logs; $(MAKE) kind-delete; exit 1; }
	@$(MAKE) kind-delete

kind-e2e-logs: ## What a failing live suite needs: entries, policy, broker and client pods, controller-manager and server logs
	-$(KIND_KUBECTL) get clusterstaticentries -o yaml
	-$(KIND_KUBECTL) get clusterspiffeids -o yaml
	-$(KIND_KUBECTL) -n mediatore-system get pods -o wide
	-$(KIND_KUBECTL) -n mediatore-system logs deploy/mediatore --tail=200
	-$(KIND_KUBECTL) -n mediatore-system logs deploy/mediatore-dex --tail=80
	-$(KIND_KUBECTL) -n mediatore-system logs deploy/mediatore-openbao --tail=60
	-$(KIND_KUBECTL) -n mediatore-system logs deploy/mediatore-glauth --tail=30
	-$(KIND_KUBECTL) -n mediatore-system get refreshtokens.dex.coreos.com
	-$(KIND_KUBECTL) -n mediatore-e2e-sandbox logs pod/cli-1 --tail=60
	-$(KIND_KUBECTL) -n mediatore-e2e get pods -o wide
	-$(KIND_KUBECTL) -n mediatore-system get lease mediatore-watcher -o yaml
	-$(KIND_KUBECTL) -n mediatore-e2e-watcher get virtualmachines,virtualmachineclaims -o yaml
	-$(KIND_KUBECTL) -n mediatore-e2e-sandbox get agentsandboxes,virtualmachineclaims,pods -o yaml
	-$(KIND_KUBECTL) -n mediatore-e2e-gateway get pods -o wide
	-$(KIND_KUBECTL) -n mediatore-e2e-gateway logs deploy/gateway -c envoy --tail=80
	-$(KIND_KUBECTL) -n mediatore-e2e-gateway logs deploy/gateway -c authorizer --tail=80
	-$(KIND_KUBECTL) -n mediatore-e2e-gateway logs deploy/destination --tail=30
	-$(KIND_KUBECTL) -n mediatore-e2e-sandbox logs pod/node --tail=50
	-$(KIND_KUBECTL) -n mediatore-e2e-sandbox get sandboxpolicies,exposureceilings,configmaps -o yaml
	-$(KIND_KUBECTL) -n notaio-system get pods -o wide
	-$(KIND_KUBECTL) -n notaio-system logs deploy/notaio --tail=80
	-$(KIND_KUBECTL) -n mediatore-e2e-tpm get pods -o wide
	-$(KIND_KUBECTL) -n mediatore-e2e-tpm logs deploy/member -c spire-agent --tail=80
	-$(KIND_KUBECTL) -n mediatore-e2e-tpm logs deploy/member -c guest --tail=40
	-$(KIND_KUBECTL) -n mediatore-e2e-x509pop get pods,virtualmachines,providers -o wide
	-$(KIND_KUBECTL) -n mediatore-e2e-x509pop logs deploy/member -c spire-agent --tail=80
	-$(KIND_KUBECTL) -n mediatore-e2e-x509pop logs deploy/member -c guest --tail=40
	-$(KIND_KUBECTL) get sandboxnodes -A
	-$(KIND_KUBECTL) get sandboxnamespaces -o yaml
	-$(KIND_KUBECTL) -n $(SPIRE_NAMESPACE) exec spire-server-0 -c spire-server -- spire-server agent list
	-$(KIND_KUBECTL) get validatingadmissionpolicy mediatore-clusterstaticentry mediatore-agentsandbox-subject mediatore-agentsandbox-status -o yaml
	-$(KIND_KUBECTL) -n $(SPIRE_NAMESPACE) logs statefulset/spire-server -c spire-controller-manager --tail=200
	-$(KIND_KUBECTL) -n $(SPIRE_NAMESPACE) logs statefulset/spire-server -c spire-server --tail=100
	-$(KIND_KUBECTL) get pods -A

# ----- CALM (architecture-as-code, FINOS) --------------------------------------

# npm ci installs exactly the lockfile (it fails when package.json and the lockfile disagree),
# checks every tarball against its integrity hash, and runs no install script. It writes
# node_modules/.package-lock.json, so a lockfile change reinstalls.
$(CALM_TOOLS)/node_modules/.package-lock.json: $(CALM_TOOLS)/package.json $(CALM_TOOLS)/package-lock.json
	@command -v npm >/dev/null 2>&1 || { echo "Error: npm not found. Install Node.js"; exit 1; }
	npm ci --prefix $(CALM_TOOLS) --ignore-scripts --no-audit --no-fund

calm-install: $(CALM_TOOLS)/node_modules/.package-lock.json ## Install the CALM CLI from tools/calm/package-lock.json

calm-validate: calm-install ## Validate the CALM architecture against the meta-schema
	$(CALM) validate \
	  -a $(CALM_ARCH) \
	  -f pretty
	$(CALM) validate \
	  -a $(CALM_PKI) \
	  -f pretty

calm-diagrams: calm-install ## Render CALM Mermaid diagrams into $(CALM_DIAGRAMS_OUT)
	@mkdir -p $(CALM_DIAGRAMS_OUT)
	@# Remove only the files the CLI is about to (re)produce, never the whole dir.
	@rm -f $(CALM_DIAGRAMS_OUT)/system.md $(CALM_DIAGRAMS_OUT)/flows.md $(CALM_DIAGRAMS_OUT)/pki.md $(CALM_DIAGRAMS_OUT)/*.hbs
	$(CALM) template \
	  -a $(CALM_ARCH) \
	  -d $(CALM_TEMPLATES) \
	  -o $(CALM_DIAGRAMS_OUT)
	$(CALM) template \
	  -a $(CALM_PKI) \
	  -d $(CALM_PKI_TEMPLATES) \
	  -o $(CALM_DIAGRAMS_OUT)
	@for f in $(CALM_DIAGRAMS_OUT)/*.hbs; do \
	  [ -e "$$f" ] || continue; \
	  mv "$$f" "$${f%.hbs}"; \
	done
	@echo "✓ CALM diagrams written to $(CALM_DIAGRAMS_OUT)/"

# ----- Documentation (MkDocs Material) -----------------------------------------

docs: ## Build the MkDocs site into site/ (CALM diagrams are committed; see calm-diagrams)
	@command -v poetry >/dev/null 2>&1 || { echo "Error: Poetry not found. Install: curl -sSL https://install.python-poetry.org | python3 -"; exit 1; }
	@echo "Ensuring documentation dependencies are installed..."
	@poetry install --no-interaction --quiet
	@echo "Building MkDocs site..."
	@poetry run mkdocs build --strict
	@echo "✓ Documentation built at site/index.html"

docs-serve: ## Serve docs locally with live reload at http://127.0.0.1:8000
	@command -v poetry >/dev/null 2>&1 || { echo "Error: Poetry not found. Install: curl -sSL https://install.python-poetry.org | python3 -"; exit 1; }
	@poetry install --no-interaction --quiet
	@echo "Starting MkDocs server at http://127.0.0.1:8000 (live reload)..."
	@poetry run mkdocs serve --livereload

docs-clean: ## Remove docs build artefacts and venv
	@rm -rf site/ .venv/
	@echo "✓ Documentation artefacts cleaned"

clean: ## Remove build artifacts
	cargo clean
	rm -rf dist

# ----- Secret scanning (gitleaks) ------------------------------------------------
#
# The same gate as bindy's: `make gitleaks` scans the whole git history (CI runs it on
# every pull request and push to main, .github/workflows/gitleaks.yaml), and
# `make install-git-hooks` makes every commit scan its staged changes first. gitleaks is
# pinned by version AND by the SHA-256 of each platform's download, installed into
# GITLEAKS_DIR: no sudo, nothing unverified. Bump the version and all four digests together
# (they are in the release's gitleaks_<version>_checksums.txt).
GITLEAKS_VERSION             ?= 8.30.1
GITLEAKS_SHA256_linux_x64    ?= 551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
GITLEAKS_SHA256_linux_arm64  ?= e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080
GITLEAKS_SHA256_darwin_x64   ?= dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709
GITLEAKS_SHA256_darwin_arm64 ?= b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5
GITLEAKS_DIR      ?= $(CURDIR)/target/tools
GITLEAKS_PLATFORM := $(shell uname -s | tr '[:upper:]' '[:lower:]')_$(patsubst x86_64,x64,$(patsubst aarch64,arm64,$(shell uname -m)))
GITLEAKS          ?= $(GITLEAKS_DIR)/gitleaks-$(GITLEAKS_VERSION)
GITLEAKS_FLAGS    ?= --no-banner --redact --verbose --config .gitleaks.toml --gitleaks-ignore-path .gitleaksignore

.PHONY: gitleaks gitleaks-install gitleaks-staged gitleaks-config-test install-git-hooks

gitleaks-install: ## Install gitleaks GITLEAKS_VERSION into GITLEAKS_DIR, checked against its pinned SHA-256
	@[ -x "$(GITLEAKS)" ] || { \
	  sha="$(GITLEAKS_SHA256_$(GITLEAKS_PLATFORM))"; \
	  [ -n "$$sha" ] || { echo "gitleaks-install: no pinned digest for $(GITLEAKS_PLATFORM)" >&2; exit 1; }; \
	  tgz="gitleaks_$(GITLEAKS_VERSION)_$(GITLEAKS_PLATFORM).tar.gz"; \
	  tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	  curl -sSLf --retry 3 --retry-all-errors --retry-delay 2 -o "$$tmp/$$tgz" \
	    "https://github.com/gitleaks/gitleaks/releases/download/v$(GITLEAKS_VERSION)/$$tgz" && \
	  { command -v sha256sum >/dev/null && sum="sha256sum" || sum="shasum -a 256"; \
	    echo "$$sha  $$tmp/$$tgz" | $$sum -c - >/dev/null; } && \
	  tar -xzf "$$tmp/$$tgz" -C "$$tmp" gitleaks && \
	  mkdir -p "$(GITLEAKS_DIR)" && install -m 0755 "$$tmp/gitleaks" "$(GITLEAKS)" && \
	  echo "gitleaks $(GITLEAKS_VERSION) installed in $(GITLEAKS_DIR)"; }

gitleaks: gitleaks-install ## Scan the whole git history for secrets (.gitleaks.toml, .gitleaksignore)
	@$(GITLEAKS) git $(GITLEAKS_FLAGS) .

gitleaks-staged: gitleaks-install ## Scan only the staged changes for secrets (what the pre-commit hook runs)
	@$(GITLEAKS) git $(GITLEAKS_FLAGS) --pre-commit --staged .

gitleaks-config-test: gitleaks-install ## Prove the configuration allows no path wholesale: a key planted under .cargo/ and under a crate's tests/ is found, committed and staged
	@GITLEAKS="$(GITLEAKS)" ./scripts/gitleaks-config-test.sh

install-git-hooks: ## Install the pre-commit hook that runs gitleaks on the staged changes
	@hooks=$$(git rev-parse --git-path hooks); \
	  top=$$(cd "$$(git rev-parse --git-common-dir)/.." && pwd); \
	  hook="$$hooks/pre-commit"; target="$$top/scripts/pre-commit-gitleaks.sh"; \
	  if [ -e "$$hook" ] && [ "$$(readlink "$$hook")" != "$$target" ]; then \
	    echo "install-git-hooks: $$hook already exists and is not this hook; not replacing it" >&2; exit 1; \
	  fi; \
	  mkdir -p "$$hooks" && ln -sf "$$target" "$$hook" && \
	  echo "pre-commit hook installed: $$hook -> scripts/pre-commit-gitleaks.sh (bypass: git commit --no-verify)"
