# Blue Team implementation checklist

Task status is recorded below. No implementation permission implied. Use [plan.md](plan.md) for commands, approvals and checkpoint rules; [requirements.md](requirements.md) maps every accepted decision. Paths are proposed and must be reconciled with actual checkout. Each task is a bounded focused slice (target S/M, roughly 1–5 source files; split if larger). Tests first for behavior; include denial/edge case, record commands/results/skips. Explicit authorization for each task and separately for live tests, installs, destructive operations and Git development commits. Do not start next task automatically. At every checkpoint, verify completed slices and review before proceeding.

**Current checkpoint (2026-12-08, through `ad84ed0`).** See the [current evidence ledger](#december-8-implementation-checkpoint), [completion roadmap](plan.md#completion-roadmap), and [stabilization checklist](#stabilization-checklist). B18/G8 remains parked.


## Phase 0 — Qualification

### B00 — Owner signoff and repository preflight
- [x] **Complete**

**Depends on:** None. **Reference:** README.md; requirements.md.

**Work:** Read actual repo instructions and branch, compare package scope; resolve contradictory Blue deferral and case-sensitive names with owner.

**Acceptance:** Working branch and dirty state documented; owner authorizes next task explicitly; existing Red plans/evidence preserved.

**Verification:** Read-only git status, rev-parse, inspect instructions; no source changes. Also run relevant focused checks and `git diff --check` for edits.

**Likely areas:** Planning only.

**Evidence:** `feat/blue-team` at `5d9c5d46f2e72070bdaf0f3ec716d0135fd2895f` matches the planning reference commit. Pre-existing changes were uppercase `AGENTS.md` modified, lowercase `agents.md` deleted, and `.codex/`, the handoff, Blue planning package, and deferred backlog untracked. Owner confirmed uppercase authority, intentional lowercase removal, supersession of historical Blue deferral, preservation of Red behavior/plans/evidence, and authorization of B01. Lowercase deletion staged as directed; Red plans match HEAD.

### B01 — Baseline and seam audit
- [x] **Complete**

**Depends on:** B00. **Reference:** research.md; code-structure.md.

**Work:** Recheck registry, Red admission/queue/handoff/deletion, logs, verification and frontend; establish baseline before edits.

**Acceptance:** Actual seams and blockers documented; offline and frontend baseline results recorded if authorized; no historical pass claims.

**Verification:** Existing offline suite and frontend test/build per plan, report skips; read-only if execution not authorized. Also run relevant focused checks and `git diff --check` for edits.

**Likely areas:** Qualification notes.

**Checkout findings:**

- `dashboard/api/console.py` loads the registry and wires the Red runtime and operator routes. `services/target_registry.py` validates cross references; Red policy binds authorization to the target fingerprint. Preserve the existing serialized registry contract.
- `dashboard/api/red_operator.py` authenticates commands before dispatch. `services/red_command_service.py` enforces assessment mode and delegates admission to the supervisor. `services/red_assessment_queue.py` validates Red work types, resource classes, and active jobs, and claims jobs by lease. Cross-team admission is outside this Red queue contract.
- `services/red_evidence_store.py` finalizes the verified finding set, creates append-only pending handoffs for confirmed findings, and exposes them through `list_pending_handoffs`. `services/red_assessment_store.py` hides terminal idle assessments using history tombstones and retains their evidence. The current deletion gate checks Red activity; integrated Blue references need a separate admission/deletion check before integration.
- `dummy_apps/vulnerable_store/app/structured_logging.py` supplies sanitized structured events; the target registry declares the JSONL source. Event availability and passive monitoring coverage require B06 qualification.
- `infrastructure/executor/run_verification_test.py` uses a fixed registry and `verification/functional.py` uses a fixed internal target address. The existing Compose setup uses fixed container names, and the target image copies verification assets. Candidate isolation and trusted verifier compatibility remain B04/B05 gates.
- `dashboard/frontend/src/routes.ts` and `App.tsx` provide the existing Overview and Red shell. Route, UI, and API checks provide the frontend regression baseline.

**Evidence:** `feat/blue-team` at `5d9c5d46f2e72070bdaf0f3ec716d0135fd2895f`. Frontend `npm --prefix dashboard/frontend test` passed all ten scripts; `npm --prefix dashboard/frontend run build` and the planned `.venv/bin/ruff check` passed. Forty focused Python tests passed across target registry, Red queue, Red evidence store, and static Docker isolation configuration. Red plans match HEAD. Historical SHA-256 values in the deleted lowercase instructions differ from the current tracked Red plans; current files were preserved under owner direction.

**Offline baseline:** The sandbox denied a write on a local Unix socket pair with `EPERM`. A standalone AnyIO blocking portal reproduced the `TestClient` stall in the sandbox and passed outside it. The approved run outside the sandbox used the plan's `.venv/bin/python -B -m pytest` command with cache and plugin autoload disabled and all three live Red opt-ins unset. Result: **504 passed, 3 skipped in 107.99s**, exit 0. The skips were the opt-in Docker lab tests (T34, T35, and live receipt). No application or fixture changes were needed.

### B02 — Qualify dependency and provisioning choices
- [x] **Complete**

**Depends on:** B01. **Reference:** research.md.

**Work:** Select pinned local tools and dependency inputs, OS/architecture and resource inventory.

**Acceptance:** Record exact versions/licenses/lock provenance and offline behavior; provisioning approval separate; optional tools justified or omitted.

**Verification:** Official docs and local version/lock checks when authorized; no automatic install. Also run relevant focused checks and `git diff --check` for edits.

**Likely areas:** Qualification notes, proposed lock changes only after authorization.

**Host on 2026-12-02.** Linux Mint 22.3, x86-64, glibc 2.39, 4 logical CPUs, 7,815 MiB total RAM and 31 GiB available on the workspace filesystem. Docker daemon and CLI 29.7.2, Compose 5.4.0, Python 3.12.3, pip 24.0 in the temporary venv, Node 22.22.0, npm 10.9.4, Git 2.43.0 and Ruff 0.16.9. The existing project venv passed `pip check` and had none of the three proposed Python tools installed.

**Provisioning decision.** Use a dedicated CPython 3.12 Linux AMD64 wheelhouse and separately cache the digest-pinned CRS image. Stage both with explicit approval before sessions. This run used an owner-approved temporary venv and the local Docker cache. Omit Bandit from the initial dependency set pending evidence of incremental coverage in B03.

- Semgrep CE 1.187.0, LGPL-2.1-or-later, using the PyPI `manylinux_2_34_x86_64` wheel and the OSS engine. Its local-only smoke test used a local rule, metrics off and the version check disabled. [PyPI release](https://pypi.org/project/semgrep/1.187.0/) · [Semgrep CLI](https://docs.semgrep.dev/cli-reference)
- LibCST 1.9.0, MIT with bundled notices covering PSF and Apache-2.0 material, using the PyPI `cp312-cp312-manylinux_2_28_x86_64` wheel. [PyPI release](https://pypi.org/project/libcst/1.9.0/) · [Versioned license](https://github.com/Instagram/LibCST/blob/v1.9.0/LICENSE)
- OWASP CRS 4.31.0 with ModSecurity 3.0.17, nginx connector 1.0.4 and nginx 1.30.8 Alpine. The image packaging, CRS and ModSecurity use Apache-2.0. Pin the published Linux AMD64 manifest for `4.31.0-nginx-alpine-202611300311` as `owasp/modsecurity-crs@sha256:108ce7127569c9680bb1b581a705f5d001a6db3922c6be9310bf9f9e502a2775`. [Image tags](https://hub.docker.com/r/owasp/modsecurity-crs/tags) · [Image license](https://github.com/coreruleset/modsecurity-crs-docker/blob/main/LICENSE) · [CRS license](https://github.com/coreruleset/coreruleset/blob/main/LICENSE) · [ModSecurity license](https://github.com/owasp-modsecurity/ModSecurity/blob/v3.0.17/LICENSE)
- The existing CPython 3.13 Linux AMD64 target lock at `5d9c5d4` is `requirements/isolated-py313-linux-amd64.lock` with SHA-256 `3d84eb8eaa26e493ac8ef8394a064145f54d6d40cfd54e85dbdcea0764c30028`. The existing Dockerfile pins its base image but fetches wheels during build. B04 covers the target-only build and offline target artifact verification.

**Offline verification.** All 69 wheel SHA-256 values matched the non-yanked files listed in the official PyPI release metadata. A fresh venv installed from the wheelhouse using `--no-index --only-binary=:all: --require-hashes` in a loopback-only Linux network namespace. `pip check` passed, and pip rejected a deliberately incorrect hash. Semgrep returned one match for the benign marker and none for the control. LibCST round-tripped the sample unchanged. Syscall traces showed no IPv4 or IPv6 connection or send attempts during the install and both smoke runs. The pinned CRS image ran non-root with capabilities dropped under `--network none --pull never`, loaded 864 local and zero remote rules in `DetectionOnly`, and returned HTTP 200 with the expected body through a benign loopback proxy request. These runs establish provisioning and startup behavior. B03, B04 and B06 cover source qualification, target isolation and monitoring coverage.

**Dependency audit and remaining gate.** OSV reported eight advisories across `mcp==1.29.0`, `opentelemetry-api==1.37.0` and `wcmatch==8.5.2`. Semgrep 1.187.0 requires `mcp==1.29.0`, `opentelemetry-api~=1.37.0` and `wcmatch~=8.3`, which exclude the published fixes. Keep this lock scoped to controlled, offline qualification fixtures with trusted local rules. Before using Semgrep on untrusted source in Blue sessions, B07 needs a compatible patched release or an owner-approved mitigation backed by evidence. [MCP advisory](https://osv.dev/vulnerability/GHSA-5h93-6whr-6q8j) · [OpenTelemetry advisory](https://osv.dev/vulnerability/GHSA-mf5v-w3w3-f6cg) · [wcmatch advisory](https://osv.dev/vulnerability/GHSA-53pm-wgxf-c6qf)

**Regression evidence.** `tests/test_isolated_build_inputs.py` and `tests/test_docker_isolation_config.py` passed all 28 tests. The tracked Red plans matched HEAD.

<details>
<summary>Verified B02 wheel lock for CPython 3.12 on Linux AMD64</summary>

SHA-256 of the 69 lock lines with LF endings and a final newline is `fdf97e57924f6948276eacc48b546f383c0579310ca2562721bf77d9d96e87e2`.

```text
annotated-types==0.8.0 --hash=sha256:f072f4d804ea359e4eaf198b1af7a8b0943881a87f31bb764f8bf219bb9419e0
anyio==4.16.0 --hash=sha256:c66ae634e0b8228396b801741beb3294326d4b6102f7bba4041c0dfb58c29026
attrs==26.1.0 --hash=sha256:c647aa4a12dfbad9333ca4e71fe62ddc36f4e63b2d260a37a8b83d2f043ac309
boltons==21.0.0 --hash=sha256:b9bb7b58b2b420bbe11a6025fdef6d3e5edc9f76a42fb467afe7ca212ef9948b
bracex==3.2.4 --hash=sha256:82e9e738b63fca213c33211d30b0b1ca330896a1091736e78da2c1bcda93ab30
certifi==2026.11.20 --hash=sha256:7422df25243767b9877031a2248cb14d09ddac9beee846f4cef3d5c9191d488f
cffi==2.1.1 --hash=sha256:c1453022f490d2459a11819d83ad1d586e9ff65a12ac3e705ffebd46d3685dcf
charset-normalizer==3.5.3 --hash=sha256:e5e4785d8a0adeadfbdf75f4efc357911842674651cbafd7e97f69b11ec3cbc6
click==8.4.2 --hash=sha256:e6f9f66136c816745b9d65817da91d61d957fb16e02e4dcd0552553c5a197b76
click-option-group==0.5.10 --hash=sha256:667f9dafdbe15f69c7e877e14c94175ab2e16b6a1ab4b7ffac51513ed624a8dc
colorama==0.4.6 --hash=sha256:4f1d9991f5acc0ca119f9d443620b77f9d6b33703e51011c16baf57afb285fc6
cryptography==51.0.0 --hash=sha256:f757462a434cacd8ce84f669b6ff375bf4dcf15588bbba66fa8fd0ddb8b6483d
exceptiongroup==1.2.2 --hash=sha256:3111b9d131c238bec2f8f516e123e14ba243563fb135d3fe885990585aa7795b
face==26.0.1 --hash=sha256:ab0a83c37c9789dce658a67a9a80eafaa113c9ec37c5a9d950ff5480542a062d
glom==25.12.0 --hash=sha256:b9f21e77f71a6576a43864e85066b8cc3f0f778d0d50961563f8981377a6dcb1
googleapis-common-protos==1.76.0 --hash=sha256:59e13344a9f3651aa201a03e2bee815a3bf43a4baf1f9ff8a9b62a840ce25fac
h11==0.16.0 --hash=sha256:63cf8bbe7522de3bf65932fda1d9c2772064ffb3dae62d55932da54b31cb6c86
httpcore==1.0.9 --hash=sha256:2d400746a40668fc9dec9810239072b40b4484b640a8c38fd654a024c7a1bf55
httpx==0.29.0 --hash=sha256:6734dcf742ced6e8018e45d3f9f7728975b6b3e1085a24f3e2c056069d858bd1
httpx-sse==0.4.3 --hash=sha256:0ac1c9fe3c0afad2e0ebb25a934a59f4c7823b60792691f779fad2c5568830fc
idna==3.20 --hash=sha256:ab7ae7122974553370f0bdb919e1a960b2cd1bc1ef0276416d896db81c14582c
importlib-metadata==8.7.1 --hash=sha256:5a1f80bf1daa489495071efbb095d75a634cf28a8bc299581244063b53176151
jsonschema==4.25.1 --hash=sha256:3fba0169e345c7175110351d456342c364814cfcf3b964ba4587f22915230a63
jsonschema-specifications==2025.9.1 --hash=sha256:98802fee3a11ee76ecaca44429fda8a41bff98b00a0f2838151b113f210cc6fe
libcst==1.9.0 --hash=sha256:8d731abe1307720ea1a52d447555e8443a6d130e0e520243c0634a58f6edbc9d
markdown-it-py==4.3.0 --hash=sha256:7aa1511a46c39138de78d9eba92ce47e63124d8003fc98b3a351909e04239efa
mcp==1.29.0 --hash=sha256:f5a075bb611f23d6f4d080c6a1699fa62772eebc562ba9e66b306ddde1c755f7
mdurl==0.1.2 --hash=sha256:84008a41e51615a49fc9966191ff91509e3c40b939176e643fd50a5c2196b8f8
opentelemetry-api==1.37.0 --hash=sha256:accf2024d3e89faec14302213bc39550ec0f4095d1cf5ca688e1bfb1c8612f47
opentelemetry-exporter-otlp-proto-common==1.37.0 --hash=sha256:53038428449c559b0c564b8d718df3314da387109c4d36bd1b94c9a641b0292e
opentelemetry-exporter-otlp-proto-http==1.37.0 --hash=sha256:54c42b39945a6cc9d9a2a33decb876eabb9547e0dcb49df090122773447f1aef
opentelemetry-instrumentation==0.58b0 --hash=sha256:50f97ac03100676c9f7fc28197f8240c7290ca1baa12da8bfbb9a1de4f34cc45
opentelemetry-instrumentation-requests==0.58b0 --hash=sha256:672a0be0bb5b52bea0c11820b35e27edcf4cd22d34abe4afc59a92a80519f8a8
opentelemetry-instrumentation-threading==0.58b0 --hash=sha256:eacc072881006aceb5b9b6831bcdce718c67ef6f31ac0b32bd6a23a94d979b4a
opentelemetry-proto==1.37.0 --hash=sha256:8ed8c066ae8828bbf0c39229979bdf583a126981142378a9cbe9d6fd5701c6e2
opentelemetry-sdk==1.37.0 --hash=sha256:8f3c3c22063e52475c5dbced7209495c2c16723d016d39287dfc215d1771257c
opentelemetry-semantic-conventions==0.58b0 --hash=sha256:5564905ab1458b96684db1340232729fce3b5375a06e140e8904c78e4f815b28
opentelemetry-util-http==0.58b0 --hash=sha256:6c6b86762ed43025fbd593dc5f700ba0aa3e09711aedc36fd48a13b23d8cb1e7
packaging==26.4 --hash=sha256:81383611a09c1bc0b08b76e0fd5829d7c6824c65b27a6aee339da133f4233ea2
peewee==3.19.0 --hash=sha256:de220b94766e6008c466e00ce4ba5299b9a832117d9eb36d45d0062f3cfd7417
protobuf==6.33.6 --hash=sha256:e9db7e292e0ab79dd108d7f1a94fe31601ce1ee3f7b79e0692043423020b0593
pycparser==3.12 --hash=sha256:a076f3f489b39b43ed13563a1dafe42447445bec2e294154ec5c57fcdda4c85e
pydantic==2.14.4 --hash=sha256:653a2ad9f6d8858529c77c72717d0ea991d6c6837fe683246b2f4b2bbfc3fadc
pydantic-core==2.50.5 --hash=sha256:470bbc2495367f60d3ca849a8039e4c164701d10637e7743f4427d92651bdb6d
pydantic-settings==2.16.3 --hash=sha256:d1db16a2d34006323a1b42c0640898da58adfbad7ec30baaa9e2b18aafc08999
pygments==2.21.0 --hash=sha256:2363c69b61c4a97c838da3b130dcd6468f4848992b21a82f2a63ec34377137d9
pyjwt==2.15.1 --hash=sha256:42d59d631f7768a1028a64c7ff581a9bf7519804daf91fc5b6c56e30eec5e193
python-dotenv==1.2.4 --hash=sha256:42269a8a5b3fd54ffa6f3d84b18abed50064717576b4ecf03dc4a55d8aa04fdc
python-multipart==0.0.34 --hash=sha256:ebacd224bd686eee2f9aa1066a657affe07435a185834e05e5235e2e59173e91
pyyaml==6.0.4 --hash=sha256:93bfb2459195406a518e2f487a9bbf01df240175f31e06f5a252ac6734c7bbf0
referencing==0.37.0 --hash=sha256:381329a9f99628c9069361716891d34ad94af76e461dcb0335825aecc7692231
requests==2.34.2 --hash=sha256:2a0d60c172f83ac6ab31e4554906c0f3b3588d37b5cb939b1c061f4907e278e0
rich==15.0.0 --hash=sha256:33bd4ef74232fb73fe9279a257718407f169c09b78a87ad3d296f548e27de0bb
rpds-py==2026.9.1 --hash=sha256:addeda51556dac7c1a2f14cda62db8b621cd12afba3091d03a96c72932387eab
ruamel-yaml==0.19.1 --hash=sha256:27592957fedf6e0b62f281e96effd28043345e0e66001f97683aa9a40c667c93
ruamel-yaml-clib==0.2.15 --hash=sha256:11e5499db1ccbc7f4b41f0565e4f799d863ea720e01d3e99fa0b7b5fcd7802c9
semantic-version==2.10.0 --hash=sha256:de78a3b8e0feda74cabc54aab2da702113e33ac9d9eb9d2389bcf1f58b7d9177
semgrep==1.187.0 --hash=sha256:ad160ed527bd153b96616814366a6d17f451d37babf75df6705327aede0cc8bd
sse-starlette==3.7.1 --hash=sha256:c1bb3af0508c6c24cd4ab6257047654bbec01456a424bed36b36e8020cd7a37f
starlette==1.10.0 --hash=sha256:478c0ab3b4ced6e82719849c118fa406f0278a3499c1a898cd15cd31bdc38ce4
structlog==26.1.0 --hash=sha256:e081a26d6c373e6d201eca24eede26d8ffab07f88f477822e679183428d3d91e
tomli==2.4.1 --hash=sha256:136443dbd7e1dee43c68ac2694fde36b2849865fa258d39bf822c10e8068eac5
typing-extensions==4.16.0 --hash=sha256:481caa481374e813c1b176ada14e97f1f67a4539ce9cfeb3f350d78d6370c2e8
typing-inspection==0.4.5 --hash=sha256:bc210535442b39e1bf2805e0c7a17dfd6a4ace760c84c7f7d16245d23a6b1c39
urllib3==2.8.0 --hash=sha256:0cf3cae568d36aa9576b28dfb35f11328f1cb974ca7647d9475ebb86c75ac6e3
uvicorn==0.55.0 --hash=sha256:bee604c5af6e15fb0584913c632b222c09db1048c26fc05053203207c4b9e37d
wcmatch==8.5.2 --hash=sha256:17d3ad3758f9d0b5b4dedc770b65420d4dac62e680229c287bf24c9db856a478
wrapt==1.17.3 --hash=sha256:042ec3bb8f319c147b1301f2393bc19dba6e176b7da446853406d041c36c7828
zipp==4.1.2 --hash=sha256:b30cb6cd253122169c47de245ca24a86bac2a5d3802ba15bf7ba6414eb9e144d
```

</details>

**Semgrep recheck.** PyPI still lists 1.187.0 with the same constraints. OSV lists fixes starting at MCP 1.30.0, OpenTelemetry API 1.45.2 for both advisories, and wcmatch 11.2. None satisfies the current Semgrep requirements. The B02 temporary environment passed `pip check` again and supplied B03. [PyPI metadata](https://pypi.org/pypi/semgrep/1.187.0/json)

> Checkpoint after B02: review actual evidence, run relevant regression checks, record blockers and obtain owner approval before next slice.

### B03 — Qualify source localization and transformation
- [x] **Complete**

**Depends on:** B02. **Reference:** research.md; remediation-policy.md.

**Work:** Use bounded offline source fixtures without answer-bearing manifests; compare Semgrep/AST/LibCST and conditional Bandit.

**Acceptance:** Supported patterns independently localized; deterministic structural edits preserve unrelated code; benign/unsupported negative cases and incremental tool coverage recorded.

**Verification:** Offline fixture tests, diff and repeated output comparisons; no live target. Also run relevant focused checks and `git diff --check` for edits.

**Likely areas:** Qualification fixtures/notes.

**Evidence.** [B03 qualification harness](qualification/b03.py) generated 12 Python-only fixtures in a temporary directory and scanned only that directory. Two variations per family covered SQLite value binding, HTML text encoding for known tags and confined reads under a controlled root. The runner keeps the expected outcomes outside Semgrep's scan directory. The temporary B02 venv supplied Semgrep CE 1.187.0 and LibCST 1.9.0 inside a loopback-only network namespace.

- Semgrep located all six eligible lines. It also flagged three unsupported forms and one already-encoded HTML control. The AST applicability check independently located all six eligible lines and rejected all six controls. Dynamic SQL, script context and unknown path root type require review.
- LibCST produced exactly the six expected edits, preserving unrelated code and comments byte-for-byte. The edited calls passed ordinary SQLite input with an apostrophe, escaped HTML text, permitted file reads and rejection of a file outside the controlled root. The path fixture assumes a controlled root without concurrent filesystem mutation. Two fresh offline runs produced identical source digests and diffs. Report SHA-256 `3d9cc1dab335f81e190e64a36f0bf076ca1d9604a8b52b7288c9a591d0f650b4`.
- Bandit remains omitted. Semgrep found every eligible case in this bounded corpus and the AST check resolved edit eligibility. Bandit was not benchmarked. Operational Semgrep use remains gated by B07.
- Ruff lint and format checks passed. All 28 focused build-input and isolation configuration tests passed. The tracked Red plans match HEAD.

To reproduce from the repository root with the B02 environment available:

```sh
unshare --user --map-root-user --net /tmp/mars-b02.ZpcQDuTW/venv/bin/python -B tasks/blue-team/qualification/b03.py
```

### B04 — Qualify isolated target repo and candidate build
- [x] **Complete**

**Depends on:** B02. **Reference:** security-design.md; remediation-policy.md.

**Work:** Prove target-only snapshot/build and managed Git store; establish authorized write/resource/retention bounds.

**Acceptance:** No main repo/oracle/host credentials in candidate; separate resources and network, quotas and expected identity verified; exact provisional limits confirmed or refined.

**Verification:** Static Compose/build checks first; only separately authorized disposable lab isolation tests; verify git namespace and unchanged original. Also run relevant focused checks and `git diff --check` for edits.

**Likely areas:** Candidate build/Compose proposal, qualification notes.

**Qualification scope.** The live test used a benign Python fixture and the existing target dependency lock. Static review of MARS at `5d9c5d4` found that the existing Dockerfile includes MARS internals and verification assets. The application also imports `schemas.logging`, which depends on `schemas.common`. Any target-only import needs to account for those shared modules without including the rest of the control plane. The follow-up below qualifies the actual import and startup.

**Verified on Docker Engine 29.7.2, Compose 5.4.0 and cgroup v2.**

- **Offline build.** Provisioned the pinned Python 3.13 Linux AMD64 base and all 30 wheels once. SHA-256 checks matched the tracked lock. An uncached build used `--network none` and a read-only BuildKit mount to install with `--no-index --only-binary=:all: --require-hashes`. `pip check` passed. The fixture image contained the selected source and probe, and its image revision label matched the Git candidate. [Docker build network settings](https://docs.docker.com/reference/dockerfile/#run---network)
- **Git.** The independent bare fixture repo had separate baseline and candidate branches. The stale expected-old ref update failed and preserved both refs. All stored files survived transfer to and readback from a dedicated Docker volume. The candidate had no Git volume mount. Fixture baseline `104f12e11ea4864155123618f169b1c430b13e91`, candidate `ef1bc916c2d9cc1adacfa33fed87688931cd4e62`, candidate source SHA-256 `1ea533494908e4abd221d74565b84b849c9b0ad6506140ef468570b64ca8c09c`. [Git expected-old ref updates](https://git-scm.com/docs/git-update-ref)
- **Runtime.** The daemon reported separate internal Compose bridges with isolated IPv4 gateways, IPv6 disabled and no published ports, host binds or host namespaces. The non-root process ran as UID/GID 10001, with zero effective capabilities, no-new-privileges, seccomp and a read-only root. The probe checked that Git metadata, fixture oracle paths and credential locations were absent or inaccessible. It also checked that candidate access to a synthetic peer on a separate project, a host canary and the reserved TEST-NET address failed. Eight intentionally weakened static configurations were rejected. [Docker isolated gateway mode](https://docs.docker.com/engine/network/port-publishing/#gateway-modes)
- **Limits.** The live cgroup limits were 0.5 CPU, 256 MiB memory and 64 PIDs. A write beyond the 8 MiB runtime tmpfs hit `ENOSPC`. The 16 MiB temporary mount and two 1 MiB log files were verified as configuration. Keep the planned 3 application files plus 2 generated tests, 150 inserts and 150 deletes, and 32 KiB diff as provisional patch ceilings. The six one-file edits from B03 fit those limits. Actual target build and runtime capacity, persistent Git and evidence storage quotas, log rotation and retention enforcement were covered in the follow-up.
- **Regressions.** The existing isolated Compose file rendered successfully. All 28 focused build-input and static isolation tests passed, as did Ruff lint and format checks. The tracked Red plans, target files and Compose inputs matched HEAD. The MARS refs and both Red Compose project inventories matched before and after.

[Qualification harness](qualification/b04.py). Its arguments are the tracked CPython 3.13 lock and a directory containing its exact 30 binary wheels. To reconstruct inputs, pull `python:3.13-slim@sha256:8fb4cfa1a2616d7b8e0c2175cc6ad68f5729c34ea8488c0b360d2934b7be9024` for `linux/amd64` and use pip in that image with `download --only-binary=:all: --require-hashes -r requirements.lock` against PyPI. Run offline verification from the checkout with the provisioned wheels:

```sh
python3 -u -B tasks/blue-team/qualification/b04.py \
    requirements/isolated-py313-linux-amd64.lock /tmp/mars-b04.QZMl3jix/wheels
```

**Run record.** Fixture image ID `sha256:334681e32ff6f61ea86dadedcde3a7a23ec130923cd98a7b7e32eeb34e83372d`. The successful run log had SHA-256 `154997a42baa6290c0fb715f610edf568786cd80534b11d3c722160b38c45e65`. The fixture containers, networks, Git volume and image tag were removed. The pinned base and wheel cache are staged for reuse.

**Actual target follow-up.** Imported 15 Git blobs from `5d9c5d46f2e72070bdaf0f3ec716d0135fd2895f` and checked each hash again inside the runtime. The shared application dependencies are `schemas/logging.py` and `schemas/common.py`, with `schemas/__init__.py` preserving the package boundary. The allowlist omits MARS Git metadata, services, environment files, scenario manifests, target baseline oracle and protected verification assets. Manifest SHA-256 `de9b4ebc8148e5eaf1d83cadc29a29db737dc7df6a2160144e647a265f4d8a5b`. [Target qualification harness](qualification/b04_target.py)

- Reused the cached Python digest and the exact 30 wheels. An uncached, network-disabled build installed the lock and compiled the actual target-only source in 32.7 seconds. The image contains the dependency environment. The source was bound read-only for the one-shot probe.
- The actual app initialized and seeded its isolated runtime in 1.721 seconds. It returned 128 successful health and document-list responses with up to eight concurrent in-process clients in 0.899 seconds. Under 0.5 CPU, 256 MiB memory, 64 PIDs and an 8 MiB runtime tmpfs, it peaked at 61,595,648 bytes (58.74 MiB), 9 PIDs and 45,056 runtime bytes, with zero OOM events. These defaults fit the measured startup and read workload. The container ran as UID/GID 10001 with loopback as its only interface and no service listener.

**Persistent storage and retention follow-up.** Tested separate named Docker volumes available only to the trusted helper. The native Git namespace and ref checks above remain the basis for the store. The bounded publication format stores a verified Git bundle with a 4 MiB file limit and an 8 MiB peak file-content budget for the previous and staged bundles. Overflow rejected before replacement, left no staging file and preserved the previous bytes. A fresh helper reread the bundle, restored the candidate ref and passed `git fsck --full`. The limits apply to this controlled publication path. [Storage qualification harness](qualification/b04_storage.py)

- SQLite enforced a 16 MiB database cap and a 16 MiB per-file ceiling for its rollback journal. An oversize write failed with `SQLITE_FULL`, rolled back and left the previous records intact. The deterministic retention test removed inactive raw evidence older than seven days and retained evidence exactly at the cutoff, active evidence and protected accepted provenance. A new container verified the retained rows and database integrity. These qualify the storage controls for later gateway integration.
- Docker's two-file, 1 MiB-per-file rotation retained the newest 1,351 of 4,096 generated records in order. [Docker json-file driver](https://docs.docker.com/engine/logging/drivers/json-file/)

Reproduce from the repository root with the existing wheel cache or one staged from the tracked lock:

```sh
python3 -u -B tasks/blue-team/qualification/b04_target.py /tmp/mars-b04.QZMl3jix/wheels
python3 -u -B tasks/blue-team/qualification/b04_storage.py
```

**Follow-up evidence.** Target report SHA-256 `cbd749d4f78886dc05630182455e20dad891e593c924dd1706ffded9fd68c05e`. Storage report SHA-256 `f8a07b9f626c7afdd98a435adb6467f3c8b83a98a1799247ccc0d00948355706`. Eight normal baseline regressions passed with database, seed and scenario paths redirected to a temporary directory. Ruff lint and formatting and `git diff --check` passed. The recorded Red Docker inventories and MARS Git refs matched the pre-run snapshots, and the disposable resources were removed.

The first local baseline regression reset the checkout's default ignored `data/vulnerable_store.db` and regenerated its seed and scenario paths during import. Tracked source and seed contents matched HEAD afterward. The running Red container uses a separate named runtime volume. No pre-run database snapshot was available to verify or restore the earlier checkout-local state. The redirected rerun left the checkout-local fixture files untouched. [B04 qualification incident and preserved evidence](qualification/b04-incident.md)

At the B04 checkpoint, the Semgrep dependency gate was still open. B07 subsequently resolved it by excluding Semgrep from the initial Blue runtime.

### B05 — Qualify trusted verifier reuse
- [x] **Complete**

**Depends on:** B03,B04. **Reference:** remediation-policy.md; research.md.

**Work:** Qualify the protected verifier with one controlled benign fixture pair. Use two pinned fixture identities with a known behavior difference and an expectation established independently of both fixtures. Reuse the recorded ordinary baseline, failure, binding and separation controls.

**Acceptance:** The protected verifier independently attributes both observations to their expected source, image and runtime identities. The same fixture regression fails on the first fixture for the intended reason and passes on the second. The trusted verifier and its data are isolated from fixture and generated-test writes, and generated output has no verdict authority. The result establishes feasibility only and satisfies no actual candidate gate.

**Verification:** Review the recorded offline and isolated controls first. Obtain separate approval for the isolated benign pair check. Record the fixture identities, independent expectation, observations and outcomes, including any failures or skips. Run `git diff --check` for edits.

**Likely areas:** Verification adapter proposal, qualification notes.

**Owner-approved sequencing (2026-12-03).** B18 and B19 retain independent G6–G9 evidence for the exact actual candidate, including all eight legitimate checks.

**Feasibility evidence (2026-12-03).** The separately authorized benign fixture pair passed qualification. The protected document check rejected `Preview` for the expected reason and accepted `Welcome`, with distinct source and container identities. Docker isolation was checked and the container and image inventories matched before and after. The [qualification report](qualification-results.md#b05-benign-fixture-result) records the identities, isolation checks, outcomes and transcript digest. The following historical evidence and disposition predate the sequencing revision and retain their original scope.

**Fixture guard.** All Python qualification and regression entry points ran through the isolated command wrapper. It redirects database, seed, scenario, home, temporary and XDG paths before imports and clears the live pytest opt-ins. The Docker worker also checked all fixture paths before importing the app, with a fresh runtime tmpfs. The checkout-local database, seed and scenario content fingerprints matched before and after B05. Red Docker inventories and MARS refs matched, and the tracked Red and verifier files matched HEAD. [Isolated command wrapper](qualification/run_isolated.py)

**Offline result.** The unchanged functional checks passed on eight ordinary response fixtures. A timeout, a connection error and a forged pass response each failed. A timeout or connection error yielded one failed check and seven `not_run` checks. Separate fake-runner controls rejected each mismatch in container ID, image ID and source digest.

**Approved disposable Docker result.** The trusted host process loaded the pinned functional verifier and result schemas. The B04 offline build and 15-file import fed the original Store in a network-disabled container with a read-only source mount. The worker had only the fixed normal requests and no oracle files. The host checked the daemon-reported container and image IDs and source label before and after collection. All eight unchanged normal checks passed on the returned responses. A separate generated phase wrote a fake pass and a runtime marker in its own container. Its verdict was excluded, and the trusted run started with an empty runtime mount. This verifies separation in the qualification harness. [B05 qualification harness](qualification/b05.py)

**Root cause and approved resolution.** Commit `cf45fc2` added the Milestone 14 decision module, pipeline and package re-export. The Red simplification in `5d9c5d4` removed the decision module, pipeline and their tests but retained the re-export. Current tracked code had no consumer of `decide_verification` beyond the initializer. The Red reset runner invokes `python -m verification.functional`; its command-level test stubs the verifier subprocess and therefore missed the import failure. An isolated import reproduced `ModuleNotFoundError` before the fix and passed after the owner-approved removal of the stale re-export. No retired decision code was restored.

**Protected import and bound normal transport.** With owner approval, `run_functional_checks` accepts an optional keyword-only HTTP transport. The existing Red command, default URL, timeout, redirect behavior, check inputs and result schema were preserved. The qualification harness checks the approved verifier hashes and revision-pinned schema bytes before normal package import. It no longer patches the module or loads the functional file by path. Its normal-check adapter checks the daemon-reported container, image and source identity before collecting and again before accepting observations. It accepts responses only from a successful worker exit and feeds the oracle the fixed request sequence. Offline tests blocked stale identity before collecting and discarded valid-looking responses after a late identity change.

**Follow-up verification.** The default command entry point emitted the expected JSON and returned exit codes 0 and 2 under success and failure fixtures with its default client settings. The approved network-disabled Docker run repeated the eight fixed checks through the new transport against the pinned baseline. All eight passed, and the separate generated phase could neither mount oracle files nor carry its fake verdict and writes into the trusted run. Red Docker inventory, checkout-local fixture fingerprints and MARS refs matched the earlier records. The disposable image tag and containers were removed. Ruff and `git diff --check` passed.

| Follow-up report | SHA-256 |
| --- | --- |
| Import failure before correction | `2895bc249a2359d98e107fa639dcf624909190e7fb77b3c8d4ca9e93f8a9a240` |
| Offline bound transport | `18900e34c5c205f1d6374bab8ecec805ad1e3ff662c22da2dc2d0a464762ba42` |
| Default command regression | `f94e9181915051ede645d5a5cb6de0b1bf5006bbb782b63899137b3d789c9a28` |
| Bound Docker run | `6a26e18077debf48c1315764004fed19d8570a87f702d9ced327c097c161a402` |

**Owner disposition.** The owner accepted the completed B05 engineering work. B05 stays open pending independent owner verification of the real baseline defect and secure behavior of the patched candidate. The actual Store run covered ordinary baseline behavior. Candidate binding denials used synthetic identities, with positive binding to the baseline runtime. B06 depends on B02 and B04 and exercises passive telemetry only, so proceeding with it leaves B05 acceptance intact. B07 still carries the Semgrep gate.

**Reproduction and evidence.** Three targeted result-schema regressions passed with six deselected. Ruff lint and formatting checks and `git diff --check` passed. The offline report SHA-256 is `28090e97fad8896761cdc08d6dee5a742f7c735fcec6c675ba1467743c27661a` and the Docker report SHA-256 is `ffb3bd4d3caee36617cc609760e06ba04f885e8bcf42d55b71acac7f9d4c1ea3`.

```sh
python3 -B tasks/blue-team/qualification/run_isolated.py .venv/bin/python -u -B tasks/blue-team/qualification/b05.py
# With approved disposable Docker access and the B04 wheel cache:
python3 -B tasks/blue-team/qualification/run_isolated.py .venv/bin/python -u -B tasks/blue-team/qualification/b05.py /tmp/mars-b04.QZMl3jix/wheels
```

> Checkpoint after B05: review actual evidence, run relevant regression checks, record blockers and obtain owner approval before next slice.

### B06 — Qualify passive monitoring visibility
- [x] **Complete**

**Depends on:** B02,B04. **Reference:** research.md; architecture.md.

**Work:** Check actual app/server log source and ModSecurity/CRS detection-only path, coverage and response equivalence.

**Acceptance:** Trace registered traffic to observation with measured coverage; no unintended blocking or Red behavior change; gaps and approval-dependent fallback documented.

**Verification:** Authorized local fixtures and separately approved lab comparison; no external destinations. Also run relevant focused checks and `git diff --check` for edits.

**Likely areas:** Monitoring integration proposal, qualification notes.

**Dependency decision.** B06 consumes the qualified CRS image and isolated target runtime from B02 and B04. Passive observations describe what the telemetry sources saw. Actual candidate verdicts remain independent acceptance criteria at B18–B19.

**Approved disposable comparison.** The harness reused the B04 source allowlist, wheel cache and fixture-path isolation. The app gateway admitted only eight fixed ordinary request shapes matching the target registry. Both containers shared a loopback-only namespace with no published ports. Five paired rounds sent 40 requests directly and 40 through cached CRS 4.31.0 with ModSecurity in `DetectionOnly`. The application emitted 80/80 request records correlated by fixture run and request IDs. CRS emitted 40/40 audit records for proxied requests and saw 0/40 direct requests. All 40 pairs returned identical status, content type and response body. No CRS transaction was interrupted, and the fixture password was absent from both log streams. [Qualification harness](qualification/b06.py) · [CRS container audit configuration](https://github.com/coreruleset/modsecurity-crs-docker)

| Fixture path | Requests | Median | p95 |
| --- | ---: | ---: | ---: |
| Direct | 40 | 6.548 ms | 45.340 ms |
| CRS proxy | 40 | 9.420 ms | 48.589 ms |

Timing is from the disposable loopback benchmark. The comparison used ordinary requests and did not establish detection coverage for offensive traffic. Correlation headers were assigned by the fixture driver. In normal use, those IDs are correlation hints that require trusted launch/source provenance.

**Source availability and Q99 fallback.** The target registry lists `data/logs/vulnerable-store.jsonl`. That file was absent from the checkout. The actual Store emitter prints structured JSON to stdout, and the running Red Store uses Docker's `json-file` driver with only its runtime volume mounted. The existing Red path has no CRS hop. Prefer the supported structured stdout source through a trusted, bounded collector when integration is authorized. Report the declared file as unavailable and CRS coverage as absent for bypassed traffic. No Red route was changed. Obtain owner approval before a Red routing change or a reduction in monitoring scope. Retained proxy observations need field allowlisting and redaction before persistence because request headers can carry sensitive data.

**Source failure fixtures.** A disposable JSONL fixture covered a missing source, an unreadable source represented by a directory, malformed JSON, a partial record across reads, inode replacement and same-inode truncation. Rotation and truncation trigger explicit coverage transitions and do not imply zero loss. This is a qualification probe. The collector implementation remains in the monitoring work.

**Verification and evidence.** Ruff lint and format checks and `git diff --check` passed. The recorded Red inventories, MARS refs and checkout-local fixture fingerprints matched. No B06 containers or image tags remained. The cursor report SHA-256 is `65727131db919efc61fd7649a4a9f2239ca7410b4f205170d987eab4a26c43bf` and the comparison report SHA-256 is `0f364a69c08f75746bf5e9363d3f8fabe037f2ac90494153cb8f8e7b5f27dca5`.

```sh
python3 -B tasks/blue-team/qualification/run_isolated.py .venv/bin/python -u -B tasks/blue-team/qualification/b06.py
# With approved disposable Docker access and the existing B04 wheel cache:
python3 -B tasks/blue-team/qualification/run_isolated.py .venv/bin/python -u -B tasks/blue-team/qualification/b06.py /tmp/mars-b04.QZMl3jix/wheels
```

### B07 — Freeze qualification checkpoint
- [x] **Complete**

**Depends on:** B01,B03,B04,B05,B06. **Reference:** research.md; plan.md.

**Work:** Consolidate evidence, select minimal tool stack and exact limits/rubric/retention, record unresolved blockers.

**Acceptance:** Owner reviews the measured choices, verified B05 benign feasibility evidence and any scope-changing fallback, then signs off B07. B07 signoff is a prerequisite for separately authorized B14 and B30. Actual candidate acceptance remains at B18–B19 and requires all G1–G12.

**Verification:** Cross-check actual receipts/results and qualification report, owner signoff. Also run relevant focused checks and `git diff --check` for edits.

**Qualification report:** [qualification-results.md](qualification-results.md).

**Review delivered.** The [B07 qualification review](qualification-results.md) reconciles B00–B06, records measured limits and provisional policy, and specifies persistent provisioning outside temporary fixture paths. The owner approved bounded AST plus LibCST on 2026-12-03. Semgrep is excluded from the initial Blue runtime. The two-wheel [tooling lock](qualification/tools-cp312-linux-amd64.lock) passed offline hash-checked dependency resolution in dry-run mode. Bandit remains omitted.

**Final signoff (2026-12-03).** The owner accepted the benign B05 feasibility result and signed off B07. Phase 0 is complete. The [signoff record](qualification-results.md#final-signoff) records the reviewed evidence and remaining limitations. B10–B13 are complete under the offline foundation exception. B14 and B30 meet the B07 prerequisite and each requires separate task authorization. All G1–G12 remain mandatory for actual candidates.

**Historical commit verification (2026-12-03).** The isolated wrapper ran the B05 harness without Docker arguments and the nine offline Red verification tests. The eight mocked normal responses passed, timeout and transport errors failed closed, and the harness rejected forged results and mismatched or changed runtime identities. Ruff passed on both shared verifier files. Checkout-local database, seed and scenario file hashes matched before and after. B05 and B07 were open at this checkpoint.

**Monitoring decision.** Structured Docker stdout is the primary proposed application source. CRS supplements visibility on the approved traffic path, with Q99 coverage disclosures. Existing Red routing is preserved.

> Checkpoint after B07: review actual evidence, run relevant regression checks, record blockers and obtain owner approval before next slice.


## Phase 1 — Foundation

#### Offline foundation sequencing exception

**Owner approved 2026-12-03.** The owner separately authorized offline B10–B13 work in dependency order while B05 and B07 were open. All four fixture-only tasks are complete under this exception.

- **B10** uses isolated state and fixture targets for session and scope authorization. Fixture sessions grant no operational execution rights.
- **B11** tests durable admission and leases with fixture jobs. Keep real workers unwired and workload-dependent limits provisional.
- **B12** exercises the authenticated setup and status interface with persisted fixture state. Navigation stays read-only. The server denies operational commands, including direct API requests.
- **B13** uses synthetic Red handoffs for data-only import and bounded retention tests. Live Red stores and records stay outside scope. Fixture results establish importer behavior only. Operational provenance and fresh baseline confirmation retain their own requirements.

Use the [isolated command wrapper](qualification/run_isolated.py) for Python qualification and regressions. The exception grants no live operations, including monitoring, target execution, or candidate processing. B18–B19 retain independent G6–G9 evidence for actual candidates, and all [G1–G12 candidate acceptance gates](remediation-policy.md#mandatory-gates) remain mandatory.

### B10 — Blue session and authorization slice
- [x] **Complete under the offline foundation exception**

**Depends on:** Full B07 signoff or the [offline foundation sequencing exception](#offline-foundation-sequencing-exception). Either path requires separate owner authorization for B10. **Reference:** architecture.md; security-design.md.

**Work:** Implement typed session/scope state and command admission, with persisted session creation under existing auth.

**Acceptance:** Explicit authorized session created; invalid scope/expired/revoked/unauthenticated request denied; Red-only behavior preserved.

**Verification:** Focused session and policy tests via app factory where possible; offline regression. Also run relevant focused checks and `git diff --check` for edits.

**Likely areas:** schemas/blue*, orchestrator/blue_policy.py, services/blue/sessions.py.

**Evidence (2026-12-03).** The opt-in app factory uses existing local login, Origin and CSRF checks, and an isolated SQLite fixture store. Explicit confirmation binds an immutable scope to the authenticated operator and the fixed fixture target/snapshot. Concurrent create retries return one session. Scope checks and revocation are the only admitted commands. Tests rejected unauthenticated, cross-operator, invalid, expired, revoked and operational requests. Session and revocation state survived app recreation within the owned fixture directory, which is discarded on exit. The fixture grant lifetime is capped at one hour. The fixture app does not load Red routes, initialize its runtime, or open Red state.

**Verification:** Through the isolated wrapper, 53 focused fixture, local-auth and Red read/reconnaissance tests passed. The full offline Python suite passed 516 tests and skipped three opt-in live lab tests. Ruff and `git diff --check` passed. This completes B10's authorized fixture slice.

### B11 — Durable typed job admission
- [x] **Complete under the offline foundation exception**

**Depends on:** B10. **Reference:** architecture.md; security-design.md.

**Work:** Implement Blue-owned queue/lease/budget admission with unique operation identities.

**Acceptance:** Jobs survive restart; duplicate admission idempotent; over-budget or cancelled work denied; one heavy slot.

**Verification:** Focused queue, lease, quota, duplicate and denial tests. Also run relevant focused checks and `git diff --check` for edits.

**Likely areas:** services/blue/queue.py, schemas/blue_team_state.py.

**Evidence (2026-12-03).** The owner accepted B10 and separately authorized B11. Typed fixture jobs use the session, subject and input revision as their unique admission key. The fixture stage and first attempt are fixed. Admission and lease changes share the B10 scope transaction. A queued job and active lease survived two successive processes within the lifetime of the owned fixture directory. Tests covered concurrent duplicate admission and claims, cancellation, expiry, revocation, out-of-scope access and stale lease identities. The queue charges up to three distinct jobs per fixture session and enforces one heavy slot across the fixture store. Its 30-second synthetic lease is capped by scope expiry. Expired and cancelled jobs are never redelivered. These are fixture values. Workload limits remain provisional.

**Verification:** The full offline Python run passed 524 tests and skipped three opt-in live lab tests. A separate focused run passed 36 Blue queue/session and Red auth/queue tests, including the process-restart check added after the full run started. Both runs used the isolated wrapper. Ruff and `git diff --check` passed. B11 adds no routes or operational workers.

### B12 — Authenticated Blue read/command interface and minimal route
- [x] **Complete under the offline foundation exception**

**Depends on:** B10,B11. **Reference:** architecture.md; app-flow.md.

**Work:** Add minimal Blue API/read model, shell route and session setup/status through real persisted state.

**Acceptance:** Explicit setup authorizes valid session; navigation GET never starts work; read model refresh/revision and scope errors correct.

**Verification:** App factory auth/origin/read tests; frontend route and API checks/build. Also run relevant focused checks and `git diff --check` for edits.

**Likely areas:** dashboard/api/blue_operator.py, console.py, frontend routes/App/blue minimal.

**Evidence (2026-12-03).** The owner accepted B11 and separately authorized B12. The Blue fixture console exposes authenticated, operator-scoped session list and detail reads over the existing SQLite fixture store. Setup requires explicit confirmation. Navigation and refresh use GET without creating sessions or starting work. The read model reports authorization status and revision, including expiry and revocation. Revocation submitted by the UI carries the displayed revision, with stale submissions denied. The server continues to reject operational commands. The Blue navigation entry is limited to the fixture console.

**Verification:** 37 focused tests and 527 full-suite tests passed through the isolated wrapper. Three opt-in live lab tests were skipped. All 11 frontend check suites and the TypeScript/Vite build passed. Headless Firefox verified login, setup, reload, revocation and Back navigation against the persisted fixture store, with no horizontal overflow at 320, 480, 768, 1024 or 1440 px. Ruff and the B12-scoped `git diff --check` passed. At B12 verification, the worktree-wide check reported pre-existing whitespace in the unrelated `AGENTS.md` edit.

> Checkpoint after B12: review actual evidence, run relevant regression checks, record blockers and obtain owner approval before next slice.

### B13 — Confirmed handoff import and evidence retention
- [x] **Complete under the offline foundation exception**

**Depends on:** B12. **Reference:** architecture.md; security-design.md.

**Work:** Import data-only eligible Red findings and protect minimal provenance copy; establish evidence manifest.

**Acceptance:** Duplicate import idempotent per session; unconfirmed/invalid/ineligible refs rejected; historical Red unchanged; bounded sanitized retained evidence.

**Verification:** Fixture handoff/evidence hash and missing-original tests; Red evidence regressions. Also run relevant focused checks and `git diff --check` for edits.

**Likely areas:** services/blue/investigations.py, evidence.py.

**Evidence (2026-12-03).** The owner accepted B12 and separately authorized B13. The fixture importer uses synthetic Red DTOs only. It checks terminal assessment and finding status, operator scope, and receipt/artifact identity and digest before retaining a data-only copy. Concurrent imports are idempotent within a Blue session. A verified retained copy remains readable with the original absent, and a changed source cannot replace it. The importer retains only a bounded receipt summary and provenance manifest. It omits original bodies, storage references and answer-bearing metadata. The fixture store allows 64 imports, with a 16 KiB source limit and a 4 KiB retained record limit. Stored digest checks detect corruption while the fixture database remains trusted. The fixture directory is discarded on exit. Production retention, operational provenance and fresh baseline confirmation retain their own gates.

**Verification:** 54 focused Blue fixture and Red evidence tests passed through the isolated wrapper. The full offline suite passed 542 tests and skipped three opt-in live lab tests. Ruff and `git diff --check` passed. B13 adds no routes, workers or live Red store access.

> Checkpoint after B13: review actual evidence, run relevant regression checks, record blockers and obtain owner approval before next slice.


## Phase 2 — First vertical slice

### B14 — Immutable snapshot and isolated workspace
- [x] **Complete**

**Depends on:** B13,B07. B07 requires full owner signoff. **Reference:** architecture.md; security-design.md.

**Work:** Implement snapshot manifest/import and target-only workspace creation through qualified gateway.

**Acceptance:** Origin tree/runtime bound or blocked pending fresh confirmation; no mutable main source mount; reset/copy preserves original.

**Verification:** Source mismatch, unsafe path, dirty source, identity tests; authorized isolation proof. Also run relevant focused checks and `git diff --check` for edits.

**Likely areas:** services/blue/source_snapshot.py, infrastructure/blue/candidate_executor.py.

**Authorization.** The owner authorized B14 implementation on 2026-12-03 and disposable Docker isolation verification within the qualified local lab on 2026-12-04.

**Offline evidence:** The snapshot importer validates the commit and tree, hashes the 15 B04-qualified files in a canonical manifest, checks Git index entries and working-copy bytes, and invokes the runtime observer before and after import to compare with the protected baseline identity. The workspace gateway verifies the staged copy before returning a read-only source mount. The 21 focused cases covered missing or drifting identity, source mismatch, unsafe paths, dirty source, workspace recreation and revocation. In a disposable checkout at `5d9c5d4`, all 15 source files matched the published B04 manifest and the workspace copy. Build, image and container identities were simulated. The new source manifest SHA-256 was `ac7a3d407ebb8917295d5e38a3878c4441917f6dce450d560d0b81a77919721f`. The offline suite passed with 541 tests and 3 live lab skips. Ruff lint, Ruff format and `git diff --check` passed.

**Protected baseline and runtime verification (2026-12-04).** The Blue gateway stores immutable baseline records under a private control-plane root, scoped to the authorization and confirmation IDs. It checks the exact container, B07 image and build profile, startup time, qualified command and isolation settings before and after source import. It verifies the source manifest from both the protected host staging path and the mount visible inside the container. Existing Red registry fingerprints still require fresh authorized confirmation.

**Authorized Docker evidence.** Docker Engine 29.7.2 ran the pinned B07 target image with the 15 files from `5d9c5d4`. The exact Store workload initialized and passed the benign health handler in-process. The observer rejected a wrong workload, a stopped runtime, source drift and a host path replacement that left the old mount visible inside the container. Two disposable workspaces each matched the B04 file hashes, denied writes to source and started with fresh writable runtime state. The process had UID/GID 10001, zero effective capabilities, no-new-privileges, seccomp and loopback-only networking. The before-and-after Red project inventories and MARS refs matched, the disposable checkout was clean, and no B14 containers remained.

```sh
.venv/bin/python -B tasks/blue-team/qualification/run_isolated.py \
  env MARS_RUN_BLUE_B14_ISOLATION=1 .venv/bin/python -m pytest -q \
  tests/test_blue_baseline_gateway.py tests/test_blue_source_snapshot.py
```

**Regression evidence.** The focused run passed 26 tests including the Docker case. The offline suite passed 545 tests and skipped four opt-in lab cases. Ruff lint, Ruff format and `git diff --check` passed. The two-axis review identified and verified the runtime command and mount checks.

**Test count reconciliation.** The B13 checkpoint `a32b326` and B14 starting commit `20889f5` collected the same 523 test IDs under the isolated wrapper, with no added or removed IDs. The initial 21 B14 cases brought collection to 544, yielding 541 passes and three opt-in skips. The 542-pass entry under B13 could not be reproduced from that checkout. The continuation added four offline cases and one opt-in Docker case.

**Carry-forward.** Historical findings without a protected binding remain pending fresh authorized confirmation. The Docker evidence covers B14 provenance, benign startup and isolation. Candidate acceptance remains under the later mandatory gates.

### B15 — Independent root-cause analysis
- [x] **Complete**

**Depends on:** B14. **Reference:** architecture.md; remediation-policy.md.

**Work:** Implement qualified scanner adapter and localization for first family, grouped findings, ambiguity handling.

**Acceptance:** Correct relevant file/function/root cause from operational evidence and source; no manifest access; ambiguous/unsupported unresolved.

**Verification:** Positive, benign, ambiguous, alternate location and ground-truth exclusion tests. Also run relevant focused checks and `git diff --check` for edits.

**Likely areas:** agents/blue/code_analysis.py, infrastructure/blue/analysis_adapter.py.

**Authorization and implementation (2026-12-04).** The owner authorized B15. The read-only role resolves opaque finding IDs through a trusted, scoped confirmed-evidence reader and checks the finding ID, scope, status and exact B14 baseline before scanning. It rechecks authorization before releasing results. The AST adapter receives only verified snapshot bytes and matches the B03 SQLite form behind a static route-to-helper call. Results include the file digest, function and line range, with receipt and confirmation references grouped only when they resolve to the same site. Unsupported or ambiguous findings remain unresolved with manual-review guidance.

**Verification.** The 23 B15 cases cover both B03 SQL variations, alternate locations, distinct and shared root causes, bound-query and unsupported controls, competing routes and bindings, ground-truth exclusion, source limits, mismatched evidence and revoked authorization. The focused B14–B15 run passed 48 tests with one opt-in skip. The full offline suite passed 568 tests with four opt-in lab skips. Ruff lint, Ruff format and `git diff --check` passed. The standards and specification review verified the opaque evidence lookup and fail-closed route selection.

**Initial limitation.** The original B03 SQLite-only scanner left the Store's SQLAlchemy route unresolved. Legacy Red findings still need fresh authorized confirmation before analysis.

**Bounded extension (2026-12-04).** The owner authorized AST localization of the Store's SQLAlchemy lookup. The scanner corroborates the static router mount, session dependency, typed inputs, textual query and execution site. Ambiguous or unsupported variants stay unresolved. All 48 B15 tests passed, including 25 added qualification cases. The pinned-source check located the Store site at lines 46–53 using simulated confirmed evidence and matched the B14 manifest. [Qualification evidence and reproduction](qualification-results.md#b15-store-sqlalchemy-localization-extension)

**Extension regression.** The full offline suite passed 621 tests with four opt-in lab skips. Ruff lint, Ruff format and `git diff --check` passed.

#### B14/B15 follow-up — Protected confirmation provenance

**Approved sequencing (2026-12-05).** Bring forward the evidence association required for B18 operational acceptance. Both B34 and B35 depend on B26, which depends transitively on B18. Their workflow integration stays downstream. This follow-up is limited to the first registered Store SQLAlchemy case and uses the existing Red read interfaces and the protected Blue baseline store.

**Acceptance.** Bind the eligible confirmed Red finding, its registered execution receipt and evidence digest to the contemporaneous protected observation of the exact authorized B14 baseline. Retain one immutable association scoped to the Blue session and confirmation ID, and expose the existing confirmed-finding projection only while authorization and freshness hold. Reject missing, altered, stale, conflicting and unauthorized evidence. Preserve legacy baseline records. Offline fixtures exercise validation and storage and satisfy zero candidate gates.

**Implementation.** The [protected confirmation service](../../services/blue/confirmation.py) reads Red through a read-only store and requires an owner-private, read-only observation record from a separately trusted collector. The observation binds the exact before and after runtime records, the receipt and artifact digests and the validity window. The Blue association retains references and digests. The binder compares the protected observation again before persisting and checks its digest on use. The scope authorization callback and B14 runtime revalidation remain separate controls. This slice provides no operational observation producer.

**Offline verification.** The isolated wrapper with provisioned B07 LibCST passed 176 tests, with two Docker opt-ins skipped. Inert records in temporary Red and Blue stores covered immutable reopen and conflicts, missing and unprotected observations, digest and runtime mismatches, expiry and authorization revocation. Ruff lint, Ruff formatting and `git diff --check` passed. No operational receipts were created.

**Offline observation producer (2026-12-06, owner-authorized on `a267ba9`).** The [producer](../../services/blue/confirmation.py) accepts inert inputs at the trusted collector boundary. It checks a distinct recording grant, the exact protected baseline before and after, the observation window, and the finding, receipt and artifact through the existing read-only Red journal. It rechecks authorization and freshness before the [protected store](../../services/blue/baseline_records.py) atomically writes the canonical owner-private record. Exact repeats are idempotent. A conflict preserves the existing observation and any binding that already pins it. Binding remains a separate authorized action.

**Focused evidence.** The [producer regression](../../tests/test_blue_confirmation.py) first failed because the entry point was absent. The focused file then passed 35 tests with no skips or deselections under the [S01 isolation boundary](#s01--p1-offline-verification-boundary). The cases cover reopen through the real binder, exact repeats, conflicts, scope and identity drift, stale evidence, missing and changed artifacts, receipt digest mismatch, initial denial before Red reads, and revocation or expiry before persistence. Sol High Standards and Spec review verified the internal writer boundary and the strengthened denial assertion after review fixes.

**Regression evidence.** The focused command used the [S01 wrapper and namespace options](#s01--p1-offline-verification-boundary) with `tests/test_blue_confirmation.py`. The S01 broader offline selection ran with the provisioned B07 LibCST environment and without parent opt-ins. It passed 864 tests, with five opt-in live skips and the same 16 deselections. Ruff lint and format checks passed for `services/blue/baseline_records.py`, `services/blue/confirmation.py` and `tests/test_blue_confirmation.py`. `git diff --check` passed.

**Remaining acceptance.** The offline producer grants zero candidate gate credit. Operational collection on the exact authorized baseline, a genuine protected confirmation, independent G8 evidence, and B19 acceptance remain pending. The B18 infrastructure freeze and G1–G12 requirements apply.

### B16 — Candidate scope validator and branch workspace
- [x] **Complete**

**Depends on:** B14. **Reference:** remediation-policy.md; security-design.md.

**Work:** Create dedicated candidate branch in target-only Git store and validate full tree delta.

**Acceptance:** Unique branch from authorized baseline, restricted changes only; reject untracked/protected/link/oversize changes; no main refs altered.

**Verification:** Temporary isolated repo and adversarial scope tests; check baseline/main tree unchanged. Also run relevant focused checks and `git diff --check` for edits.

**Likely areas:** services/blue/candidate_repository.py, orchestrator/blue_policy.py.

**Authorization and implementation (2026-12-04).** The owner authorized B16. The gateway creates a target-only Git baseline from the verified B14 snapshot and allocates each attempt a branch with an expected-old ref transaction. The baseline identity and target-only commit and tree travel with the validated draft. Disposable workspaces contain source files without Git metadata. The gateway constructs the staged tree in a private temporary index and object directory, verifies the full tree and diff, and leaves the candidate branch at its baseline.

**Scope.** Each attempt has an exact application-file grant. New Python tests require an exact grant under `generated_tests/test_*.py` and explicit staging. The validator rejects untracked or missing entries, changes to protected or unauthorized files, links, binary changes, mode changes, and stale or symbolic refs. It enforces the authorized ceilings up to three application files, two generated tests, 150 inserted lines, 150 deleted lines and a 32 KiB diff.

**Verification.** The 28 B16 tests cover isolated branches, unchanged baseline and origin refs, adversarial tree changes, hard ceilings, wrong baselines, revoked authorization and rejection of a foreign Git store. The B14–B16 focused run passed 76 tests with one opt-in Docker skip. The full offline suite passed 596 tests with four opt-in lab skips. Ruff lint, Ruff format, and `git diff --check` passed. A separate check used all 15 files from the pinned B04 revision and a simulated runtime identity and grant. It validated an inert draft in a temporary Git store and confirmed the source checkout and origin refs stayed unchanged.

**Remaining deployment verification.** The gateway authorizes the exact private store root. B16 verified this boundary with temporary roots. Binding the deployed root to qualified managed Docker storage remains unverified.

**Carry-forward for the first actual remediation.** The bounded B15 extension resolved the Store SQLAlchemy localization blocker offline. The SQLAlchemy result carries no selected remediation strategy. Transformation and actual candidate verification remain at their respective checklist stages.

> Checkpoint after B16: review actual evidence, run relevant regression checks, record blockers and obtain owner approval before next slice.

### B17 — First qualified remediation strategy
- [x] **Complete**

**Depends on:** B15,B16. **Reference:** remediation-policy.md.

**Work:** Implement reusable structural transformation for qualified first class (prefer SQLi if qualification supports it).

**Acceptance:** Applicable pattern generates minimal deterministic source edit; unsupported/ambiguous refused; no hardcoded source filename or unrelated edits.

**Verification:** Positive/negative pattern tests and repeatable diff tests; inspect generated candidate. Also run relevant focused checks and `git diff --check` for edits.

**Likely areas:** agents/blue/patch_generation.py, strategy tests.

**Authorization and implementation (2026-12-04).** The owner authorized the first SQL remediation strategy. Before proposing an edit, the generator rechecks protected confirmed evidence and the exact B14 snapshot through B15. The LibCST strategies use positional value binding for the qualified SQLite helper and named value binding for the qualified Store SQLAlchemy lookup. The route, hash computation, cursor and result handling stay in place. The generator uses B16 to authorize and validate the single-file draft in a disposable workspace. It refuses stale or ambiguous sites, unsupported SQL layouts, and query variables whose changed text may be observed through direct reuse or recognized reflective access.

**Focused evidence.** Fourteen B17 cases passed with the approved LibCST 1.9.0 environment. They covered deterministic repeat generation, comment and layout preservation, normal SQLite cursor and SQLAlchemy mapping behavior with ordinary values, an apostrophe and misses, unsupported patterns, stale and wrong scope, and a replaced workspace entry. The pinned `5d9c5d4` draft, with simulated confirmed evidence, changed three lines in `scenario_routes.py`. The rest of the file matched the baseline. Patch SHA-256 `37c83c3297155fe844916915b008561439dbccb89c90f0b73c729d5d650e1823`, staged tree `c9bf3b594868395fe68d4319f1ff402f4a430306`. Repeating the draft produced the same patch and tree.

**Regression and review.** The full offline suite passed 635 tests with four opt-in lab skips. Ruff lint, Ruff format and `git diff --check` passed. The standards and specification review identified observable query locals as a behavior risk. The strategy rejects direct query reuse and the local and frame inspection cases covered by the regression tests.

**Reproduction.** Use the [B07 provisioned tooling](qualification-results.md#provisioned-bundle-and-evidence) and the existing isolated wrapper. Set `MARS_B07_TOOLS_PYTHON` to the qualified tooling interpreter for the focused run.

```sh
b17_tool_packages=$("$MARS_B07_TOOLS_PYTHON" -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])')
.venv/bin/python -B tasks/blue-team/qualification/run_isolated.py \
  env PYTHONPATH="$b17_tool_packages" .venv/bin/python -m pytest -q \
  tests/test_blue_patch_generation.py
```

**Carry-forward.** The project development virtual environment lacks LibCST. B17 verification used the already provisioned tool environment. The pinned Store draft is offline evidence with simulated confirmation. Evidence-derived generated tests and actual candidate verification remain at B18–B19.

### B18 — Evidence-derived generated security test
- [ ] **Complete**

**Depends on:** B17. Operational acceptance also requires the [B14/B15 protected confirmation provenance follow-up](#b14b15-follow-up--protected-confirmation-provenance) with genuine evidence. **Reference:** remediation-policy.md; security-design.md.

**Work:** Generate bounded test from qualified template and independent expected outcomes, in generated root.

**Acceptance:** The test artifact is bound to the exact actual candidate. Under independent verification, it fails on the authorized baseline for the intended reason and passes on that candidate (G8). Generated execution cannot modify the protected verifier or its data and has no verdict authority.

**Verification:** Template and protected-file tests; live execution only under authorized isolated qualification. Also run relevant focused checks and `git diff --check` for edits.

**Likely areas:** agents/blue/patch_generation.py, generated-test templates.

**Offline progress (2026-12-04).** Candidate validation now records a SHA-256 digest for each explicitly staged generated test, alongside the candidate tree and patch digest. All three are computed from the same validated file bytes. Tests show that changing a generated fixture changes its digest, tree and patch identity, and that a generated path linked to an external verifier fixture is rejected. Protected verifier code and data are unchanged.

**Defensive regression templates (2026-12-04).** The offline SQLite and SQLAlchemy fixtures check the expected placeholders and separate driver arguments before forwarding to an in-memory database. Negative controls reject inlined, wrong, extra and swapped values before any driver call. Legitimate behavior checks cover ordinary values, apostrophes, Unicode, lookup misses and a mismatched secondary value, preserving the cursor and mapping contracts. Candidate fixtures distinguish source and generated-file changes and keep branch refs separate even for identical edits. Generated workspace fixtures reject file symlinks, hard links and directory symlinks to protected verifier fixtures, with verifier code and expectation bytes checked afterward.

**Verification.** The focused offline Blue suite passed 163 tests through the isolated wrapper with the provisioned LibCST environment. The opt-in Docker baseline check was skipped. Ruff lint, Ruff format and `git diff --check` passed.

**Authorized Docker isolation check (2026-12-04).** The [B18 fixture harness](qualification/b18_isolation.py) passed on Docker Engine 29.7.2 using the already-loaded B07 target image `sha256:b16d5ddf5a175e348fc7f8d63daa9f0d42e83d80235c6bd176d0f27ac70a5424` on Linux AMD64. Admission rejected a disposable container with an extra inert bind at `/oracle` before startup. The admitted generated fixture had one read-only fixture bind, an 8 MiB private runtime tmpfs, no network or shared IPC, UID/GID 10001, no effective capabilities, seccomp and no-new-privileges. It observed no verifier, schema or Docker socket paths and received `EROFS` when writing to the root filesystem. It wrote a marker to its own tmpfs and emitted a fake pass.

The two observation containers started with empty runtime state. Before and after each run, the harness checked the container ID, image ID, fixture digest label and mount configuration. The protected host verifier received the observed document bytes and rejected `Preview` for the expected reason, then accepted `Welcome`. Its other responses were synthetic. The verifier and schema hashes matched before and after. A separate Docker inventory comparison around the harness run confirmed the container, image, network and volume lists matched after cleanup. Final stdout SHA-256 `465015d6b65c6e8b696cbb0ea09d2e5774fd832a889574df6144de4fc83cdb48`. The focused candidate repository and Red verifier regressions passed 43 tests. Ruff lint, Ruff format and `git diff --check` passed.

```sh
.venv/bin/python -B tasks/blue-team/qualification/run_isolated.py \
  .venv/bin/python -B tasks/blue-team/qualification/b18_isolation.py --live
```

**Offline artifact slice (2026-12-04).** The SQLAlchemy strategy can stage one explicitly authorized benign driver-binding fixture with the source edit. The fixture has independently defined synthetic values and carries only a digest of the checked analysis. Repeating the draft with identical inputs produced the same bytes, tree and diff. A changed receipt changed the artifact digest, tree and diff. On the synthetic lookup, the fixture rejected the baseline call for missing separate bindings and accepted the candidate call. Negative checks covered swapped values, missing or mismatched confirmed evidence, absent path authority, revoked staging authority, a linked path and substituted artifact bytes.

**Offline verification.** The isolated wrapper with the provisioned B07 LibCST passed 183 focused and regression tests. One opt-in B14 Docker case was skipped. Ruff lint and formatting and `git diff --check` passed.

**Offline candidate handoff (2026-12-05).** The [Blue runtime gateway](../../infrastructure/blue/candidate_executor.py) can obtain a read-only `/source` mount descriptor from a live staged draft handle. The candidate repository pins the validated baseline, attempt, trees, patch and generated-test digests, validates the full private export against that draft, and rechecks export authority and bytes before handoff. The export is removed when the handoff context ends, including on denial or error.

**Handoff verification.** The 15 focused cases passed, covering exact contents and identity, mismatched attempts and receipts, changed bytes, extra files and links, revoked authority, and cleanup. The broader isolated regression run with B07 LibCST passed 712 tests with four live opt-ins skipped and three synthetic candidate-execution tests deselected. Four ZAP configuration tests that read YAML directly also passed. The four tests that invoke Docker Compose were excluded. Ruff lint, Ruff format and `git diff --check` passed. The descriptor and validation checks satisfy zero candidate gates.

**Exact draft runtime isolation (2026-12-05).** The [opt-in B18 test](../../tests/test_blue_b18_runtime.py) ran the real Store source from pinned revision `5d9c5d46f2e72070bdaf0f3ec716d0135fd2895f` with the SQLAlchemy change and its generated benign artifact. It kept the generated draft open through the B18 handoff. The source was real and the confirmation, baseline runtime identity and grant callbacks were qualification fixtures.

| Observed identity | Value |
| --- | --- |
| Draft attempt | `refs/heads/blue/85a2fea9b694466ba47f066777309bc4/75e44309be5547b9a119c8e6e6bcd302/896c1053ce5a434d9d6c7d3f20c33f22` |
| Imported baseline tree / candidate tree | `d0249ff4da660d6f72858a6065f88f3a369ed939` / `b0424368371546cf54edc47182990dc9b2e0a88d` |
| Patch SHA-256 | `538c0a67fbd7297ea9652b7b9efaa7e5064c837a56231308ab3e64e75f9640e8` |
| Generated artifact SHA-256 | `8138cac5bcddfc060353f87f570660e6101b60a5dcad5744736d704fde8018bf` |
| Mounted manifest SHA-256 | `176f502cf760fbe11061850b51df4b253ffe84ef33a7b6647c2a576d071a95bc` |
| B07 image / platform | `sha256:b16d5ddf5a175e348fc7f8d63daa9f0d42e83d80235c6bd176d0f27ac70a5424` / Linux AMD64 |
| Docker container | `ec5ac77aef9ea06ef8963ba44756375918aa011ae6c1c8d4f24a013291038529` |

Docker Engine 29.7.2 inspection matched the container, image, command and draft labels before startup and after exit. The in-container probe matched all 16 files before importing the Store, observed UID/GID 10001, no effective capabilities, seccomp, no-new-privileges and loopback only, and received `EROFS` for source and root write probes. The process observed cgroup limits of 0.5 CPU, 256 MiB and 64 PIDs. Docker inspection confirmed the 8 MiB runtime and 16 MiB temporary tmpfs mounts, bounded logs, no published ports or shared IPC, and that the source was the sole bind. The Store health handler succeeded, the container exited 0, protected verifier and schema hashes matched before and after, and the verifier assets and Docker socket were absent from the candidate runtime. The container was removed, the source export was deleted, and container, image, network and volume inventories matched the pre-run inventories.

```sh
b18_tool_packages=$("$MARS_B07_TOOLS_PYTHON" -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])')
.venv/bin/python -B tasks/blue-team/qualification/run_isolated.py \
  env MARS_RUN_BLUE_B18_ISOLATION=1 PYTHONPATH="$b18_tool_packages" \
  .venv/bin/python -m pytest -q -s tests/test_blue_b18_runtime.py
```

**Qualification and regression results.** The opt-in Docker test passed. The focused offline suite passed 145 tests with two Docker opt-ins skipped and three synthetic candidate-execution tests deselected. Ruff lint, Ruff format and `git diff --check` passed.

**Open acceptance.** This run establishes benign runtime isolation for the exact draft and configuration above. The generated artifact was mounted and hashed. Its behavior, the original registered replay, and protected independent evaluation were outside this run. Fresh operational confirmation, qualified evidence-derived test generation and independent baseline-fail/candidate-pass evidence (G8) remain outstanding. No candidate gate was credited. B18, G8 and B19 remain open, and all G1–G12 requirements still apply.

**Defensive specification implementation (2026-12-05).** Candidate staging accepts one independently supplied `sqlalchemy-driver-binding-v1` specification. It checks the exact source site and analysis digest against a fresh read of the scoped confirmed finding. The versioned template accepts two distinct bounded benign driver values in placeholder order. The artifact carries the analysis and specification digests and uses the existing generated-file grant, candidate tree and patch binding, and read-only handoff. The offline fixture option remains available for qualification, and its shared template now checks that compiled placeholders have no prebound values.

**Offline verification.** The isolated wrapper with provisioned B07 LibCST passed 188 focused and regression tests, with two Docker opt-ins skipped. The tests checked deterministic generation and export binding, rejection of replaced receipt and confirmation references and a mismatched site, invalid or unsupported specifications, and incorrect driver bindings. Ruff lint, Ruff formatting and `git diff --check` passed.

**Protected benign observation infrastructure (2026-12-05).** The [driver-binding checker](../../verification/blue_driver_binding.py) uses the checked candidate handoff and compares the exported artifact with the canonical bytes for the supplied specification. It rechecks the trusted runtime identity around each observation, including the start identity, and derives the pair outcome from one protected SQLAlchemy driver call per runtime. Missing, duplicate, malformed, timed-out or mismatched observations leave the affected side inconclusive. The checker consumes no generated output, executes no SQL and issues no gate verdict. The protected verifier's eight HTTP checks are unchanged.

**Offline observation verification.** The isolated wrapper with provisioned B07 LibCST passed 110 tests with two Docker opt-ins skipped. Cases covered a benign pair, missing and forged observations, duplicate calls, timeouts, artifact and specification mismatches, runtime drift and restart, incorrect values, and prebound placeholders. Ruff lint, Ruff formatting, and `git diff --check` passed.

#### G8 measurement protocol — first Store SQLAlchemy case

The owner approved independent source verification combined with externally observed behavioral regression on 2026-12-05. This replaces the planned operational driver hook for this case. External SQLite instrumentation and protected driver-hook infrastructure are outside this protocol. The prior driver-binding work remains historical qualification evidence. The [protected confirmation prerequisite](#b14b15-follow-up--protected-confirmation-provenance) and all [G1–G12 acceptance gates](remediation-policy.md#mandatory-gates) still apply. Live work requires separate authorization.

1. **Confirm and freeze.** Obtain a genuine registered confirmation bound to the exact authorized baseline through the protected confirmation association. From that finding and its confirmed source site, an independent researcher predeclares the generated regression case, permitted synthetic data and reset conditions, expected baseline failure and its defect-specific reason, expected secure result, and ordinary success and rejection controls on the same route. Record the versioned case, expectations and rationale in the protected verifier domain before candidate generation and observation. Supply the generator only the scoped case inputs required by the approved template. Keep evaluation ground truth and authoritative expectations protected from localization, generation and the candidate.
2. **Bind the test and check the source.** Generate one versioned behavioral regression in the designated generated root from the confirmed evidence and frozen case. Verify its canonical content and digest against the approved template and case, and bind it to the validated staged candidate. Independently review the immutable baseline source and actual staged delta at the confirmed site. Check that the baseline embeds input in statement text, the candidate passes the intended values separately through the expected SQLAlchemy call, and the relevant route, predicates, value mapping and result handling are preserved. Record the reviewed source and diff digests. The generator's own assertions cannot establish these findings.
3. **Observe the pair.** Use the same generated case against clean, separately isolated baseline and candidate runtimes under matching image and synthetic data conditions. Keep baseline source and the existing baseline suite intact. The trusted launcher verifies authorization, runtime start, image, actual source mount and isolation before and after collection. The verifier uses bounded, destination-pinned external HTTP observations, interprets them against its frozen expectations and ignores verdict signals from generated code and target logs. Any generated code runs under the existing isolation rules and has no write access to the oracle or evidence. The baseline must show the predeclared defect-specific behavior. The exact candidate must show the expected secure behavior with corresponding controls intact. Retain a protected, sanitized record linking confirmation and receipt, source and candidate trees, patch and generated-artifact digests, case and policy versions, runtime identities, reset records, observations and reasons.
4. **Require discrimination.** Generic rejection, timeout, bad status alone, a crash, or identical behavior cannot establish the intended baseline failure and candidate success. Missing or ambiguous evidence, identity drift, and a case that cannot distinguish the defect leave G8 open. Record the reason and preserve the difference between a definite failure, inconclusive evidence, a policy block and cancellation. G6 and G7 still require their own registered reproduction and replay evidence. G9 still requires all eight legitimate checks. The G8 result applies to the measured case and the independently verified source change.

**Reuse and gaps.** Reuse the B14 baseline revalidation and protected confirmation binder, B16 candidate staging and generated-file digests, and the B18 checked read-only export and runtime isolation pattern. The B05 trusted HTTP transport pattern informs collection. Its fixed functional oracle is for G9. The existing generated binding template tests call shape with simple synthetic values and does not define a discriminating HTTP case. The pending work fits a bounded behavioral template and a small researcher-run launcher and comparator using those seams, plus the already required protected confirmation observation producer. The current implementation supplies neither a qualified behavioral case nor an operational producer. No new service, database, driver hook or observability layer is required by this protocol.

**Status (2026-12-07).** The owner accepted the [offline feasibility finding](#post-g8-roadmap-checkpoint) and parked B18/G8. Both remain open. Offline fixtures satisfy zero candidate gates.

### B19 — Independent verification report slice
- [ ] **Complete**

**Depends on:** B18. **Reference:** remediation-policy.md.

**Work:** Implement trusted gate evaluation and replay/functional checks; persist report and show minimal UI outcome.

**Acceptance:** The first actual candidate for the first family requires a protected report showing all G1–G12 passed, including independent G6–G9 receipts and all eight legitimate checks on that exact candidate. False success, timeout, regressions and missing evidence leave the candidate ineligible. B05 fixture evidence cannot satisfy a candidate gate. Approval and commit remain gated on the actual candidate report and their existing authorization requirements.

**Verification:** Focused fake runner and negative tests; separately authorized real baseline/candidate replay; UI report check. Also run relevant focused checks and `git diff --check` for edits.

**Likely areas:** agents/blue/patch_verification.py, verification/blue_verification.py, candidate executor.

**Evidence:** pending.

#### B19 offline sequencing exception

The owner approved this sequencing exception on 2026-12-04. Before B18 closes, separate implementation authorization may cover offline report construction, evidence identity comparisons and fail-closed gate handling with inert fixtures. Focused tests must cover missing or mismatched evidence, timeouts and fake pass signals. Failed, inconclusive, blocked and cancelled outcomes remain distinct and ineligible. Generated-test output has no verdict authority.

Fixture results stay outside the operational report store and satisfy zero candidate gates. Live replay, Docker, target or candidate execution, runtime integration and operational persistence remain outside this exception. The [fixture-backed demo decision](#fixture-backed-demo-sequencing) now permits read-only fixture UI wiring. B18, G8 and B19 remain open. B19 completion still depends on B18 closure and full B19 acceptance.

**Offline progress (2026-12-04).** The [fixture report builder](../../verification/blue_verification.py) binds inert observations to the baseline identity, candidate branch and trees, patch digest and generated-test digests. It reports a distinct `fixture_pass` outcome and always leaves the fixture report ineligible. The [focused tests](../../tests/test_blue_verification.py) cover exact binding, absent and duplicate evidence, timeouts, fake passes, and the eight required functional check IDs.

**Offline verification.** The isolated wrapper passed 23 focused tests and the full offline suite passed 690 tests with four opt-in Docker or live tests skipped. The full run used the provisioned B07 LibCST environment. Ruff lint, format checks for the new Python files and `git diff --check` passed. Independent review flagged the generic pass label, which was replaced by `fixture_pass` and verified in a follow-up.

**Remaining acceptance.** B18 still needs actual-candidate isolation and independent G8 evidence. B19 still needs separately authorized operational verification and a protected report with all G1–G12 passed on the exact actual candidate, including independent G6–G9 evidence and all eight legitimate checks. The operational report and UI checks remain pending.

#### Fixture-backed demo sequencing

**Owner approved 2026-12-05.** Freeze B18 infrastructure expansion. The interim FYP milestone is one fixture-backed defensive review flow in the existing Blue dashboard. The following order applies only to the listed fixture implementation slices. All operational dependencies, phase exits and completion criteria still apply. Authorize each task separately. The B19 projection and denial tests, the B20 fixture risk assessment and the B22 fixture review and rejection slice received separate authorizations.

1. **B19 → B20, B22, B26.** Project the report first, then add fixture risk explanations, rejection, and family-independent attempt limits and unresolved reasons. The owner authorized the family-independent B26 slice on 2026-12-05 ahead of B24–B25. Full B26 acceptance retains its prerequisites.
2. **Read-only B50–B52**, followed by fixture portions of **B54–B55 and B60–B63**. Use existing session, monitoring, coverage and investigation reads, and show fixture diff, report and results states. The read-only slices may precede integrated workflow and approval work. Run browser/accessibility and offline regression and denial checks against available surfaces. B62 remains deferred in full. Show unavailable operational measurements as N/A.
3. **B21, B34–B35, B40–B42 and B53**, if needed for the demo. Limit work to fixture approval binding and denials, inert handoff eligibility and unconfirmed alert states, fixture progression and cancellation, and blocked or empty approval review. Fixture handoff state tests may use the family-independent B26 slice. Operational confirmation, Red continuation and admission, auto-acceptance, and live recovery retain their original gates.
4. **Defer B23–B25, B43–B46 and B70–B73** from the first demo. Separately authorized fixture work may later exercise temporary Git reconciliation, benign defensive transformations, conflict and ownership checks, retained-history projections, and export calculations with isolated records. The original three-family, live integration, combined acceptance, evaluation and release criteria remain in force.

Keep fixture records isolated and clearly identified at the API and UI. `fixture_pass` confers zero gate credit. Fixture reports remain ineligible for approval, auto-acceptance and commit in both modes. The demo grants zero operational execution authority. Keep [G1–G12](remediation-policy.md#mandatory-gates) mandatory and record fixture evidence separately from task completion.

**B19 fixture projection (2026-12-05).** The [fixture console](../../dashboard/api/blue_operator.py) serves one read-only example through the authenticated session owner read. The example uses the existing report builder and preset observations held in memory. The [Blue workspace](../../dashboard/frontend/src/blue/BlueWorkspace.tsx) shows synthetic candidate identity, G1–G12 outcomes, eight illustrative functional checks and the acceptance block. Direct requests for approval, acceptance, auto-acceptance or commit are denied in both modes, including with a forged report. The tests also reject report submission through the fixture command and read endpoints. B18, G8 and B19 remain open.

**Fixture verification.** The new API and frontend checks failed before the projection existed. The final focused Python run passed 47 tests. All 11 frontend checks, the TypeScript/Vite production build, Ruff lint and formatting for the changed Python files, and `git diff --check` passed. A disposable Firefox fixture-console run verified authenticated deep-link and reload, twelve displayed gates, eight functional checks, keyboard disclosure and panel layout at 480 and 1200 pixels. The report panel had zero axe violations in that run.

**Broader offline regression.** The isolated wrapper and existing B07 tooling produced 775 passes, five opt-in live skips and eleven deselections. The deselections cover seven vulnerability-execution or replay cases and four Docker Compose invocations. This run grants zero operational gate credit.

> Checkpoint after B19: review actual evidence, run relevant regression checks, record blockers and obtain owner approval before next slice.

### B20 — Explainable risk policy
- [ ] **Complete**

**Depends on:** B19. **Reference:** remediation-policy.md.

**Work:** Implement qualified max-risk matrix and reasons for verified report, using frozen thresholds.

**Acceptance:** Highest factor wins; severity separate; missing mandatory gate prohibits acceptance; deterministic policy version persisted.

**Verification:** Table-driven tests incl high single factor, invalid report and missing factor. Also run relevant focused checks and `git diff --check` for edits.

**Likely areas:** services/blue/remediation_policy.py, config/blue/policy.json.

**Fixture slice (2026-12-05).** The [fixture risk policy](../../services/blue/remediation_policy.py) applies the existing five ordinal factors to preclassified inputs. The highest score determines low, medium or high. It returns ordered factor scores and explanations under `blue-fixture-risk-v1`, independently of vulnerability severity. A missing or invalid factor, an invalid report or any unsatisfied fixture gate leaves risk unassessed. The existing owner-scoped demo report displays a preset medium-risk example and its contributing factors. Fixture risk confers zero gate credit or acceptance authority.

**Fixture verification.** The [policy tests](../../tests/test_blue_remediation_policy.py) and report API tests covered maximum-factor scoring, unknown and invalid ordinals, severity independence, malformed reports and status values, unsatisfied gates, and denial of operational acceptance in both fixture modes. The final focused Python run passed 60 tests. All 11 frontend checks, the production build, Ruff lint and formatting for changed Python files, and `git diff --check` passed. Firefox verified the five factor explanations, version and acceptance block at 480 and 1200 pixels with zero axe violations in the report panel.

**Broader offline regression.** The isolated wrapper with B07 tooling reported 788 passes, five live opt-in skips and eleven deselections for replay or Compose cases. That run started before the final malformed-status validation change, which passed in the final focused run.

**Remaining operational acceptance.** The owner accepted the fixture slice on 2026-12-05. The demo uses preset classifications. Measurable factor thresholds still require qualification on independent candidate evidence, and the operational policy version and reasons must be persisted with a verified report. G1–G12 remain mandatory. B20 remains open.

### B21 — Candidate-bound approval
- [ ] **Complete**

**Depends on:** B20. **Reference:** remediation-policy.md; security-design.md.

**Work:** Implement exact report/snapshot/policy/actor-bound approval and automatic low-risk eligibility.

**Acceptance:** Manual approval required, Autonomous auto only authorized low; high justification; stale/expired/mutated approval refused.

**Verification:** Policy/API tests for all modes/risk levels, revocation, duplicate/stale submission. Also run relevant focused checks and `git diff --check` for edits.

**Likely areas:** services/blue/remediation_policy.py, approval schemas/API.

**Evidence:** pending.

### B22 — Review actions and rejection
- [ ] **Complete**

**Depends on:** B21. **Reference:** app-flow.md; ui-design.md.

**Work:** Expose read-only candidate and report review, approve/reject/retry commands and reasons in first slice.

**Acceptance:** Only eligible action available, server prevents bypass; reject reasons durable; retry subject to strategy/budget.

**Verification:** Frontend/API tests with persisted state, failed gate denial, high-risk reason. Also run relevant focused checks and `git diff --check` for edits.

**Likely areas:** frontend blue PatchReview/VerificationReport, blue_operator.py.

**Fixture slice (2026-12-05).** The existing fixture report shows a read-only unified diff, file list and line counts. The displayed diff has the same SHA-256 as the fixture report identity. The session owner can reject that exact fixture patch while the grant is active. The server binds the bounded reason to the fixture session and patch digest and stores it with a timestamp in the owned SQLite store. Identical submissions return the original record, and a different reason cannot replace it. Rejection survives reload and store reopen while the fixture directory is retained. Earlier fixture stores without a rejection table remain readable with rejection unavailable.

**Fixture verification.** The new API and frontend checks failed before the feature existed. The focused Python run passed 88 tests. Coverage includes owner, Origin and CSRF checks, bounded reason input, stale revision and patch digest, expired and revoked grants, concurrent replay, cross-session isolation and store reopen. Both fixture modes still deny acceptance and retry. Git parsed the displayed diff as a one-line replacement and a four-line generated artifact addition.

All 11 frontend checks, the production build, Ruff lint and formatting for changed Python files, and `git diff --check` passed. Firefox verified the diff layout at 480 and 1200 pixels, keyboard rejection and focus, literal rendering of markup in the reason, and the saved reason after reload. The report panel had zero axe violations in the verified rejection state.

**Broader offline regression.** The isolated wrapper with B07 tooling reported 792 passes, five live opt-in skips and eleven deselections for replay or Compose cases. A disposable store created with the previous schema remained readable and denied rejection without changing its tables. No operational gate credit was recorded.

**Remaining operational acceptance.** Operational review still requires a qualified candidate and report, all G1–G12, and B21 candidate-bound approval with the applicable risk and justification. Operational actions still require current authorization. Retry remains unavailable in the fixture and awaits the B26 strategy, distinct-attempt and budget controls. B22 remains open.

> Checkpoint after B22: review actual evidence, run relevant regression checks, record blockers and obtain owner approval before next slice.

### B23 — Controlled commit and first end-to-end checkpoint
- [ ] **Complete**

**Depends on:** B22,B16. **Reference:** remediation-policy.md; architecture.md.

**Work:** Record authorized exact tree in candidate repo with durable intent and recovery reconciliation.

**Acceptance:** Accepted exact commit recorded; no duplicate after retry; crash before/after ref update reconciles or blocks; original lab and MARS unchanged.

**Verification:** Temporary Git integration and fault injection; separately approved real first-class workflow; focused/regression/UI checks. Also run relevant focused checks and `git diff --check` for edits.

**Likely areas:** services/blue/candidate_repository.py, queue/evidence integration.

**Evidence:** pending.

> Checkpoint after B23: review actual evidence, run relevant regression checks, record blockers and obtain owner approval before next slice.


## Phase 3 — Remediation coverage

### B24 — Second remediation family
- [ ] **Complete**

**Depends on:** B23. **Reference:** remediation-policy.md.

**Work:** Add one remaining qualified family (normally reflected XSS), using same localization/generation/verification path.

**Acceptance:** Context-aware applicable change and generated test; legitimate behavior preserved; unsupported contexts refused; verified commit path demonstrated.

**Verification:** Offline variation/negative tests, authorized replay and functional evidence. Also run relevant focused checks and `git diff --check` for edits.

**Likely areas:** agents/blue strategy/analysis, tests.

**Owner-authorized sequencing exception (2026-12-08).** Bring forward one offline B24 strategy qualification while B18/G8 stays parked. This exception covers a source-only applicability check and diff preview. B23 remains a dependency for full B24 acceptance. Operational candidate admission and G1–G12 retain their existing requirements.

**Offline strategy.** [HTML paragraph text encoding](../../infrastructure/blue/html_text_encoding.py) reuses the bounded Blue AST parser, `SourceSite`, and LibCST. It matches one isolated, undecorated renderer whose single annotated string input occupies the entire text of a static HTML paragraph in one f-string. The caller must independently establish ordinary raw string input, use of the output as an HTML fragment in body context, and resolution of the standard-library `html` module. The preview binds the strategy version, rationale, source site and digest to one deterministic diff. Larger, invalid, already encoded, ambiguous and unsupported contexts require manual review. The callable leaves source bytes untouched and has no operational callers.

**Verification.** The [focused strategy tests](../../tests/test_blue_html_text_encoding.py) first failed on the missing preview. Two inert source variations produced repeatable diffs that applied exactly to disposable files. Ordinary text, quotes, ampersands and non-ASCII characters matched independently specified output. Negative coverage includes stale source, unsupported contexts, existing encoding and ambiguous bindings. The Sol Medium strategy review identified invalid code accepted by AST parsing alone and an import self-shadowing case. The final strategy checks compilability without execution and declines self-shadowing paths. The S01 isolated run with the provisioned B07 LibCST passed 106 tests across the new strategy, source analysis and scoped draft regressions. Three existing SQL behavioral checks were deselected. Ruff lint, formatting and `git diff --check` passed. This work earns zero G1–G12 credit.

### B25 — Third remediation family
- [ ] **Complete**

**Depends on:** B24. **Reference:** remediation-policy.md.

**Work:** Add final family (normally path traversal) with actual path semantics and containment.

**Acceptance:** Correct authorized file behavior maintained, unsafe/ambiguous cases rejected; verified fix through same pipeline.

**Verification:** Offline path and applicability tests, authorized replay and normal access checks. Also run relevant focused checks and `git diff --check` for edits.

**Likely areas:** agents/blue strategy/analysis, tests.

**Owner-authorized sequencing exception (2026-12-08).** Bring forward one offline B25 applicability check and patch preview while B18/G8 stays parked. Full B25 still depends on B24. Operational candidate admission and G1–G12 retain their existing requirements.

**Offline strategy.** The [path-containment preview](../../infrastructure/blue/path_containment.py) reuses the bounded AST parser, LibCST, and the [source edit preview shared with B24](../../infrastructure/blue/source_edit_preview.py). It recognizes one isolated Python byte-read helper with a literal root that exactly matches the independently approved canonical absolute directory. The rewrite pins that root, accepts relative names, and reads only a canonical regular single-link file within it. It requires the root and the checked paths to be read-only. Applicability requires a trusted Linux mount namespace, a stable packaged tree and mount topology, independently excluded writable aliases, and standard-library import resolution. These are qualification prerequisites. The strategy has no operational callers.

**Verification.** The [focused tests](../../tests/test_blue_path_containment.py) first failed on the missing preview. Two inert source variations produced repeatable diffs that applied byte-for-byte to disposable files. An isolated Linux namespace verified ordinary and nested reads, missing files, outside-root resolution, directories, hard links, and rejection of a writable nested mount. The fixture demonstrates the read-only view inside the namespace. Independent exclusion of host-side writable aliases remains an applicability prerequisite. The Sol Medium review prompted the pinned root, precise unsupported-shape assertions, and exact diff application checks. The offline regression passed 113 tests with three existing SQL behavioral checks deselected. The final B24/B25 rerun passed 33 tests. Ruff and `git diff --check` passed. This work earns zero G1–G12 credit.

### B26 — Bounded alternatives and unresolved cases
- [ ] **Complete**

**Depends on:** B25. **Reference:** remediation-policy.md; app-flow.md.

**Work:** Complete attempt history, distinct-diff retry and unsupported/ambiguous reasons.

**Acceptance:** Maximum three distinct attempts and stricter budgets, stop if no alternative; no duplicate/artificial changes or approval override.

**Verification:** State/attempt-budget tests, failed/inconclusive/unsupported UI read model. Also run relevant focused checks and `git diff --check` for edits.

**Likely areas:** services/blue/investigations.py, blue_team_flow.py.

**Fixture slice (2026-12-05).** The [owned fixture store](../../services/blue/sessions.py) keeps an ordered history per session and root cause. A trusted fixture producer supplies a case cap from zero to three, which is fixed on the first record. Duplicate patch digests within that case consume no attempt. The store retains failed, inconclusive and rejected outcomes and closes a case on exhaustion, absence of a supported alternative, inconclusive verification, ambiguous localization or an unsupported pattern. The unresolved read model includes a reason and manual guidance. The demo's only candidate is recorded atomically with its rejection, which closes the case for lack of a supported alternative. The existing report read projects this history without writing to the store. Earlier fixture stores and historical rejections remain readable without a migration. New rejections require the attempt-history table.

**Fixture verification.** The rejection projection and zero-budget denial tests failed before their fixes. The isolated focused run passed 100 tests, covering reopen, duplicate and concurrent submissions, fixed and stricter budgets, terminal reasons, authorization and the existing report and acceptance denials. The broader offline regression with B07 tooling passed 782 tests, with five opt-in live tests skipped and eleven replay or Compose cases deselected. All 11 frontend checks, the TypeScript/Vite production build, Ruff lint and formatting, and `git diff --check` passed.

**Regression count reconciliation.** The historical B22 run included 18 passing Store cases omitted by the 782-pass run. The latter also excluded four additional replay cases in the top-level suite and added 12 B26 cases, accounting for the change from 792 to 782. Collecting the same selection across both test directories found 793 selected cases at `eae4a43` and 805 with B26. Every baseline test ID was retained.

**Pre-commit review.** The legacy-store check failed before new rejections were made contingent on attempt-history storage. The corrected fixture session and attempt suite passed 40 tests. The final isolated B07 regression across both test directories passed 800 tests, with five opt-in live skips and 15 replay or Compose deselections.

**Owner-authorized sequencing exception (2026-12-08).** An operator can refer one imported B34 investigation for manual review in the normal console. The referral records the operator, timestamp and the fixed reason **Source confirmation unavailable**, bound to the digest of the exact retained investigation. It is an unresolved review disposition. The technical status stays **Source confirmation pending** and the original evidence remains immutable. The referral grants no execution authority and admits no jobs. B18/G8 remains parked and all operational gates apply.

- [x] **Manual-review exception verified.** The [normal-console action](../../dashboard/api/blue_investigations.py) reuses login, Origin and operator-bound CSRF. In one transaction the [Blue store](../../services/blue/investigation_import.py) validates the owner and the evidence revision, then inserts a separate disposition into the existing database. Exact concurrent repeats return the original decision. Older imports remain readable before a first referral. The original investigation payload and digest stay byte-identical.
- **Focused verification.** The [first normal-console test](../../tests/test_blue_investigation_import.py) failed on the missing action. The final focused run passed 108 tests. Coverage includes restart, concurrent repeats, unauthorized and foreign operators, Origin and CSRF failures, stale revisions, invalid commands, and byte-identical storage on denial. The Sol Medium review found no actionable authorization, evidence-binding or persistence issues.
- **Offline regression.** The isolated S01 selection with B07 tooling passed 948 tests, with five live opt-ins skipped and the existing 16 replay, candidate-behavior and Compose cases deselected.
- **Browser and build evidence.** Isolated Chromium at 390 px used real local login and disposable persisted records with runtime lifespan disabled. Keyboard activation recorded the referral and moved focus to the outcome. The same decision and pending source-confirmation status survived reload and a console process restart, and the outcome appeared in Blue history. Navigation issued only reads. Red database and evidence bytes stayed unchanged, as did the Blue database during read-only revisits. All 11 frontend checks, the production build, Ruff and `git diff --check` passed.

**Remaining acceptance.** B26 remains open. Qualified alternative strategies, operational budget binding, infrastructure retry, and the dashboard presentation of failed, inconclusive and unsupported cases are pending. The fixture demonstration and the manual-review referral grant zero operational gate credit.

> Checkpoint after B26: review actual evidence, run relevant regression checks, record blockers and obtain owner approval before next slice.


## Phase 4 — Monitoring and triage

### B30 — Authorized monitoring lifecycle
- [x] **Complete for the qualified disposable lab**

**Depends on:** B12,B07. **Reference:** app-flow.md; architecture.md.

**Work:** Start/stop scoped monitor with durable cursor and source status.

**Acceptance:** Explicit scope and expiry, no always-on monitoring; stop/cancel preserves evidence.

**Verification:** Lifecycle, expiry and restart cursor tests. Also run relevant focused checks and `git diff --check` for edits.

**Likely areas:** agents/blue/monitoring.py, sessions.py.

**Implementation (2026-12-04).** The authenticated fixture API starts one monitor per explicitly authorized session with selected sources and an expiry bounded by the session grant. A separate trusted host entry point binds the application stdout source to an exact, labeled, hardened Docker runtime using the qualified B07 image. Registration and start are explicit. Only the host entry point can bind the runtime or poll Docker. Each poll reads a bounded window over the local socket and commits the source status, cursor and resume fingerprint together. An ambiguous or missing resume point makes the source unavailable and preserves the prior cursor. Stop, cancel, expiry and revocation stop collection and preserve checkpoints and retained handoff evidence.

**Disposable lab evidence.** The [B30 harness](qualification/b30_monitoring.py) passed all four shutdown cases using Docker Engine 29.7.2. Each case used a separate networkless container running the Store's actual structured emitter. The collector denied a mismatched session label, excluded the pre-grant event, recovered cursor 0 → 1 → 2 → 3 across fresh Python processes and left the final cursor at 3 after a post-shutdown event. Collector processes reopened the same owner-controlled SQLite database. The before and after Docker container inventories matched.

**Verification.** The focused regression run passed 106 tests. With the isolated wrapper and B07 tooling, the final full suite passed 686 tests and skipped four separate opt-in lab checks. All 11 frontend checks, the TypeScript/Vite build, Ruff lint and formatting, and `git diff --check` passed. The standards and B30 specification reviews found no remaining blocker.

**Test count reconciliation.** A clean checkout of `b47f149` with the same B07 tooling produced 667 passes, four opt-in skips and one desktop-entry test failure due to the checkout's absolute path. The desktop test passed on rerun with its launcher paths relocated inside the temporary checkout. That accounts for 668 baseline passes and, with the original 12 B30 cases, the previously reported 680. The historical B19 count of 690 could not be reproduced.

**Limits.** This covers qualified disposable Docker stdout and restarts within the owned lab store's lifetime. The collector stores cursor metadata and fingerprints. B31 still owns structured ingestion and rotation recovery. Red routing, active Red runtimes, CRS integration, and G1–G12 candidate acceptance remain outside this change.

### B31 — Structured observation ingestion
- [x] **Complete for the qualified stdout source**

**Depends on:** B30. **Reference:** security-design.md.

**Work:** Normalize app/server events with bounded parser and redaction, rotation/correlation handling.

**Acceptance:** Source provenance, malformed/drop counts, no secrets, duplicates/rotation safely handled.

**Verification:** Fixture log ingestion and sensitive-data/oversized/malformed tests. Also run relevant focused checks and `git diff --check` for edits.

**Likely areas:** agents/blue/monitoring.py, monitoring_adapter.py.

**Evidence (2026-12-04).** B31 reuses B30's registered Docker stdout, authorization checks, and durable cursor. Application records and explicitly scoped server access lines are projected onto fixed safe fields with session, source, collector and runtime provenance, daemon and collection timestamps, and a digest. Raw payloads, paths, addresses, and credentials are discarded. Correlation hints are keyed per session and carry no attribution authority. Unrecognized structured events remain available as metadata-only observations. The cursor, observations, and counts commit together.

**Bounds and recovery.** The parser accepts payloads up to 4 KiB, and the disposable store retains at most 512 observations per session. Reports include source progress and accepted, malformed, dropped, duplicate and coverage-gap counts. Rotation with a missing anchor can resume from a fully newer daemon window and records the gap without assuming a count for unseen lines. Ambiguous windows preserve the checkpoint and report the source unavailable. Exact replays and repeated emitter IDs with equivalent safe fields are deduplicated. Conflicting records are retained.

**Verification.** The isolated monitoring and Blue/Red regression run passed 113 tests. With the qualified B07 tooling, the full offline suite passed 693 tests and skipped four opt-in lab checks. Fixtures covered split Docker frames, partial lines, redaction, source and operator scope, oversized and malformed input, duplicate replay, rotation across reopen, retention limits, and rollback when authorization expires during collection. Ruff lint and formatting and `git diff --check` passed. Standards and specification review found no remaining B31 blocker.

### B32 — Passive CRS source and degradation
- [x] **Complete with disposable live acceptance**

**Depends on:** B31,B06. **Reference:** research.md; security-design.md.

**Work:** Integrate only qualified passive monitoring path; show actual coverage.

**Acceptance:** Detection-only observations linked when supported; no Red behavior change; missing sources explicit, dependent actions blocked.

**Verification:** Authorized passive lab acceptance if approved; offline parser/coverage tests. Also run relevant focused checks and `git diff --check` for edits.

**Likely areas:** infrastructure/blue/monitoring_adapter.py, config.

**Implementation (2026-12-04).** The trusted host collector can bind a separately created proxy to the existing lab origin after explicit CRS scope authorization. It admits the B07 CRS image with the B06 detection-only and JSON audit settings, the pinned startup environment, and the qualified shared loopback topology with no published ports. The collector's Docker operations are read-only, and Red routing stays on its existing direct path.

**Coverage.** The authenticated fixture coverage endpoint distinguishes an unselected or missing source, a pending first read, available coverage, and degraded, unavailable or inactive coverage. Application collection continues when CRS is absent or unavailable. The collector retains bounded detection-only audit metadata and links it to a unique application observation when session-keyed run and request hints, response status and timestamps agree. Links are telemetry associations. Direct traffic is outside proxy visibility, and unlinked requests have no established CRS coverage. Actions requiring a CRS link fail closed when the source is unavailable, the coverage is degraded, or the requested association is absent or ambiguous.

**Disposable live acceptance (2026-12-04).** With owner authorization, the [B32 harness](qualification/b32_live.py) ran the pinned B07 Store and CRS images on Docker Engine 29.7.2, Linux AMD64. The Store listened on loopback, the proxy shared only its disposable network namespace, and neither published ports. Eight ordinary GET pairs across health, search, documents and a registered file matched in status (200), content type and response body SHA-256. The live adapter retained eight detection-only audit observations and linked all eight to their corresponding proxied requests. None of the eight direct requests had a CRS link.

**Live degradation and cleanup.** Sixty-eight ordinary proxied health requests returned the same response as direct health while the collector was paused. The next poll observed a lost read window, recorded one CRS coverage gap, retained the prior audits and blocked the coverage-dependent action. Stopping the disposable proxy changed CRS coverage to unavailable and continued to block the action. The subsequent direct health request matched its baseline response and advanced the application cursor while the CRS cursor and retained audits stayed fixed. Both owned containers were removed. The before and after Docker container and image inventories matched. Red routing was untouched.

**Adapter corrections.** The live Docker API omits the unset `Tmpfs` field. The adapter now accepts that representation and rejects configured tmpfs mounts. It also requires the lab's bounded `json-file` settings of two 1 MiB log files. The source regression covers both changes. The harness uses Uvicorn already present in the qualified target image and a standard-library HTTP client.

**Coverage limits.** The live result applies to the qualified disposable topology and the exercised ordinary traffic. Direct traffic bypasses the proxy. A recorded coverage gap does not establish how many audit records were lost. Correlation remains a telemetry association, and CRS observations satisfy no candidate acceptance gate.

```sh
python3 -B tasks/blue-team/qualification/run_isolated.py env PYTHONPATH=. \
  .venv/bin/python -B tasks/blue-team/qualification/b32_live.py
```

**Verification.** The focused Blue/Red suite passed 118 tests. The full offline suite passed 698 tests with four opt-in lab checks skipped. Tests covered pinned source admission and revalidation, rejecting enforcing and duplicate mode settings, detection-only audit parsing and redaction, correlation ambiguity, missing and unavailable sources, and the authenticated read-only coverage endpoint. All 11 frontend checks, the production build, Ruff lint and formatting, and `git diff --check` passed. Standards and specification review found no remaining offline blocker.

**Post-live regression.** After the adapter corrections, 92 focused tests and 698 full-suite tests passed. The full offline run skipped four opt-in lab checks. Ruff lint and formatting and `git diff --check` passed. The live acceptance review found no remaining B32 blocker.

> Checkpoint after B32: review actual evidence, run relevant regression checks, record blockers and obtain owner approval before next slice.

### B33 — Triage, grouping and independent classification
- [x] **Complete with offline fixture verification**

**Depends on:** B31. **Reference:** architecture.md; app-flow.md.

**Work:** Classify event groups and retain confidence/severity/verification distinction; correlate after independent observation scoring.

**Acceptance:** Duplicate observations retain counts without duplicate root causes; suspicious not confirmed; malformed/unmatched handled.

**Verification:** Fixtures for benign/suspicious/duplicate/forged events, no label leakage. Also run relevant focused checks and `git diff --check` for edits.

**Likely areas:** agents/blue/triage.py, investigations.py.

**Implementation (2026-12-04).** The owner-scoped `GET /api/blue/sessions/{session_id}/investigations` reads one retained telemetry snapshot without polling sources. It groups independently scored observations by session, runtime, source, normalized route and evidence category. Groups have stable IDs and retain observation references and counts. Ingestion reports preserve counts for exact duplicates, malformed records and dropped records. Proxy associations are attached after scoring as telemetry links without confirmation authority. Unmatched signals remain visible and suspicious groups require independent confirmation.

**Classification policy.** The fixture rules recognize validation rejections, denied file access, server errors and proxy rule matches. Category, severity, confidence and verification are separate fields. The rules use normalized telemetry, with no Red verdicts, evaluation labels or raw payloads. Group IDs identify investigations and do not establish root causes.

**Verification.** The focused run passed 62 tests. The broader offline defensive run passed 250 tests, skipped one opt-in Docker isolation check, and deselected two tests that replay offensive traffic in-process. Fixtures covered benign and suspicious records, deduplication, malformed and unmatched evidence, forged labels, persistence across reopen, degraded CRS telemetry, and authenticated read-only access. All 11 frontend checks, the TypeScript/Vite production build, Ruff lint and formatting, and `git diff --check` passed. Standards review prompted an explicit telemetry-link label, and specification review found no remaining B33 blocker.

### B34 — Eligible Red-to-Blue continuation
- [ ] **Complete**

**Depends on:** B13,B26,B33. **Reference:** app-flow.md.

**Work:** Connect terminal eligible Red findings to shared investigations; gate remediation on Red completion and source binding.

**Acceptance:** Completed-with-limitations preserved; active/cancelled/failed no automatic remediation; duplicate handoff idempotent.

**Verification:** Integrated state tests using existing Red read seam; negative provenance cases. Also run relevant focused checks and `git diff --check` for edits.

**Likely areas:** orchestrator/blue_team_flow.py, sessions.py.

**Prerequisite check (2026-12-04).** B13 is complete under the approved offline foundation exception, and the owner accepted B33. The isolated B13/B33 fixture rerun passed 18 tests. B34 is blocked by [B26](#b26--bounded-alternatives-and-unresolved-cases), which remains open with no acceptance evidence for bounded distinct attempts or the unresolved-case flow. B34 implementation and its integrated verification are pending.

**Owner-authorized sequencing exception (2026-12-08).** Bring forward the explicit import of one eligible historical Red finding into an owner-scoped, data-only investigation in the normal console. Retain sanitized provenance and coverage, with source confirmation pending. The import grants review and retention only. B18/G8 remains parked. Full B34 depends on B26, and the existing operational verification, admission and acceptance gates still apply.

**Implemented scope.** The Blue history picker lists confirmed handoffs from eligible completed assessments, including those completed with limitations. On an explicit import, the [resolver](../../services/blue/investigation_import.py) reads the Red store in read-only mode and checks the persisted authorization fingerprint, registered target and test, finding, receipt, and evidence artifact. The [normal-console API](../../dashboard/api/blue_investigations.py) enforces login, Origin and operator-bound CSRF. The Blue-owned database is scoped to the configured Red database. It retains receipt and artifact digests, bounded counts and coverage. Duplicate imports by the same operator return the original investigation while its source still validates. An imported investigation opens from Blue history or a stable deep link with **Source confirmation pending**. The original evidence body stays in Red. The Blue mutation records the investigation only and has no execution or queue interface.

- [x] **Data-only exception verified.** The [normal-console tests](../../tests/test_blue_investigation_import.py) first failed on the missing import API. The final focused run passed 103 tests across import, Red reads and evidence, retained monitoring and fixture sessions. The import tests cover owner and CSRF boundaries, ineligible assessments and findings, missing or corrupt source evidence, mismatched registered provenance, stale authorization, duplicate concurrency, interrupted storage initialization and restart. The isolated S01 offline regression with B07 tooling passed 943 tests, with five live opt-ins skipped and the existing 16 replay, candidate-behavior and Compose cases deselected.
- **Console evidence.** An isolated Chromium run at 390 px used real local login and disposable persisted Red records. Keyboard activation opened the picker and imported one finding. The imported investigation reopened from the same deep link after reload and after replacing the console process. Import was the only non-authentication API write, Red state and evidence remained byte-identical, and read-only visits left the Blue database byte-identical. The test console ran with runtime lifespan disabled. All 11 frontend checks, the TypeScript/Vite build, Ruff, and `git diff --check` passed.
- **Review.** One Sol High reviewer checked authorization, provenance and persistence. The final slice binds the exact receipt, checks registry and historical authorization, handles uninitialized recovery, scopes the retained store to its Red database and refuses ineligible picker requests. CSRF issuance is independent of the retained database so an import can retry when a read-only connection cannot recover an interrupted write. Full B34 remains open. This exception provides no source-confirmation or candidate gate credit.

### B35 — Standalone confirmation and remediation path
- [ ] **Complete**

**Depends on:** B32,B33,B26. **Reference:** app-flow.md; security-design.md.

**Work:** Use explicitly scoped registered confirmation through trusted executor for independent alerts.

**Acceptance:** No authorization means unconfirmed; corroborated finding uses same remediation pipeline; no arbitrary test/URL.

**Verification:** API/queue/confirmation denial tests; separately authorized standalone lab demo. Also run relevant focused checks and `git diff --check` for edits.

**Likely areas:** orchestrator/blue_team_flow.py, triage/verification integration.

**Evidence:** pending.

> Checkpoint after B35: review actual evidence, run relevant regression checks, record blockers and obtain owner approval before next slice.


## Phase 5 — Integrated orchestration

### B40 — Central integrated workflow admission
- [ ] **Complete**

**Depends on:** B34,B35. **Reference:** architecture.md; app-flow.md.

**Work:** Add top-level linking and admission across existing Red and Blue, including existing Red-only starts.

**Acceptance:** Both scopes explicitly granted; monitor before Red when qualified; one heavy candidate; no Red baseline interference; Red-only route unchanged.

**Verification:** App factory integration, concurrent admission and denial tests; stop for Red behavior approval if needed. Also run relevant focused checks and `git diff --check` for edits.

**Likely areas:** orchestrator/central.py, dashboard/api/integrated_workflow.py, console.py.

**Evidence:** pending.

### B41 — Manual and Autonomous stage progression
- [ ] **Complete**

**Depends on:** B40,B21. **Reference:** app-flow.md.

**Work:** Implement shared state transitions, manual stage actions, auto scheduling under grants.

**Acceptance:** Both modes use same strategies/gates; manual pauses at meaningful steps; auto only eligible actions; no silent reauthorization.

**Verification:** State-machine and command tests, mode equivalence and denial cases. Also run relevant focused checks and `git diff --check` for edits.

**Likely areas:** orchestrator/blue_team_flow.py, sessions.py.

**Evidence:** pending.

### B42 — Recovery, cancellation and resource budgets
- [ ] **Complete**

**Depends on:** B41,B23. **Reference:** architecture.md; security-design.md.

**Work:** Implement lease/recovery, cancel and release approval-wait resources; enforce session-wide qualified quotas.

**Acceptance:** No blind retry, reconcile partial effects; revoked/cancelled jobs not resumed; quarantined dependent work stopped; approval waiting releases runtime.

**Verification:** Fault injection at DB/Git/worker boundaries, timeout/quota tests; authorized restart when needed. Also run relevant focused checks and `git diff --check` for edits.

**Likely areas:** services/blue/queue.py, recovery.py if justified, central.py.

**Evidence:** pending.

> Checkpoint after B42: review actual evidence, run relevant regression checks, record blockers and obtain owner approval before next slice.

### B43 — Combined candidate assembly
- [ ] **Complete**

**Depends on:** B23,B25,B40. **Reference:** remediation-policy.md.

**Work:** Assemble committed compatible member patches in separate branch under aggregate scope.

**Acceptance:** Explicit member coverage, conflict stops without repair; no altered accepted refs; aggregate limits enforced.

**Verification:** Temporary Git combined/conflict and subset tests. Also run relevant focused checks and `git diff --check` for edits.

**Likely areas:** services/blue/candidate_repository.py, policy.

**Evidence:** pending.

### B44 — Combined verification and acceptance
- [ ] **Complete**

**Depends on:** B43,B19,B21. **Reference:** remediation-policy.md.

**Work:** Re-run mandatory gates for combined exact tree, all covered registered tests, full legitimate behavior and separate approval.

**Acceptance:** No inherited verification/approval; conflicts/partial coverage explicit; combined commit only if eligible.

**Verification:** Offline and separately authorized combined lab tests; report member coverage. Also run relevant focused checks and `git diff --check` for edits.

**Likely areas:** verification/blue_verification.py, workflow integration.

**Evidence:** pending.

> Checkpoint after B44: review actual evidence, run relevant regression checks, record blockers and obtain owner approval before next slice.

### B45 — Owned resource cleanup and reset
- [ ] **Complete**

**Depends on:** B42,B44. **Reference:** security-design.md.

**Work:** Implement runtime reset, candidate discard and safe cleanup with separate persistent store.

**Acceptance:** Ownership/strict child root verified, ambiguous cleanup refused; accepted branches/evidence survive reset.

**Verification:** Fixture filesystem ownership tests; authorized disposable Docker reset/cleanup, verify unrelated resources. Also run relevant focused checks and `git diff --check` for edits.

**Likely areas:** candidate_executor.py, evidence/repository.

**Evidence:** pending.

### B46 — Linked history deletion compatibility
- [ ] **Complete**

**Depends on:** B13,B42. **Reference:** architecture.md; app-flow.md.

**Work:** Qualify active-dependency protection and retained evidence when original Red history deleted.

**Acceptance:** No active dependency deletion, retained Blue provenance readable and original unavailable indicated; no cascade.

**Verification:** Existing deletion regression tests and linked cases; owner approves any Red behavior change first. Also run relevant focused checks and `git diff --check` for edits.

**Likely areas:** Blue evidence/read seam and minimal approved deletion boundary.

**Evidence:** pending.

> Checkpoint after B46: review actual evidence, run relevant regression checks, record blockers and obtain owner approval before next slice.


## Phase 6 — Product completion

### B50 — Professional Blue workspace and setup
- [ ] **Complete**

**Depends on:** B40,B12. **Reference:** ui-design.md; app-flow.md.

**Work:** Refine existing minimal UI, integrated Overview entry, Blue landing, setup/history and true status.

**Acceptance:** Three navigation sections, real persisted summaries and actionable work; no Red redesign; no navigation side effects.

**Verification:** Frontend route/API/state tests, screenshots light/dark, build. Also run relevant focused checks and `git diff --check` for edits.

**Likely areas:** frontend BlueDashboard/SessionSetup, OverviewPanel, shell routes.

**Read-only fixture slice (2026-12-05).** The fixture Overview shows the latest owner-scoped Blue records and links to a read-only setup preview. The preview describes integrated, Red-linked and standalone setup paths and their current availability. Blue session history supports ID search, authorization filtering and recent-first or oldest-first ordering over the latest 25 records. Session detail shows the last read authorization state, mode, target, snapshot and expiry, and displays the preset fixture report below the saved scope. Operational results are N/A. Navigation and refresh use GET requests. The standalone fixture form and existing session and candidate commands still require explicit action. The operational console continues to render the existing Red dashboard and Red Overview.

**Fixture verification.** New route, setup, history and API identity tests reproduced missing behavior before implementation. All 11 frontend checks and the TypeScript/Vite build passed. The isolated Python regression passed 159 checks, including Blue owner-scope and acceptance denials in both fixture modes, local authentication and Red API regression. Ruff lint and `git diff --check` passed. A disposable Chromium Edge fixture console verified persisted authorized, expired and revoked records, both fixture modes, search/filter/order, deep links, back and reload, empty/loading/denied/retry states, keyboard focus and narrow layouts at 320, 390, 768, 1024 and 1440 pixels. Light and dark screenshots were reviewed. Eight axe scans found zero violations. The browser logged only the expected HTTP errors for an unsigned session and an unknown fixture record. Blue navigation issued zero mutation requests, and the before/after store views matched. The owned browser and fixture server were stopped.

**Remaining acceptance.** The owner accepted the B50 fixture slice on 2026-12-05. B50 stays open for B40, real integrated and Red-linked setup, and operational read models and acceptance. Preset fixture results confer zero G1–G12 credit.

**Fixture Overview follow-up (2026-12-07).** The [read-only Red-to-Blue example](#post-g8-roadmap-checkpoint) links one synthetic assessment to its explicitly paired Blue fixture session. The example grants no operational workflow authority.

**Normal-console read-only slice (2026-12-07, owner-authorized on `3f199d4`).** The [Overview](../../dashboard/frontend/src/overview/OverviewPanel.tsx) and sidebar open the [Blue landing page](../../dashboard/frontend/src/blue/RedAssessmentHistory.tsx) in the normal authenticated console. It lists persisted completed and completed-with-limitations Red assessments in separate, paginated groups using the existing Red GET client. It displays coverage limitations and links to the existing Red evidence workspace. Blue continuation is unavailable pending operational prerequisites. Fixture routes and storage remain isolated. This slice grants read access through the existing operator session. B40 remains a prerequisite for full B50. All operational gates and B18/G8's parked status remain in force.

**Verification.** The Overview and sidebar checks first failed on the missing normal-console entry. All 11 frontend checks and the TypeScript/Vite production build passed. The [S01 offline regression selection](#s01--p1-offline-verification-boundary), with B07 tooling and without parent live opt-ins, passed 877 tests with 5 live skips and 16 deselections. Independent Standards review and local Spec review found no blocker. `git diff --check` passed.

**Browser evidence and limits.** Edge exercised the production build through the normal app factory with real authentication, disposable persisted Red records, an inert worker and loopback in a private network namespace with `/run` masked. It verified empty history, both completed states, exclusion of failed/cancelled/running records, pagination, Tab and Enter, the exact Red evidence link, back and reload, unsigned access denial, and retry after an injected HTTP 503. After login the checked path issued only GET requests, contacted no Blue API, and left the persisted SQLite bytes unchanged. Eight axe scans of the Blue page's main landmark across 320, 768, 1024 and 1440 CSS pixels in both themes reported zero violations. At 320 CSS pixels, the shared shell's 320 px body minimum caused page-level horizontal scrolling with classic scrollbars. The new cards fit within the visible width. This offline verification earns zero operational gate credit.

### B51 — Monitoring and investigation workspace
- [ ] **Complete**

**Depends on:** B50,B33,B41. **Reference:** ui-design.md.

**Work:** Build linked monitoring/investigations, grouping filters, coverage, source detail, stage actions and activity.

**Acceptance:** Separate event/alert/finding; meaningful status/reasons and deep links; Manual actions reflect server state.

**Verification:** Browser and frontend state/filter/deep-link tests with persisted records. Also run relevant focused checks and `git diff --check` for edits.

**Likely areas:** frontend MonitoringView/InvestigationWorkspace/SessionWorkspace.

**Read-only fixture slice (2026-12-05).** Session status links to monitoring, investigation groups and session-scoped investigation detail. Monitoring shows persisted lifecycle, selected source progress, CRS coverage and its limits, collection counters, and timestamped sanitized proxy observations. Investigation groups can be filtered by classification and source. Group detail shows severity, confidence and verification separately, lists retained observation IDs and links to the corresponding proxy disclosure when the read model provides one. A proxy association carries no attribution or confirmation. Manual and Autonomous detail states show the server's monitor lifecycle and the reason stage progression is unavailable. A missing monitor has a distinct UI from access failures and a missing group.

**Fixture verification.** New route, read-contract, malformed-response and rendered-state checks failed before their implementations. All 11 frontend checks, the TypeScript/Vite production build, Ruff lint and `git diff --check` passed. The isolated Python regression passed 161 checks including authenticated session/monitoring/coverage/investigation reads, fixture acceptance denials, and Red API regression. An isolated Edge run used persisted records produced by in-memory inert sources. It verified active and stopped monitors, both modes, degraded and missing CRS, no monitor, empty/unclassified/unconfirmed groups, filters, back/reload, linked keyboard disclosures, loading/denied/retry states, and no page overflow at 320, 390, 768, 1024 and 1440 pixels. Twelve light/dark desktop/mobile screenshots were captured, and twelve axe scans found zero violations. The browser recorded the expected login and missing-resource HTTP errors. All evidence navigation and refresh requests were GETs, and stored monitor, coverage and investigation reads matched before and after browser navigation. The owned browser and fixture server stopped after verification.

**Normal-console standalone passive slice (2026-12-07, ready for owner review).** Blue Team → Passive monitoring lists the signed-in owner's retained Store stdout captures. Capture details show the source, bounded window, coverage and counts. Investigation links reopen the same group after reload, with separate classification, severity, confidence and verification and a timestamped observation timeline. Suspicious groups remain unconfirmed and require independent confirmation. Saturated or ambiguous stdout reports degraded coverage with unknown counts. A failed qualified read reports unavailable coverage. Reads use a separate owner-private SQLite store and two authenticated GET routes.

**Host boundary.** The [trusted-host entry point](../../scripts/blue_passive_monitor.py) derives the owner from the configured MARS login. Its `authorize` command requires an explicit approval flag and a password prompt, binds a session label and full runtime ID, and sets a window of at most 60 minutes. `capture` uses the existing B30 qualification checks and reads one bounded stdout snapshot. It rechecks expiry and boot identity, and `revoke` closes an unused grant. The collector applies B31 normalization and deduplication and B33 grouping before persisting the sanitized report and its SHA-256 digest. The store caps grants and reports at 32 total and requires separate retention work before a full store can admit new grants. Reopening the console does not initialize the Blue store or contact the source.

**Offline verification.** All 14 focused Python cases passed, covering scope denial before collection, expiry during collection, duplicate capture, redaction, degraded and unavailable coverage, report integrity, ownership, fixture isolation and read-only persistence. The [S01 offline regression](#s01--p1-offline-verification-boundary) passed 891 tests with 5 live opt-in skips and 16 deselections. All 11 frontend checks, the TypeScript/Vite production build, Ruff lint, and `git diff --check` passed. An isolated Edge run used inert stdout and disposable SQLite through the normal app and real login. At 1440 px and 390 px it verified capture navigation, group reload, missing records, unknown counts for degraded coverage and eight GETs with identical database bytes before and after navigation. Three axe scans of the main landmark reported zero violations. A full-shell scan also identified existing light-theme sidebar subtitle contrast outside this slice. Standards review found self-asserted owner identity in the initial host command. The final command uses the configured login and the offline test rejects an incorrect password.

**Owner-authorized disposable passive acceptance (2026-12-08).** Passed once on MARS `8500971` and Docker Engine 29.7.2. The Linux AMD64 B07 image `sha256:b16d5ddf5a175e348fc7f8d63daa9f0d42e83d80235c6bd176d0f27ac70a5424` and its layer list matched the cached qualification manifest. The 15 mounted Store files matched pinned revision `5d9c5d46f2e72070bdaf0f3ec716d0135fd2895f` (source manifest SHA-256 `70463ded450131843957ad4485966b6e076fcf7ee79be59ce3fb58e2bb5f5218`). Docker inspection and in-container checks confirmed the intended command, session label, network mode `none`, only the Store's private loopback listener, no published ports or Docker socket, UID/GID 10001, seccomp, no-new-privileges, dropped capabilities, read-only root and source, bounded tmpfs, and the qualified CPU, memory and PID limits.

**Traffic and retention evidence.** Session `ef9c896b-2edc-4fec-8cd2-27ddf136f654` ran exactly three Store requests over in-container loopback. The pre-grant search for `Notebook`, in-window health read, and in-window document read each returned HTTP 200 with the expected body. The configured disposable operator authorized a five-minute grant through the existing host command and captured once. The report status was `captured` for the observed interval 03:04:47.141503–03:04:48.675321 UTC. It retained three application observations, one for health and two for documents, with zero malformed records, drops, duplicates or coverage gaps. Both groups showed `No signal` and `Not applicable` verification. The pre-grant search and the raw synthetic document request identifier were absent from the retained report.

**Console and cleanup evidence.** Real Edge and two successive normal console processes ran in a loopback-only namespace with the Docker socket masked, fresh disposable state, and an idle Red worker. After removing the Store, the owner signed in and reopened and reloaded the document investigation. Its group ID `176c956d-c2c0-5b8e-b2fd-90acc86afc1b` and both timeline timestamps matched before and after removal. Anonymous detail access returned HTTP 401 in both console instances. All seven monitored Blue requests were GETs, and the Blue SQLite bytes were identical across both read sessions (SHA-256 `8ce6c3251a27c314faf2543e818b047115fd1fc5b42103070604d96b3ea3366f`). The run removed its owned container and disposable state. Docker container, image, network and volume inventories matched before and after. Sanitized result transcript SHA-256 `455e1377c7facb6cdf8c96f1347a600ea164c7b57a1ac8d9a2b6b6f80cf9a091`.

**Remaining acceptance.** The owner accepted the B51 fixture slice on 2026-12-05. Fixture group timelines are limited to retained proxy observations. The 2026-12-08 run establishes the standalone one-shot Store stdout and retained-read path for the exercised benign traffic. B35, B40, B41 and full operational B51 acceptance remain open. B18/G8 remains parked. The test earned zero G1–G12 credit, and all gates remain required.

**Normal-console investigation inspector (2026-12-08, implemented for owner review).** The [capture view](../../dashboard/frontend/src/blue/RetainedMonitoring.tsx) filters investigation groups by All or Suspicious and offers keyboard-expandable event type and HTTP status in the timeline. The [retained projection](../../services/blue/retained_monitoring.py) stores those two normalized values when available. Older captures retain their digests, timestamps and existing links and show that observation details are unavailable. The read path uses the existing owner-scoped GETs. Suspicious groups remain unconfirmed and degraded coverage retains unknown counts. Full B51 stays open.

**Inspector verification.** The [retained API regression](../../tests/test_retained_monitoring.py) and [frontend contract check](../../dashboard/frontend/check-blue.cjs) first failed on missing normalized details and on accepting invalid field values, respectively. The isolated passive monitoring, fixture session, local authentication and wrapper regression passed 102 Python tests. All 11 frontend checks, the TypeScript/Vite production build, focused Ruff lint and formatting, and `git diff --check` passed. Independent Sol High Standards review identified the filter's live region being mounted too late for reliable announcement. It now stays mounted across selection changes. The independent Specification review found no blocker.

**Browser evidence.** Isolated headless Chromium exercised the production build through the normal app factory with real sign-in, inert Store stdout, disposable SQLite and an idle Red worker. Keyboard checks covered the filter, the investigation link and the timeline disclosure. The run also checked that filtering to an empty result updated the existing live region. Group reload, old reports, foreign-owner denial and unavailable counts for degraded coverage passed. All nine Blue requests were GETs and the capture database was byte-identical before and after the run. Sixteen axe scans of the capture and investigation main landmarks across both themes and 320, 768, 1024 and 1440 CSS pixels reported zero violations. This run used no live source and earns zero G1–G12 credit.

**One-way investigation dismissal (2026-12-08, implemented for owner review).** An authenticated capture owner can dismiss an eligible suspicious, unconfirmed investigation with **Expected activity** or **Insufficient evidence**. The normal console validates Origin, operator-bound CSRF, ownership and eligibility. The first authorized write adds the dismissal table to the existing Blue database as needed. A single decision records the operator, reason, time and capture digest against the capture and group. An exact retry returns the original decision and a different reason conflicts. The original capture, classification, and verification remain intact. Review GETs open SQLite read-only. Full B51 remains open.

**Dismissal verification.** The API and frontend contract tests first failed on the missing dismissal interface. The isolated defensive regression passed 103 Python tests, including denial for missing authentication, invalid Origin or CSRF, foreign ownership with a valid token, ineligible groups and invalid reasons. Tests also checked persistence through app recreation, idempotent retry, conflicting reasons, preserved evidence and digest, and byte-identical browsing. All 11 frontend checks, the TypeScript/Vite build, focused Ruff and `git diff --check` passed. The independent Sol High authorization and persistence review found no blocker and prompted the valid-token foreign-owner write regression.

**Dismissal browser evidence.** Headless Chromium ran the production build in a private loopback namespace with inert Store observations and disposable SQLite. An authenticated operator selected a reason and submitted with the keyboard. Reload retained the dismissal beside **Unconfirmed**. The browser issued one Blue POST, the database contained one decision, and all original capture reports and digests matched. This run used no live source.

#### Collection lifecycle limitations

- The 32-row admission cap counts all grants and reports, including unused and revoked grants. A full store denies new grants. Retention and reclamation require a separate owner decision.
- Capture acquisition holds a SQLite write transaction across qualified Docker identity and stdout reads. Slow source reads can delay competing writes. A collection change must preserve expiry and revocation checks and the one-shot report contract. [Capture implementation](../../services/blue/retained_monitoring.py) · [Transaction boundary](code-structure.md#dependencies-and-ownership-rules)

### B52 — Technical candidate and evidence review
- [ ] **Complete**

**Depends on:** B51,B19. **Reference:** ui-design.md.

**Work:** Refine read-only file list, diff, source refs, report and sanitized evidence inspector.

**Acceptance:** Exact candidate identity visible; unified diff and optional wide split; failed/inconclusive gates explicit; malicious content safely rendered.

**Verification:** Diff/evidence rendering and accessibility tests, real report views. Also run relevant focused checks and `git diff --check` for edits.

**Likely areas:** frontend PatchReview/VerificationReport, shared Blue components.

**Read-only fixture slice (2026-12-05).** Candidate review is linked from the fixture session and its evidence views. It shows changed files and line counts, a unified patch with file links and readable additions and removals, and the exact candidate, baseline, and generated artifact identifiers. Gate outcomes retain each gate's name, status and nonpass reason, with functional checks in a disclosure. Risk uses the existing policy explanation. The fixture case shows retained attempts with patch digests and timestamps, the attempt budget, rejection reason, and the server's unresolved reason and guidance. After the existing explicit rejection action, the UI rereads the report and preserves the displayed rejection if the attempt history refresh fails.

**Fixture verification.** New read-contract and rendering checks failed before implementation. All 11 frontend checks, the TypeScript/Vite build, 161 isolated Python checks, Ruff lint and `git diff --check` passed. Isolated Edge browser verification used one unrejected fixture and one rejection persisted through the fixture store. It verified exact equality between the displayed diff text and the fixture artifact, changed-file links, keyboard disclosures, all 12 gates and eight functional checks, and retained unresolved history across reload. Controlled browser responses exercised failed and inconclusive gates, markup rendered as text, and refresh failure and recovery after a simulated rejection. The browser issued only GET requests for Blue data, and fixture store reviews matched before and after navigation. No whole-page overflow occurred at 320, 390, 768, 1024, 1200 or 1440 pixels. Eight desktop/mobile screenshots cover both themes. Five axe scans found zero violations, and console errors were limited to expected login and missing-resource responses. The owned browser and fixture server were stopped.

**Remaining acceptance.** B52 stays open for operational B19/B51 acceptance. The fixture supplies a unified diff and source identifiers. Operational baseline/candidate outcomes, timings and protected evidence are unavailable. Preset gate outcomes provide zero G1–G12 credit.

**Owner-authorized offline preview exception (2026-12-08).** Bring forward the source-only review surface in the authenticated normal console while B18/G8 stays parked. A [trusted host command](../../scripts/blue_offline_preview.py) requires explicit approval and MARS sign-in before generating and publishing a single owner-private bundle. It checks three pinned inert examples in a bounded, isolated Linux worker. SQLite reuses the route and input matcher and value binding. HTML and path containment reuse their offline preview functions, with a private read-only fixture tree for B25. The worker imports the provisioned B07 tools through the local `PYTHONPATH` and receives a restricted environment. From the repository root with that qualified tool path set, run `.venv/bin/python -B -m scripts.blue_offline_preview --confirm-owner-approval`.

**Read model.** Blue Team → Offline preview displays the source digest, location, strategy, rationale and unified diff through [authenticated GETs](../../dashboard/api/blue_offline_preview.py). Unsupported shapes report manual review. The [store](../../services/blue/offline_previews.py) checks the bundle digest, pinned case identities and owner. Publishing atomically replaces the one retained bundle for the local profile, so old bundle links can become unavailable. The UI renders diffs as text and labels them as offline qualification with zero candidate-gate credit. B52 retains its original operational dependencies, and candidate admission, protected confirmation and G1–G12 retain their existing requirements.

**Verification.** The API and route tests first failed on the missing preview. The isolated regression passed 138 tests with three existing SQL behavioral checks deselected. The final five-case preview rerun included host authorization denials before the worker starts, stale source, checksum and fixed-identity failures, foreign-owner denial and byte-identical reads. All 11 frontend checks, the TypeScript/Vite build, Ruff and `git diff --check` passed. The independent Sol Medium review prompted pinned source identity revalidation and directory-relative atomic publication. An isolated Chromium run used the real generated bundle and normal console authentication. It verified keyboard disclosure, the bundle link, exact matching of all three diffs after reload, three GETs with byte-identical storage, and four axe scans of the main landmark across both themes at 390 and 1440 CSS pixels with zero violations.

**B50–B52 fixture audit corrections (2026-12-05).** Session and evidence refresh keep the last successful view and its filters. Retryable failures label the view as stale, access denials discard it, and fixture mutations require current scope status. Monitoring filters retained proxy observations by inclusive UTC dates without changing source counters. Candidate patch, gate outcomes, and review controls follow that order in the narrow layout and keyboard sequence. These corrections satisfy the audited fixture requirements in [UI design](ui-design.md#mobile-and-accessibility) and its [state matrix](ui-design.md#state-matrix). Operational acceptance remains open. Remaining visual polish belongs to B55.

**Correction verification.** All 11 frontend checks, the TypeScript/Vite production build, 94 focused offline Python tests including Red read API and fixture denials, and `git diff --check` passed. An isolated Edge run against persisted inert fixture records verified filter retention, transient refresh failure and retry, clearing on access denial, refreshed revocation, inclusive date filtering across UTC midnight, and verification before rejection at narrow widths. Checks covered 320, 390, 768, 1024, and 1440 px, with five axe scans across light and dark themes reporting zero violations. Browser Blue requests were GET-only, no Red endpoint was called, and the observed monitoring, coverage, and investigation records matched before and after.

> Checkpoint after B52: review actual evidence, run relevant regression checks, record blockers and obtain owner approval before next slice.

### B53 — Approval queue and high-risk review
- [ ] **Complete**

**Depends on:** B52,B21,B44. **Reference:** ui-design.md; remediation-policy.md.

**Work:** Build filtered candidate-specific review queue and action feedback.

**Acceptance:** No bulk bypass; high justification; stale commands and denied gates explained; accepted/committed distinct.

**Verification:** Frontend/API integration and keyboard dialog tests, stale/rejected cases. Also run relevant focused checks and `git diff --check` for edits.

**Likely areas:** frontend ApprovalQueue/PatchReview.

**Evidence:** pending.

### B54 — Results and meaningful measurements UI
- [ ] **Complete**

**Depends on:** B53,B44. **Reference:** ui-design.md; evaluation.md.

**Work:** Expose actual stage timings/counts, outcome funnel, combined coverage, resource status and session results.

**Acceptance:** Real stored data only; missing metrics N/A; coverage/conflicts distinct; no overall invented security score.

**Verification:** Fixture and persisted-result tests, zero-denominator and missing measurements. Also run relevant focused checks and `git diff --check` for edits.

**Likely areas:** frontend result view, read model.

**Fixture slice verified (2026-12-05).** The owner authorized B54 under the fixture-backed demo sequence. The session Results route reuses the authenticated session, monitoring, coverage, investigation and verification reads. It shows retained observation counts, unconfirmed groups, attempts, rejection and unresolved reasons alongside the labelled preset gate outcomes. Fixture passes grant zero operational gate credit. Unavailable timings, resource metrics, operational funnel counts, Red coverage, combined coverage and combined conflicts display N/A. Retained zeros remain visible and an empty denominator shows N/A with the group count.

**Verification.** The route, fixture rendering and completed-proxy zero-count checks failed before their implementations. All 11 frontend checks, the TypeScript/Vite build and 115 focused offline Python checks passed. Isolated Edge verification matched the UI to persisted inert records, checked both modes, deep links, back, reload, keyboard navigation, missing telemetry, and recovery and denial using simulated read failures. Five axe scans returned zero violations. Widths from 320 to 1440 px had no page overflow. Screenshots cover desktop and mobile in both themes and missing telemetry. Blue browser requests were GET-only, and the observed fixture records matched before and after.

**Regression and review.** The separate Red read API and route shell run passed 29 checks. The isolated broader regression passed 781 tests, with five live opt-in skips and 12 replay, candidate-behavior or Compose cases deselected. Standards and specification review found no remaining fixture-scope blocker after correcting the proxy zero-count case. `git diff --check` passed.

**Broader regression selection.** With the existing B07 tooling and isolated wrapper, pytest collected 798 cases and selected 786. The 12 deselections were:

- Five executor and replay cases from `test_registered_tests_produce_deterministic_evidence` (three cases), `test_executor_request_ids_correlate_with_application_logs`, and `test_admitted_operation_returns_actual_scoped_receipt`.
- Three candidate-behavior cases from `test_offline_sqlalchemy_regression_is_bound_to_the_draft`, `test_sqlite_binding_preserves_cursor_and_matches_legitimate_values`, and `test_sqlalchemy_binding_preserves_mapping_and_split_query_comments`.
- Four cases that invoke Compose from `test_default_compose_unchanged_and_no_zap_without_profile`, `test_zap_only_shares_private_target_network_and_no_host_egress`, `test_compose_overlay_preserves_base_lab_security_properties`, and `test_no_docker_socket_or_host_bind_mounts_even_in_overlay`.

**Remaining acceptance.** The owner accepted the B54 fixture slice on 2026-12-05. Full B54 stays open pending B53 and B44 and operational results from actual runs. Reproducible experiment exports remain under B71.

### B55 — Responsive and accessibility polish
- [ ] **Complete**

**Depends on:** B50,B51,B52,B53,B54. **Reference:** ui-design.md.

**Work:** Validate desktop-first adaptation, both themes, keyboard and complete states.

**Acceptance:** Representative widths, no clipped controls or page overflow; keyboard/focus/axe checks; no security shortcut on mobile; Red regression.

**Verification:** Frontend tests/build, actual browser screenshot/keyboard/axe report; manual contrast/zoom. Also run relevant focused checks and `git diff --check` for edits.

**Likely areas:** Blue CSS/components only; shared changes require regression.

**Fixture slice verified (2026-12-05).** The owner authorized B55 under the fixture-backed demo sequence. History rows reflow with mode, authorization and expiry visible on narrow screens. Standalone setup and expired or revoked scope recovery link to the existing explicit confirmation. Review links identify the current section, and patch, gate, attempt and changed-file anchors receive focus after navigation or reload. Scope and report freshness explain disabled decisions. Rejection errors are associated with the reason field, and explicit fixture rejection and revocation return focus to their feedback. The changes use existing MARS tokens and controls.

**Verification.** The history and patch-focus checks failed before their fixes. An isolated browser regression also reproduced lost focus on a nested review link after reload. All 11 frontend checks, the TypeScript/Vite production build, 144 focused offline Python checks including Red reads and fixture denials, and `git diff --check` passed. The combined B54–B55 pre-commit run repeated the B54 selection with 781 passes, five live opt-in skips and the same 12 deselections. Standards and specification review found no remaining fixture-scope blocker.

**Browser evidence.** Isolated Edge used persisted inert fixture records and checked history, candidate review, monitoring, investigations and results in both themes across ten widths from 320 to 1920 px, including the shell breakpoint and 200%/400% equivalent reflow widths. No whole-page overflow or clipped controls were observed. Browser magnification was exercised at 200%, and measured history, diff and gate text contrast ranged from 5.01:1 to 15.61:1. Twenty axe scans returned zero violations. Keyboard checks covered drawer focus trapping and Escape, explicit scope confirmation, deep links and reload, stale/retry feedback, owner denial, and persisted fixture rejection and revocation. The only Blue writes from the browser were the two explicit commands on one disposable test session. Other observed fixture records matched before and after. Desktop and mobile screenshots were captured in both themes.

**Remaining acceptance.** Full B55 stays open for operational paths that depend on B53 and B54. Fixture browser evidence grants zero operational authority.

> Checkpoint after B55: review actual evidence, run relevant regression checks, record blockers and obtain owner approval before next slice.


## Phase 7 — Security and reliability

### B60 — Security denial suite
- [ ] **Complete**

**Depends on:** B42,B45,B46. **Reference:** threat-model.md; security-design.md.

**Work:** Test mandatory abuse cases and enforcement at highest relevant seams.

**Acceptance:** All T01–T22 mapped to tested denial or documented residual risk; no unauthorized side effects/gate bypass.

**Verification:** Offline adversarial fixtures and separately approved lab isolation/egress checks; report exact results. Also run relevant focused checks and `git diff --check` for edits.

**Likely areas:** tests/blue security/negative tests.

**Fixture scope (2026-12-05).** The owner authorized B60 under the fixture-backed demo sequence. The [fixture API](../../dashboard/api/blue_operator.py) rejects duplicate JSON members, including nested scope fields, before command validation. The [API denial tests](../../tests/test_blue_fixture_sessions.py) check Manual and Autonomous sessions, forged passing reports, unauthorized actors, cross-origin commands, invalid CSRF, oversized bodies and scope expansion. Denied commands leave the disposable fixture database byte-for-byte unchanged. Fixture results grant zero credit toward [G1–G12](remediation-policy.md#mandatory-gates).

| Threat | Offline evidence | Remaining operational evidence or residual risk |
|---|---|---|
| T01 | [Snapshot export and candidate tree tests](../../tests/test_blue_source_snapshot.py) check the target-only copy and reject unsafe or changed source. [Candidate repository tests](../../tests/test_blue_candidate_repository.py) preserve original and baseline refs. | Denial of writes from the candidate process to the MARS checkout and Git metadata remains unverified. |
| T02 | [Static isolation checks](../../tests/test_docker_isolation_config.py) check loopback publishing, missing daemon mounts and runtime hardening. | Actual candidate daemon and host reachability and privileges require an isolated lab check. |
| T03 | [Candidate repository tests](../../tests/test_blue_candidate_repository.py) deny aliases to protected verifier files and changed generated-test bytes. | Prove the candidate cannot modify protected tests and the operational verifier enforces G3 and G12. |
| T04 | [Report tests](../../tests/test_blue_verification.py) reject fabricated pass signals, duplicate evidence and mismatched identities. The API rejects a forged eligible report in both modes. | An independent protected report for the exact actual candidate remains required. |
| T05 | [API denial tests](../../tests/test_blue_fixture_sessions.py) reject approval, acceptance, auto-acceptance and commit in both fixture modes. | Operational Git commit admission and exact approval/ref binding remain unverified. |
| T06 | [Fixture review tests](../../tests/test_blue_fixture_sessions.py) deny stale revisions or digests and conflicting rejection replays. An identical rejection is idempotent. | Operational approval binding to actor, policy, report, snapshot and expiry remains unverified. |
| T07 | [Candidate repository tests](../../tests/test_blue_candidate_repository.py) reject unsafe names, links and unsafe trees in disposable directories. | Path and link defenses still need evidence at the actual candidate runtime boundary. |
| T08 | [Monitoring tests](../../tests/test_blue_fixture_monitoring.py) count duplicates and malformed records, discard forged labels and keep alerts unconfirmed. | Genuine source attribution and independent confirmation remain required. |
| T09 | [Fixture console tests](../../tests/test_blue_fixture_sessions.py) keep Blue and Red API registration separate and check that fixture startup never initializes the Red runtime. | Demonstrate actual candidate project, network and reset separation from the original Red lab. |
| T10 | [Frontend checks](../../dashboard/frontend/check-blue.cjs) escape diff and guidance markup. A disposable Edge run checks persisted rejection markup in the rendered review. | Exercise operational evidence and export renderers when available. |
| T11 | [API](../../tests/test_blue_fixture_sessions.py) and [monitoring](../../tests/test_blue_fixture_monitoring.py) tests deny oversized commands and bound ingested records. [Report tests](../../tests/test_blue_verification.py) treat timeout as a non-pass. | Runtime flood, hung tools and qualified resource limits remain open. |
| T12 | [Offline build-input tests](../../tests/test_isolated_build_inputs.py) reject altered dependency inputs and extra Docker copy instructions. [Fixture queue tests](../../tests/test_blue_fixture_queue.py) reject executable fields. | Prove the operational runner cannot execute unqualified dependency scripts, rules or hooks. |
| T13 | [Candidate repository tests](../../tests/test_blue_candidate_repository.py) reject foreign repository adoption and check temporary export cleanup. | B45 requires ownership and preservation checks for actual reset and cleanup. |
| T14 | [Analysis tests](../../tests/test_blue_code_analysis.py) use authorized source and show that ground truth, checkout content and source comments cannot supply locations. | Verify protected evaluation data is inaccessible in the operational runtime. |
| T15 | [Monitoring](../../tests/test_blue_fixture_monitoring.py) and [handoff](../../tests/test_blue_fixture_handoffs.py) tests check that raw secret sentinels do not reach retained records or projections. | Operational export and retention controls remain open. |
| T16 | Deferred. The fixture API has no Git commit path. | Verify durable commit intent and exact reconciliation around a crash through B23, B42 and the B61 fault suite. |
| T17 | [API tests](../../tests/test_blue_fixture_sessions.py) cover login, Origin, CSRF, ownership and ambiguous JSON confirmation or target scope. | Apply equivalent denial checks to future operational commands. |
| T18 | [Confirmation](../../tests/test_blue_confirmation.py), [snapshot](../../tests/test_blue_source_snapshot.py) and [report](../../tests/test_blue_verification.py) tests deny stale or mismatched source and runtime provenance. | Obtain genuine independent baseline and candidate observations. |
| T19 | [Handoff tests](../../tests/test_blue_fixture_handoffs.py) fail closed on retained manifest corruption and conflicting replacement. | Verify protected audit integrity and linked history deletion under B46. A trusted-store compromise can replace both content and its digest. |
| T20 | [Queue tests](../../tests/test_blue_fixture_queue.py) deny re-admission of cancelled work and recheck revoked or expired scope. [API tests](../../tests/test_blue_fixture_sessions.py) deny scope checks and fixture rejection after revocation or expiry. | B42 must verify revocation, cancellation and resumption at operational effect boundaries. |
| T21 | Deferred. The fixture suite exercises no candidate network. | Separately approved lab checks must cover egress, DNS, redirects and trusted destination pinning. |
| T22 | [Report tests](../../tests/test_blue_verification.py) give generated output no verdict authority and require eight distinct passing functional observations. | Actual candidate runtime reset and protected independent G8–G9 evidence remain open. |

**Verification.** Before the fix, both ambiguous authorization cases returned `201` and created a fixture session. After the fix, both returned `422`, preserved the store and accepted the subsequent valid request. The [isolated wrapper](qualification/run_isolated.py) passed 165 focused Python checks, including Red API security and reads. The broader offline run used the B07 LibCST tooling in a separate network namespace with `/run` masked. It passed 785 tests with five live opt-in skips and the same 12 deselections listed under B54 (eight replay or candidate-behavior cases and four Compose invocations). All 11 frontend checks, the TypeScript/Vite build, Ruff lint and formatting for the changed Python files, and `git diff --check` passed.

**Browser evidence.** In an isolated Edge profile and loopback-only fixture server, benign markup from a persisted rejection rendered as literal text and created no HTML element after login and at 390 px after reload. The initial mobile axe scan flagged contrast while the page was settling. Both settled scans returned zero violations after fonts and animations finished. All four Blue requests were GETs and the fixture database remained byte-for-byte identical. The standards review found no fixture-scope blocker. The specification review tightened the claims for runtime isolation and revocation coverage.

**Remaining acceptance.** Full B60 remains open pending B42, B45 and B46, separately authorized lab isolation and egress evidence, and the operational controls in the table. B18, G8 and B19 remain open. The fixture suite preserves the mandatory acceptance gates. Work stopped at B60.

### B61 — Recovery and reliability fault suite
- [ ] **Complete**

**Depends on:** B42,B45. **Reference:** evaluation.md; architecture.md.

**Work:** Exercise crash, duplicate, missing tools/logs, cancellation, budgets and recovery.

**Acceptance:** Expected safe state and attributable evidence for each frozen failure; no hidden retry or loss.

**Verification:** Deterministic fault injection, separately approved real restart tests. Also run relevant focused checks and `git diff --check` for edits.

**Likely areas:** tests/blue reliability/integration.

**Fixture scope (2026-12-05).** The owner authorized B61 under the fixture-backed demo sequence. The [fixture queue](../../services/blue/queue.py) persists an elapsed lease as expired when an authorized owner operation observes it, including a lookup, duplicate admission, completion or cancellation. An observed expiry survives store reopen and a subsequent clock rollback. The queue remains a fixture service without an HTTP route. Fixture evidence grants zero operational gate credit under [G1–G12](remediation-policy.md#mandatory-gates).

| Fault | Fixture evidence |
|---|---|
| Interrupted completion and lost acknowledgement | A [SQLite write fault](../../tests/test_blue_fixture_queue.py) rolls back the completion and preserves the exact active lease and slot. A committed completion survives reopen when its response is discarded. Duplicate admission returns that result, and stale completion and redelivery are denied. |
| Lease expiry, duplicate work, cancellation and quota | [Queue tests](../../tests/test_blue_fixture_queue.py) cover elapsed lease retirement, foreign-owner denial with an unchanged store, single-slot release, concurrent duplicate admission, queued and leased cancellation, revocation and the existing three-job budget. Cancelled jobs still count against the budget. |
| Missing or malformed logs | [Monitoring tests](../../tests/test_blue_fixture_monitoring.py) inject a source outage and preserve the last cursor and observations across reopen. An explicit poll with the retained anchor resumes without duplication. Existing cases cover missing anchors, malformed records, absent proxy coverage and cancellation or revocation of monitoring. |
| Missing tool, missing inputs and timeout | An [injected LibCST import failure](../../tests/test_blue_patch_generation.py) returns `qualified_libcst_unavailable` before candidate staging in the qualified tooling environment. [Handoff tests](../../tests/test_blue_fixture_handoffs.py) cover unavailable or conflicting source evidence. [Report tests](../../tests/test_blue_verification.py) preserve timeout and missing-evidence outcomes and deny forged or mismatched observations. |

**Focused verification and review.** The first expiry regression failed on stale lease state. All four clock-rollback cases then failed before expiry was made durable. The final focused run passed 184 tests, including Red API security and reads. Ruff lint and formatting, all 11 frontend checks and the TypeScript/Vite build passed. Sol High specification and security review found no remaining fixture-scope blocker after the durability and missing-tool test refinements. The standards review confirmed reuse of the existing fixture transaction and no schema migration.

**Broader verification.** The [isolated wrapper](qualification/run_isolated.py) ran with the B07 LibCST tooling in a separate network namespace with `/run` masked. The final regression passed 792 tests with five live opt-in skips and the same 12 deselections listed under B54, covering eight replay or candidate-behavior cases and four Compose invocations. `git diff --check` passed.

The owner accepted the B61 fixture slice on 2026-12-05.

**Remaining acceptance.** B61 stays open pending B42 and B45, separately approved real restart and Git crash-window reconciliation, and operational evidence for approval waiting, resource limits, owned cleanup, combined conflicts and the remaining frozen fault cases. Lease rollback resistance here starts when expiry is observed while the scope is valid. Clock rollback across authorization expiry remains open. B18, G8 and B19 remain open. B62 stays deferred.

> Checkpoint after B61: review actual evidence, run relevant regression checks, record blockers and obtain owner approval before next slice.

### B62 — Full isolated workflow live acceptance
- [ ] **Complete**

**Depends on:** B60,B61,B44,B35. **Reference:** evaluation.md.

**Work:** Run all three authorized registered categories and three journeys in qualified lab.

**Acceptance:** Baseline/candidate identities, replay and functional evidence, actual committed fixes, combined result and reset verified; no external access.

**Verification:** Explicit opt-in live tests with task-specific authorization; capture receipts and checks. Also run relevant focused checks and `git diff --check` for edits.

**Likely areas:** tests/blue integration, acceptance report.

**Evidence:** pending.

### B63 — Application regression and UI acceptance
- [ ] **Complete**

**Depends on:** B55,B62. **Reference:** evaluation.md.

**Work:** Run existing offline Red/frontend tests and full new product acceptance including real persisted states.

**Acceptance:** All required tests pass or blocker recorded; separately approved Red live compatibility; UI both themes/mobile/a11y/deep links; no unapproved Red changes.

**Verification:** Plan commands, browser acceptance, opt-in Red live flags only if authorized. Also run relevant focused checks and `git diff --check` for edits.

**Likely areas:** test reports, no unrelated fixes.

**Fixture scope (2026-12-05).** The owner authorized B63 under the fixture-backed demo sequence. This slice records product acceptance evidence against the existing Blue fixture console and Red frontend fixtures. The production frontend and backend code were outside this acceptance-only change.

**Blue browser evidence.** Edge 146 ran the production build against authenticated, persisted Manual and Autonomous fixture sessions in a disposable SQLite store. Each browser run used an owned loopback server and disposable profile in a private network namespace with `/run` masked. At ten widths from 320 to 1920 CSS pixels, history, candidate review, monitoring, investigations and results had no whole-page overflow or clipped tested controls. Twenty-one axe scans across the main matrix and the proxy detail found zero violations. Representative light and dark desktop and mobile captures were inspected. The history layout also supported 2× visual viewport magnification.

**Blue state and isolation evidence.** Browser checks passed the keyboard confirmation gate for session authorization, drawer focus trapping and return, candidate review anchors and reload, persisted rejection and revocation, owner denial, empty monitoring, and investigation-detail reload plus keyboard opening of the linked proxy observation. An injected read failure retained and labelled stale status, blocked review and allowed an explicit refresh. An injected HTTP 422 on rejection submission kept the reason editable. Reload displayed monitoring cancellation stored by the fixture service. Advancing the fixture clock displayed scope expiry. Operational metrics displayed N/A. The first expiry probe used an already-rejected candidate whose report rendered the retained decision. The corrected probe used an unrejected fixture and passed. After login, the only browser writes were the explicit fixture rejection and revocation. The targeted read-only trajectories preserved the store byte-for-byte. Blue fixtures confer zero [G1–G12](remediation-policy.md#mandatory-gates) credit.

**Red browser evidence.** The existing [write-blocking QA surface](../../dashboard/frontend/verification-ui.tsx) exercised synthetic Red dashboard, setup, Manual and Autonomous workspace, empty, error and loading states at 390 and 1440 CSS pixels in both themes. All 28 axe scans reported zero violations. A keyboard check opened and dismissed the evidence dialog and restored focus. Browser network capture recorded zero API requests.

**Red visual finding.** In the synthetic assessment history at 1440 CSS pixels, the long target identifier overlapped the adjacent Mode text by about 50 pixels in both themes. Automated accessibility checks did not detect the overlap. [Backlog item R10](../post-blue-improvements.md) tracks the defect for the application-wide UI/UX improvement phase.

**Offline verification and review.** Three disjoint test selections through the [isolated wrapper](qualification/run_isolated.py) passed 792 tests, including Red application regressions and Blue fixture denials. Five live opt-ins were skipped. The 12 replay, candidate-behavior and Compose cases listed under B54 were excluded before dividing the selection. The runs used the B07 LibCST tooling, private network namespaces and masked `/run`. All 11 frontend checks, the TypeScript/Vite production build and `git diff --check` passed. Sol High specification and security review checked the browser evidence and fixture isolation.

**Remaining acceptance.** Full B63 remains open pending full B55, B62, separately authorized Red live compatibility, and browser acceptance of the operational workflows and states once available. The synthetic Red history overlap remains open. B62 stays deferred and this slice grants no operational execution authority.

**Fixture browser follow-up (2026-12-07).** See the [Overview navigation evidence](#post-g8-roadmap-checkpoint) for the authenticated paired route and its unavailable states.

> Checkpoint after B63: review actual evidence, run relevant regression checks, record blockers and obtain owner approval before next slice.

## December 8 implementation checkpoint

| Evidence class | Implemented scope and remaining acceptance |
|---|---|
| Normal-console passive review | The [B51 record](#b51--monitoring-and-investigation-workspace) includes one authorized benign Store stdout capture with retained readback. The console supports observation inspection and eligible unconfirmed-investigation dismissal. Collection is a bounded host-side one-shot. CRS visibility applies to traffic through the qualified detection-only proxy. Full B51 and standalone confirmation under B35 remain open. |
| Normal-console historical review | The [B34 import exception](#b34--eligible-red-to-blue-continuation) retains one eligible historical finding with provenance and coverage. The [B26 referral exception](#b26--bounded-alternatives-and-unresolved-cases) records an unresolved manual review disposition. Source confirmation stays pending. Both operations are limited to data and review. Full B26 and B34 remain open. |
| Offline source review | [B24/B25](#b24--second-remediation-family) qualify narrow source patterns. The [B52 preview](#b52--technical-candidate-and-evidence-review) exposes three pinned inert examples in the normal console. Applicability to actual cases, operational candidate verification and full B24/B25/B52 acceptance remain open. |
| Offline Red recovery | [S03](#s03--p1-red-restart-and-durable-evidence) has a committed terminal reconciliation slice for one known abandoned and quiescent lease. The latest recorded isolated regression passed **969 tests**, with **5 live skips** and **16 deselections**. Production proof of abandonment and external quiescence, durable verification inputs, startup integration and operational restart evidence still gate S03. |
| Fixture walkthrough | The segregated [B63 fixture console](#b63--application-regression-and-ui-acceptance) and its paired Overview path cover the interim walkthrough. Fixture results and source previews confer zero candidate gate credit. Full B63 is open and B62 is deferred. |

Owner review should prioritize the [independent mandatory work](plan.md#completion-roadmap), starting with the remaining S03 boundary. Keep the current fixture path as the interim walkthrough. Full Blue acceptance depends on explicit B18/G8 reopening and the existing task and release criteria.

## Post-B63 audit checkpoint

The owner accepted the consolidated read-only audit as a planning checkpoint on 2026-12-06. The audit inspected `feat/blue-team` at `fe89cbe`, using `5d9c5d4` for the Blue comparison and `development` for the wider comparison. Independent Standards and Spec reviewers used GPT-6.2 Sol High. Diff hygiene, shell syntax, all 104 decision IDs and the three recorded B07 metadata digests were checked directly. Application, browser and Docker results below are recorded evidence.

| Area | Audit disposition and evidence |
|---|---|
| Red | The normal launcher serves Red with durable queue and evidence records. The [historical Red report](../../docs/RED_TEAM_ACCEPTANCE_REPORT.md) records measured Docker activity for an earlier checkout. Current runtime regression evidence uses a [substituted command runner](../../tests/test_red_runtime.py). B63 Red browser evidence uses synthetic data and records zero API requests. Fresh Red live compatibility and normal-startup recovery remain open. |
| Blue qualification | [B07](qualification-results.md#final-signoff) covers benign verifier feasibility and provisioning. [B14](#b14--immutable-snapshot-and-isolated-workspace) and [B18](#b18--evidence-derived-generated-security-test) include bounded disposable Docker evidence for provenance and benign isolation. The B18 run used real draft source with fixture confirmation and grant. It credited zero candidate gates. |
| Monitoring | [B30–B32](#b30--authorized-monitoring-lifecycle) record qualified disposable collection and CRS observations. CRS saw eight proxied requests and had zero links for eight direct requests. [B33](#b33--triage-grouping-and-independent-classification) classification and grouping were exercised offline. Keep coverage truthful under Q99. [Red reconnaissance](../../services/red_runtime.py) uses registry candidates. ZAP adapter work remains R01 in the [deferred backlog](../post-blue-improvements.md). |
| Fixture demo | The core sequence reached [B63](#b63--application-regression-and-ui-acceptance). The record contains 792 offline passes, five live skips, 12 deselections, 11 frontend checks and the production build. Blue browser checks used authenticated, persisted fixture state. The [app factory](../../dashboard/api/console.py) keeps fixture Blue and normal Red in separate console modes. Fixture reports remain ineligible for approval, auto-acceptance and commit. |
| Operational blockers | [B18/G8](#g8-measurement-protocol--first-store-sqlalchemy-case) still needs genuine protected confirmation and the approved independent source and defect-specific behavioral evidence. The binding code exists, and the [protected observation reader](../../services/blue/baseline_records.py) has no producer. B19 still requires the protected exact-candidate report with G1–G12, separate G6/G7 evidence, and all eight G9 legitimate checks. Full B34/B35 retain B26 as a prerequisite. Full B55/B60/B61/B63 remain open, B62 stays deferred, and B70–B73 retain their prerequisites. |

The audit scope includes the six stabilization items below. The [post-G8 roadmap checkpoint](#post-g8-roadmap-checkpoint) records the later offline producer and owner disposition. Keep the B18 infrastructure freeze, the existing [G8 measurement protocol](#g8-measurement-protocol--first-store-sqlalchemy-case), and the [104 accepted decisions](requirements.md). Preserve the earlier driver-binding work as historical qualification evidence. Major UI/UX redesign and [R10](../post-blue-improvements.md) remain deferred until functional integration. Required UI wiring and acceptance remain part of B50–B55 and B63.

### Stabilization checklist

This is a proposed implementation order for owner review. S01 comes first so offline verification can be trusted. S02 establishes the fresh-start path needed by S03. S04–S06 are independent of each other after S01 and are listed in review order. The listed operational boundaries explain where each result is needed. They leave the Blue task dependency graph and gate criteria intact.

For each authorized item, add the smallest focused failing regression first, cover the denial or failure path, and run the affected regressions, Ruff where applicable, and `git diff --check`. Record the revision, actual commands and results, skips, deselections and evidence limitations. Use disposable state and inert dependencies for offline tests. Obtain separate authorization for live work and Q103 approval before changing retained Red behavior. Review each item before starting the next.

#### S01 — P1 Offline verification boundary

- **Audit finding.** The wrapper cleared obsolete Red flag names and could inherit the [current Red live opt-ins](../../docs/TESTING.md#explicit-live-docker-acceptance). The B63 record documents the additional process isolation used for verification.
- **Acceptance.** Offline verification fails closed against inherited live opt-ins. Child processes use disposable database, seed, scenario, home and temporary paths. Existing separately authorized live verification retains its explicit boundary. Apply before relying on the offline entry point for stabilization evidence.
- **Verification.** Use an inert child to inspect the inherited environment with every current Red and Blue live opt-in set in the parent. Check that the child sees none of them, the parent's settings are preserved, and fixture paths stay disposable. Review against the actual test opt-in definitions without starting Docker or any security test.

- [x] **Verified on 2026-12-06.** Owner-authorized S01 working-tree changes on `da70ca33fdf00cc90102ed21c43d99a6a1cf4d71`. The [wrapper](qualification/run_isolated.py) removes all five inherited live opt-ins before starting a child. The child receives disposable Store database, seed, scenario, home, XDG and temporary paths, including `TMPDIR`, `TMP` and `TEMP`. The [offline protocol](plan.md#existing-verification-commands-recheck-in-actual-checkout) routes pytest through the wrapper and records the caller's responsibility for OS isolation. Separately authorized live commands keep their explicit child opt-in boundary.
- **Focused evidence.** The [inert child regression](../../tests/test_qualification_wrapper.py) failed before the fix on all three inherited Red opt-ins. It passed after the fix with all five Red and Blue opt-ins set in the parent. It checked absence in the child, parent environment preservation, disposable paths and cleanup. An inert child given an explicit opt-in using `env` saw the flag and its exit status of 17 propagated through the wrapper.
- **Regression evidence.** The provisioned B07 LibCST tooling, a private network and PID namespace, masked `/run`, a read-only host mount and disposable `/tmp` were used. The regression passed **811 tests**. All **five** live cases skipped despite inherited opt-ins. The **16 deselections** were the 12 cases in the [B54 selection](#b54--results-and-meaningful-measurements-ui) plus four Store vulnerability behavior probes named below. Ruff lint and format checks for both changed Python files and `git diff --check` passed. No Docker commands, registered security tests or live verification ran.
- **Sol High review.** The Standards review found that ambient Python optimization could disable assertions in the inert probe. The final focused run passed with the child ignoring Python startup environment options. The Spec and security review found an unwrapped pytest example in the Blue plan, then confirmed the wrapped example and caller isolation instructions. Both findings were resolved.

```bash
# Focused red and green runs
bwrap --unshare-user --unshare-net --ro-bind / / --bind /tmp /tmp \
  --tmpfs /run --dev /dev --proc /proc \
  .venv/bin/python -B tasks/blue-team/qualification/run_isolated.py \
  .venv/bin/python -B -m pytest -q -p no:cacheprovider tests/test_qualification_wrapper.py

# Inert explicit opt-in and exit-status check
bwrap --unshare-user --unshare-net --unshare-pid --ro-bind / / \
  --tmpfs /tmp --tmpfs /run --dev /dev --proc /proc \
  .venv/bin/python -B tasks/blue-team/qualification/run_isolated.py \
  env MARS_RUN_BLUE_B14_ISOLATION=1 .venv/bin/python -B -c \
  'import os; assert os.environ["MARS_RUN_BLUE_B14_ISOLATION"] == "1"; raise SystemExit(17)'

# Offline regression, with all five live opt-ins set outside the wrapper
s01_tools=/home/zain/.local/share/mars/blue/provision/16c0ef83a27ff63a4179b401f6d2cae314cef8dced3b7554061b5481e1f1fba8/tools/venv/lib/python3.12/site-packages
env MARS_RUN_T34_E2E=1 MARS_RUN_T35_OPERATIONAL=1 MARS_RUN_LIVE_RED_RECEIPT=1 \
  MARS_RUN_BLUE_B14_ISOLATION=1 MARS_RUN_BLUE_B18_ISOLATION=1 \
  bwrap --unshare-user --unshare-net --unshare-pid --ro-bind / / \
  --tmpfs /tmp --tmpfs /run --dev /dev --proc /proc \
  .venv/bin/python -B tasks/blue-team/qualification/run_isolated.py \
  env PYTHONPATH="$s01_tools" .venv/bin/python -B -m pytest -q -p no:cacheprovider \
  tests dummy_apps/vulnerable_store/tests -k 'not (registered_tests_produce_deterministic_evidence or executor_request_ids_correlate_with_application_logs or admitted_operation_returns_actual_scoped_receipt or offline_sqlalchemy_regression_is_bound_to_the_draft or sqlite_binding_preserves_cursor_and_matches_legitimate_values or sqlalchemy_binding_preserves_mapping_and_split_query_comments or default_compose_unchanged_and_no_zap_without_profile or zap_only_shares_private_target_network_and_no_host_egress or compose_overlay_preserves_base_lab_security_properties or no_docker_socket_or_host_bind_mounts_even_in_overlay or sql_injection_scenario_is_reproducibly_vulnerable or xss_scenario_reproducibly_reflects_unescaped_marker or path_traversal_scenario_reaches_synthetic_private_file or path_traversal_sandbox_blocks_escape_to_host)'

.venv/bin/ruff check --no-cache tasks/blue-team/qualification/run_isolated.py tests/test_qualification_wrapper.py
.venv/bin/ruff format --check --no-cache tasks/blue-team/qualification/run_isolated.py tests/test_qualification_wrapper.py
git diff --check
```

#### S02 — P1 Fresh-profile startup

- **Audit finding.** The [launcher](../../launch-mars.sh) prepares its PID and log directory. The [app factory](../../dashboard/api/console.py) opens the default Red SQLite path under a different parent, which the [store](../../services/red_assessment_store.py) expected to exist.
- **Acceptance.** A clean operator profile gets a private application state directory before SQLite opens. The existing database location and existing state remain usable. Startup fails clearly if the state location is unusable.
- **Verification.** Exercise the normal app startup path with a disposable fresh home and an inert worker. Verify directory permissions, the minimal health response, second startup against the same state and a failure case with an unusable parent. Run the launcher, app entry point and Red store regressions.

- [x] **Verified on 2026-12-06.** Owner-authorized S02 working-tree changes on `40e1051`. The console provisions the default state directory with mode `0700` before SQLite opens `~/.local/state/mars/red_assessments.sqlite3`. It reuses existing directories without changing their permissions. Explicit database paths retain caller-managed parents. Startup reports the database path and underlying error if state initialization fails.
- **Focused evidence.** Three [entry point tests](../../tests/test_mars_backend_entrypoint.py) failed before the fix. The final run passed **125** tests covering startup, launcher preflight, application and auth, Red storage and read APIs, and Blue fixture separation. With a disposable home and only worker start and stop replaced, real storage initialized, health returned exactly `{"status":"ok"}`, a second startup retained data, an explicit path worked, and a blocked parent or database path stopped startup. The launcher ran through static and inert preflight checks. No live launcher, Docker or registered security tests ran.
- **Broader evidence.** The [S01 offline regression command](#s01--p1-offline-verification-boundary), starting at `bwrap` without the five parent opt-ins, passed **815** tests with **5** live skips and the same **16** deselections. It used the initial store-only inert runtime in the new entry point tests. The final focused run above verified the stronger worker-only substitution against the same production fix.
- **Sol High review.** Standards identified that the original test bypassed normal evidence initialization. The final test uses the real constructor with an inert worker thread. Spec review found no remaining issues. Ruff lint passed for both changed Python files, Ruff formatting passed for the test file, and `git diff --check` passed. Whole-file Ruff formatting of the console already differed at the base revision.

```bash
bwrap --unshare-user --unshare-net --unshare-pid --ro-bind / / \
  --tmpfs /tmp --tmpfs /run --dev /dev --proc /proc \
  .venv/bin/python -B tasks/blue-team/qualification/run_isolated.py \
  .venv/bin/python -B -m pytest -q -p no:cacheprovider \
  tests/test_mars_backend_entrypoint.py tests/test_mars_launcher_preflight.py \
  tests/test_application.py tests/test_react_route_shell.py tests/test_local_auth.py \
  tests/test_red_store.py tests/test_red_evidence_store.py tests/test_red_read_api.py \
  tests/test_red_api_security.py tests/test_blue_fixture_sessions.py
.venv/bin/ruff check --no-cache dashboard/api/console.py tests/test_mars_backend_entrypoint.py
.venv/bin/ruff format --check --no-cache tests/test_mars_backend_entrypoint.py
git diff --check
```

#### S03 — P1 Red restart and durable evidence

- [ ] **Open.** Depends on S02. The [normal worker](../../services/red_runtime.py) retains verification input in memory while receipts persist. [Abandoned-lease recovery](../../services/red_assessment_recovery.py) has no normal-startup caller. This is R02 and affects the retained Red restart contract and B42/B61/B63 compatibility evidence.
- **Acceptance.** At startup, recovery distinguishes abandoned work from active ownership. Existing protected evidence remains attributable and intact. Sufficient evidence supports the correct resumed or reconciled state. Missing or ambiguous evidence stays inconclusive, with zero duplicate effects. Preserve existing Red contracts.
- **Verification.** Exercise the normal startup boundary with an inert runner and durable disposable records. Cover reopen after receipt persistence, interruption before a trustworthy receipt, missing or mismatched evidence, an active lease and repeated restart. Assert evidence integrity and dispatch counts. Record actual restart acceptance separately where the release checklist requires authorized live evidence.

- **Defensive verification on 2026-12-06.** Owner-limited fixture verification on `40e1051` with the S02 working-tree changes present. Scope was SQLite state, evidence files and inert worker calls. No production recovery, startup wiring or dispatch code changed.
- **Evidence integrity.** The [journal regression](../../tests/test_red_evidence_store.py) reopened read-only and retained receipt attribution, evidence metadata and original bytes. It denied missing and altered evidence files without changing their records. Other journal cases denied cross-scope access and mismatched receipt bindings.
- **Lease and interruption.** The [queue regression](../../tests/test_red_queue.py) reopened an active lease with its original owner and token. It denied a second claim, completion by another worker and completion with a stale token. The [interrupted-stage regression](../../tests/test_red_orchestrator_states.py) preserved a running stage across reopen without redispatch. In the [known-interruption fixture](../../tests/test_red_cancel_retry.py), the only worker call was the inert interruption. Direct recovery produced one inconclusive finding tied to its receipt. A second reopen and recovery added no records or worker calls and preserved earlier findings, receipts and evidence bytes.
- **Blockers at the December 6 checkpoint.** Ordinary queue completion verified lease credentials. The recovery helper lacked a trusted quiescence check and its completed-receipt branch skipped linked artifact validation. The December 8 offline slice below addresses these two gaps at its controlled seam. Production proof, startup reconciliation, durable verification inputs and operational restart acceptance remain open.
- **Results.** The following isolated selection passed **34 tests** with no skips or deselections in the selected cases. No live tools ran. Ruff lint for the three changed test files and `git diff --check` passed.
- **Sol High review.** Standards identified a missing assertion for findings that predated the first recovery. The final fixture preserves those findings and binds the new inconclusive finding to the recovery receipt. Spec review confirmed the remaining blockers and found no issues in the revised fixture scope.

```bash
bwrap --unshare-user --unshare-net --unshare-pid --ro-bind / / \
  --tmpfs /tmp --tmpfs /run --dev /dev --proc /proc \
  .venv/bin/python -B tasks/blue-team/qualification/run_isolated.py \
  .venv/bin/python -B -m pytest -q -p no:cacheprovider \
  tests/test_red_evidence_store.py tests/test_red_store.py tests/test_red_queue.py \
  tests/test_red_cancel_retry.py::test_restart_recovery_marks_unknown_execution_inconclusive_without_retry \
  tests/test_red_orchestrator_states.py::test_restart_preserves_interrupted_running_stage_without_redispatch
.venv/bin/ruff check --no-cache tests/test_red_evidence_store.py tests/test_red_queue.py tests/test_red_cancel_retry.py
git diff --check
```

**Offline terminal reconciliation slice (2026-12-08, committed as `ad84ed0`).**

- [x] **Verified for one interrupted execution lease.** The [offline reconciler](../../services/red_assessment_recovery.py) requires a trusted quiescence check covering the exact owner and its external work. It rechecks the persisted lease under the write transaction. Active, stale and already finished leases produce no recovery writes. Recovery cannot precede the claim or an existing cancellation request.
- **Evidence and atomicity.** One SQLite transaction records the inconclusive finding and terminal queue, operation, assessment and applicable stage changes. A stage still queued before worker entry becomes blocked. An intact, unambiguous receipt summary can be linked for attribution, including an execution receipt marked completed. Missing, altered, ambiguous, scanner or mismatched evidence remains unlinked. Earlier evidence is preserved byte-for-byte. Recovery writes no replacement receipt or evidence file.
- **Verification.** The [Manual and Autonomous fixtures](../../tests/test_red_cancel_retry.py) cover restart after receipt persistence, interruption before evidence or stage entry, cancellation ordering, active and stale ownership, completion beating recovery, repeat recovery and a database failure after the finding insert. No work was dispatched or scheduled by recovery. Focused regression passed **72 tests**. The S01 offline selection above with provisioned B07 tooling passed **969 tests**, with **5 live opt-in skips** and **16 deselections**. Ruff lint, formatting of the changed ranges and `git diff --check` passed. One Sol High reviewer checked lease safety, evidence integrity and atomicity. The cancellation-time and terminal-operation guards were added during review, and the final review found no scoped blocker.
- **Remaining S03 acceptance.** Production proof of abandonment and external quiescence, normal-startup integration, durable verification inputs and authorized operational restart evidence remain open. B18/G8 remains parked.

#### S04 — P2 Shared operator authentication

- **Audit finding.** [Local authentication](../../dashboard/api/local_auth.py) used checked-in fallback verifier settings when per-install configuration was missing or partial. S01 supplied the required offline verification boundary. This item supports Q60 and B60.
- **Acceptance.** Operational sign-in requires complete, valid per-install credential configuration and fails closed when that configuration is missing or invalid. Preserve loopback access, session expiry and logout, trusted origins, mutation CSRF and unauthenticated minimal health behavior.
- **Verification.** Use disposable credentials for missing, partial, invalid and valid configuration, wrong credentials, logout and protected-route access. Run shared auth and Red/Blue API denial regressions. Check that failures and logs expose no credential material.

- [x] **Verified on 2026-12-06.** Owner-authorized S04 working-tree changes on `7679896`. Both consoles require an explicit username, salt and scrypt digest. Invalid settings deny sign-in before hashing or creating a session. Login and session status use the authenticated operator's identity, and auth validation errors omit submitted credential data. The [operator guide](../../docs/OPERATOR_CONSOLE.md#local-sign-in-configuration) documents the required launcher environment.
- **Focused evidence.** Eleven cases failed before the fix. The final auth rerun passed **15** cases, including malformed requests and checks that disposable credential values were absent from failure responses and DEBUG logs. The combined selection passed **139** checks covering auth, minimal unauthenticated health, valid sign-in, wrong password, logout, expiry, trusted origins, Red/Blue protected APIs and mutation CSRF. The Red read fixtures now identify their synthetic session operator explicitly.
- **Broader evidence.** The [S01 offline regression command](#s01--p1-offline-verification-boundary), starting at `bwrap` without the five parent opt-ins, passed **828** tests with **5** live skips and the same **16** deselections. The final auth rerun above used the stronger DEBUG capture assertions against the same production changes. No Docker or live security verification ran.
- **Sol High review.** Standards identified a missing password length limit in setup guidance and gaps in the log assertions. Both were resolved. Spec review found no remaining S04 blockers. Ruff lint, the auth-file format checks and `git diff --check` passed. Full B60 acceptance remains open.

```bash
s04_sandbox=(bwrap --unshare-user --unshare-net --unshare-pid --ro-bind / /
  --tmpfs /tmp --tmpfs /run --dev /dev --proc /proc
  .venv/bin/python -B tasks/blue-team/qualification/run_isolated.py)
"${s04_sandbox[@]}" .venv/bin/python -B -m pytest -q -p no:cacheprovider \
  tests/test_local_auth.py tests/test_application.py tests/test_mars_backend_entrypoint.py \
  tests/test_red_api_security.py tests/test_red_recon_api.py tests/test_red_read_api.py \
  tests/test_red_write_api.py tests/test_blue_fixture_sessions.py
"${s04_sandbox[@]}" .venv/bin/python -B -m pytest -q -p no:cacheprovider \
  --tb=short tests/test_local_auth.py
.venv/bin/ruff check --no-cache dashboard/api/local_auth.py tests/test_local_auth.py \
  tests/test_red_read_api.py tests/test_red_recon_api.py
.venv/bin/ruff format --check --no-cache dashboard/api/local_auth.py tests/test_local_auth.py
git diff --check
```

##### Launcher and persistent sign-in follow-up (2026-12-07)

The [launcher](../../launch-mars.sh) reuses the existing local lab image without a build or pull, builds when the image is missing, and accepts `--rebuild` to refresh the lab image after source or pin changes. A failed image lookup stops startup. The [Dockerfile](../../dummy_apps/vulnerable_store/Dockerfile) installs hash-locked wheels in a separate cacheable layer before copying source. Compose configuration, dependency pins, build-context exclusions and operational admission remain in force.

The [operator guide](../../docs/OPERATOR_CONSOLE.md#local-sign-in-configuration) documents terminal setup and reset. The [credential store](../../dashboard/api/local_credentials.py) uses an owner-private directory, bounded no-follow reads and an atomic verifier replacement. Reset preserves the operator identity and invalidates file-backed cookies on their next use. The explicit environment override remains all-or-nothing. Inert tests cover unsafe modes and symlinks, invalid and partial configuration, an interrupted reset, cookie invalidation and preserved authentication. An isolated PTY exercised the real launcher commands and confirmed that neither password was echoed or stored. Compose validation used a masked daemon socket. The launcher build decisions used an inert Docker substitute.

**Verification on `720ca1e`.** The first S01 regression exposed a session-helper compatibility break in Red fixture callers. Restoring the existing one-argument call form preserved file-backed invalidation on the real login path. The final focused selection passed 162 tests across launcher, auth, Red/Blue API, startup and static build/isolation checks. The S01 offline regression passed 877 tests with five live opt-in skips and 16 deselections. Base, isolated and ZAP overlay Compose configuration checks, Bash syntax, Ruff and `git diff --check` passed. Independent Standards and Spec review found no remaining scoped blocker. No image was built or started, and no live verification ran.

**Owner confirmation (2026-12-07).** The owner reported successful manual credential setup and dashboard sign-in.

#### S05 — P2 Consistent command decoding

- **Audit finding.** The [Blue command parser](../../dashboard/api/blue_operator.py) rejected duplicate JSON members. The [Red parser](../../dashboard/api/red_operator.py) accepted them. S01 supplied the required offline verification boundary. This item supports Red command validation and B60 browser-to-API denials.
- **Acceptance.** Both command boundaries reject ambiguous JSON before state changes. Preserve endpoint-specific body limits, content-type requirements, Origin and CSRF checks, valid command shapes and response contracts. Reuse a bounded decoder where it preserves those contracts.
- **Verification.** Cover duplicate members at the top level and in nested command data, invalid and oversized bodies, and a valid command in both consoles. Verify that denied writes leave state unchanged. Run the focused Red and Blue command and security suites.

- [x] **Verified on 2026-12-06.** Owner-authorized S05 working-tree changes on `7679896` with the S04 working-tree changes present. The shared [bounded decoder](../../dashboard/api/command_json.py) rejects duplicate members recursively before Pydantic JSON-mode validation. Red retains its 2,048-byte command and review limits and its 12,288-byte history deletion limit. Blue retains its 2,048-byte limit. Each console retains its media type check, Origin and CSRF checks, and response envelopes.
- **Focused evidence.** Before the fix, the duplicate Red requests returned `201` for draft creation and `202` for review recording. After the fix they returned `422`, preserved the database byte-for-byte and accepted a subsequent valid request. Blue denied top-level and nested duplicates, malformed JSON, non-JSON media types and oversized input without writes. The Red history and Blue fixture limits were checked at their exact boundaries. The combined security and command run passed **126 tests**. The final six-case rerun passed with **51 deselections** and verified that Blue also enforces the limit across multiple streamed chunks.
- **Broader evidence.** The [S01 offline regression command](#s01--p1-offline-verification-boundary), starting at `bwrap` without the five parent opt-ins, passed **832** tests with **5** live skips and the same **16** deselections. It used the initial single-buffer oversize case. The final focused run exercised the same production code with multi-chunk input. No Docker or live security verification ran.
- **Sol High review.** Standards identified the missing cumulative-stream coverage, which the final test covers. Spec review found no remaining S05 blockers. Ruff lint, the new decoder's format check and `git diff --check` passed. Full B60 acceptance remains open.

```bash
s05_sandbox=(bwrap --unshare-user --unshare-net --unshare-pid --ro-bind / /
  --tmpfs /tmp --tmpfs /run --dev /dev --proc /proc
  .venv/bin/python -B tasks/blue-team/qualification/run_isolated.py)
"${s05_sandbox[@]}" .venv/bin/python -B -m pytest -q -p no:cacheprovider \
  tests/test_red_api_security.py tests/test_red_write_api.py tests/test_red_read_api.py \
  tests/test_red_recon_api.py tests/test_blue_fixture_sessions.py tests/test_local_auth.py
"${s05_sandbox[@]}" .venv/bin/python -B -m pytest -q -p no:cacheprovider --tb=short \
  tests/test_red_api_security.py tests/test_blue_fixture_sessions.py \
  -k 'duplicate_command_members or larger_body_limit or ambiguous_fixture_authorization or fixture_json_boundary'
.venv/bin/ruff check --no-cache dashboard/api/command_json.py dashboard/api/red_operator.py \
  dashboard/api/blue_operator.py tests/test_red_api_security.py tests/test_blue_fixture_sessions.py
.venv/bin/ruff format --check --no-cache dashboard/api/command_json.py
git diff --check
```

#### S06 — P2 Durable Blue authorization expiry

- **Audit finding.** [Blue session status](../../services/blue/sessions.py) previously computed scope expiry from wall time alone. The existing [B61 lease verification](#b61--recovery-and-reliability-fault-suite) covers durable observed lease expiry within a valid scope. S01 supplied the required offline verification boundary.
- **Acceptance.** An expired grant cannot become active again across a clock rollback or reopen. Authorization checks at affected effect boundaries fail closed when expiry cannot be established safely. Preserve revocation, the explicit authorization boundary, and already-terminal job and lease state.
- **Verification.** Use deterministic clock and store-reopen tests spanning scope expiry while a valid lease exists. Check denial before mutations and queued effects under the expired grant, durable terminal state across reopen, revocation, and unaffected valid-scope behavior. Report fixture results with their scope and retain the operational recovery and denial gates.

- [x] **Fixture slice verified on 2026-12-06.** Owner-authorized S06 working-tree changes on `7679896` with S04 and S05 changes present. The store persists terminal scope expiry and checks each grant against both its wall deadline and Linux elapsed time tied to its boot and time namespace. New grants require a usable clock. A reopened grant without a trustworthy elapsed-time anchor is ineligible for effects. Earlier fixture stores remain readable without a migration, with their unanchored grants ineligible.
- **Effect boundaries.** Session commands, queue operations and monitoring transactions recheck scope. Expiry can survive rollback independently of denied writes, including when one claim observes that another grant's slot reservation has expired. An eligible grant can take the slot without redelivering the expired grant's work. Revocation and existing terminal jobs retain their state. Historical monitoring remains readable and projects the expired grant as terminal.
- **Focused evidence.** Four regressions reproduced authorization revival after wall-clock rollback and reopen. Sol High Standards review identified a second rollback during a competing claim. That fixture reproduced loss of the first observed expiry before the follow-up fix. The final **99** focused tests passed, including elapsed expiry before first observation, changed or unavailable clock anchors, legacy history, denial with an active lease, both expiry decisions surviving a failed claim, and inert collection rollback with no extra read after reopening. Sol High Spec review found no production blocker. The final competing-claim test also checks both queue rows after denial.
- **Broader evidence.** The [S01 offline regression command](#s01--p1-offline-verification-boundary), starting at `bwrap` without the five parent opt-ins, passed **843** tests with **5** live skips and the same **16** deselections. The final focused run includes the additional queue-row assertions. Ruff lint, formatting and `git diff --check` passed.
- **Evidence limits.** These are disposable fixture and injected-clock results. Actual reboot, suspend and operational recovery were not exercised. No Docker or live security verification ran. Full B42/B60/B61 and operational denial gates remain open.

```bash
bwrap --unshare-user --unshare-net --unshare-pid --ro-bind / / \
  --tmpfs /tmp --tmpfs /run --dev /dev --proc /proc \
  .venv/bin/python -B tasks/blue-team/qualification/run_isolated.py \
  .venv/bin/python -B -m pytest -q -p no:cacheprovider --tb=short \
  tests/test_blue_fixture_queue.py tests/test_blue_fixture_sessions.py \
  tests/test_blue_fixture_monitoring.py tests/test_blue_fixture_handoffs.py
s06_files=(services/blue/sessions.py services/blue/queue.py services/blue/monitoring.py
  services/blue/lab_monitoring.py services/blue/crs_monitoring.py
  tests/test_blue_fixture_queue.py tests/test_blue_fixture_monitoring.py)
.venv/bin/ruff check --no-cache "${s06_files[@]}"
.venv/bin/ruff format --check --no-cache "${s06_files[@]}"
git diff --check
```

##### Post-review lease-expiry correction

- **Verified on 2026-12-06.** Owner-authorized working-tree changes on `ff72b79` close the checkpoint P2 finding. A denied competing claim rolls back its reservation and preserves the exact lease expiry it observed under the same write lock. The expiry update matches the original operation and lease IDs and applies only while that lease is still marked leased.
- **Regression evidence.** The [inert two-owner case](../../tests/test_blue_fixture_queue.py) failed before the correction at the reopened lease check. It now verifies that the holder's grant remains active while its lease stays expired across rollback and reopening. Completion and redelivery are denied, and the competing job stays queued without lease metadata. The previous [B61 owner-observation](#b61--recovery-and-reliability-fault-suite) and S06 competing-grant cases still pass.
- **Results.** The S06 focused command above passed **100 tests**. The [S01 offline regression selection](#s01--p1-offline-verification-boundary) with no parent opt-ins passed **844 tests**, with **5 live skips** and the same **16 deselections**. Ruff lint and formatting passed for `services/blue/queue.py`, `services/blue/sessions.py` and `tests/test_blue_fixture_queue.py`. Both Sol High review axes and `git diff --check` found no remaining blocker in the correction. The existing fixture evidence limits and operational gates remain open.


## Post-G8 roadmap checkpoint

**Owner decision (2026-12-07).** Accept the offline feasibility finding on `afed0ee` and park B18/G8. The approved Store case has no qualified benign behavioral comparison or protected external HTTP path under current admission. The B14/B15 [offline producer](#b14b15-follow-up--protected-confirmation-provenance) persists supplied protected provenance. Operational collection and genuine confirmation remain open. Preserve the approved G8 protocol and B18 infrastructure freeze. The owner must explicitly reopen B18/G8 before further work on either.

**Fixture integration slice (2026-12-07, owner-authorized on `afed0ee`).** The [authenticated fixture Overview](../../dashboard/frontend/src/blue/BlueSessionViews.tsx) shows one synthetic Red assessment. The [fixture app factory](../../dashboard/api/console.py) accepts an explicit demo session ID when the fixture store is supplied. The existing sessions GET exposes that ID only after checking the signed-in operator's ownership. The Overview shows an unavailable state for missing and foreign sessions. The link reuses the saved Blue session and preset report, including when the paired session is outside recent history. The fixture and normal consoles retain their separate app modes, API routers and stores. Navigation creates no handoff, authorization, workflow, or job.

**Review criteria for that slice.** Verify authenticated Overview-to-session navigation, keyboard use, back and refresh, and the absent and wrong-owner cases. After sign-in, the navigation path issues only reads and leaves the fixture store unchanged. Verify that the fixture app does not mount operational Red APIs, and that normal Red startup and navigation retain their existing behavior. Confirm `fixture_pass` earns zero gate credit, unavailable operational measurements show N/A, and approval, auto-acceptance and commit remain denied in both fixture modes. Record the result as fixture navigation evidence under B50/B63. Full B34, B40, B50 and B63 retain their acceptance criteria.

**Fixture verification.** The initial [API regression](../../tests/test_blue_fixture_sessions.py) and [markup check](../../dashboard/frontend/check-overview.cjs) failed before implementation. A second failing regression caught the new pair lookup recording expiry for an older session outside the history window. The final ownership lookup reads the exact scoped row without observing expiry. The isolated fixture API, authentication, normal startup and route selection passed 57 tests, including the existing denial cases for both fixture modes. The [S01 offline selection](#s01--p1-offline-verification-boundary) with B07 tooling passed 866 tests, with five live opt-in skips and the same 16 deselections. All 11 frontend checks, the production build, Ruff lint and `git diff --check` passed.

**Browser evidence and limits.** Edge DevTools exercised the production build on two disposable loopback fixture apps in a private network namespace with `/run` masked. Keyboard activation reached the exact paired session. Back and reload preserved the navigation and preset report, `fixture_pass` and N/A. An absent pair and a different authenticated owner both saw an unavailable state. The tested navigation after authentication issued only GETs, contacted no Red APIs and left the disposable SQLite data byte-for-byte unchanged. Overview content had no axe violations in light and dark at 320, 768, 1024 and 1440 CSS pixels. A full-page scan found an existing mobile shell landmark warning at 320 and 768 pixels outside the Overview. Standards and Spec review verified the fixture boundary and noted that existing S06 session status reads can still persist a newly observed expiry. The byte comparison used stable scopes and the new pair lookup does not add an expiry write. This slice grants zero candidate gate credit.

**Next checkpoint.** Use the existing fixture walkthrough and the [December 8 evidence ledger](#december-8-implementation-checkpoint) for owner review. The [completion roadmap](plan.md#completion-roadmap) prioritizes independently achievable mandatory work and records the unchanged operational sequence. Preserve the B18/G8 freeze, all G1–G12 gates, and Q103 approval for retained Red behavior changes.

## Phase 8 — Evaluation

### B70 — Freeze evaluation cases and protocol
- [ ] **Complete**

**Depends on:** B63. **Reference:** evaluation.md.

**Work:** Prepare protected ground truth, benign/secure cases and independent bounded variations, freeze matching and metrics.

**Acceptance:** Predeclared cases/outcomes and units; no ground-truth access from agents; repeatability configuration captured.

**Verification:** Review manifests and separation; run approved pilot; freeze before final. Also run relevant focused checks and `git diff --check` for edits.

**Likely areas:** experiments/blue protected manifests/protocol.

**Evidence:** pending.

### B71 — Measurements and reproducible exports
- [ ] **Complete**

**Depends on:** B70,B54. **Reference:** evaluation.md.

**Work:** Implement lightweight metrics aggregation and sanitized CSV/JSON from actual records.

**Acceptance:** Correct denominators/coverage and N/A; stable schema with run IDs and versions; no duplicate counts/secret exports.

**Verification:** Hand-calculated fixtures, export repeatability and authorized read tests. Also run relevant focused checks and `git diff --check` for edits.

**Likely areas:** experiments/blue harness or existing conventions, results API.

**Evidence:** pending.

### B72 — Matched experiments and fault reporting
- [ ] **Complete**

**Depends on:** B71,B61. **Reference:** evaluation.md.

**Work:** Run frozen protocol after approval, target ten matched pairs subject to qualification; capture actual outcomes.

**Acceptance:** All planned runs accounted for incl failures; separate fault suite and wait times; raw counts/limitations reproducible.

**Verification:** Authorized pilot/final run receipts, independently recompute metrics from exports. Also run relevant focused checks and `git diff --check` for edits.

**Likely areas:** experiment data and report (preserve prior results).

**Evidence:** pending.

> Checkpoint after B72: review actual evidence, run relevant regression checks, record blockers and obtain owner approval before next slice.


## Phase 9 — Final delivery

### B73 — Final delivery and owner acceptance
- [ ] **Complete**

**Depends on:** B63,B72. **Reference:** evaluation.md; plan.md.

**Work:** Audit requirement traceability and release gates, document actual implementation and limitations; keep deferred backlog separate.

**Acceptance:** All mandatory acceptance evidence linked or blocker declared; owner reviews; no fabricated success or deployment claim.

**Verification:** Full regression/acceptance summary, diff check, review package and unresolved findings. Also run relevant focused checks and `git diff --check` for edits.

**Likely areas:** docs and acceptance report, todo updates only verified tasks.

**Evidence:** pending.

> Checkpoint after B73: review actual evidence, run relevant regression checks, record blockers and obtain owner approval before next slice.
