# B07 Phase 0 qualification review

## Final signoff

**Owner signed off B07 on 2026-12-03 at `a32b326`. Phase 0 is complete.** The owner accepted the revised B05 benign feasibility result and authorized B07 closure. The signoff reviewed the recorded B01 baseline, B03 bounded AST and LibCST qualification, B04 target isolation and storage controls, B05 benign fixture result, and B06 passive monitoring evidence. The B05 transcript and its observations matched the report. The published manifest, dependency audit, provision log, three role locks, 28 wheel files and four image archives matched their recorded digests. This was a review of existing evidence.

**Readiness and limits.** The published Linux AMD64 profile and recorded Phase 0 controls are the starting point for separately authorized work. B10–B13 are complete under the offline foundation exception, so their results apply to fixture sessions, jobs, UI and handoffs. B14 and B30 meet their B07 prerequisite and retain separate task authorization and their own acceptance checks.

- B05 establishes benign verifier feasibility. B18–B19 retain independent evidence on the exact actual candidate, including G6–G9 and all eight legitimate checks. All [G1–G12 candidate acceptance gates](remediation-policy.md#mandatory-gates) are mandatory for candidate acceptance, approval and commit.
- The B03 corpus bounds the supported source forms. Semgrep stays outside the initial Blue runtime. Launcher integration, production enforcement and retention recovery are later work. Workload-dependent budgets and B20 risk thresholds remain provisional where indicated below.
- B06 supports structured Docker stdout and shows CRS coverage for traffic through the qualified detection-only proxy. Report bypass and unavailable sources under Q99. Red routing has no new authorization.

## Owner-approved sequencing revision

**Approved 2026-12-03 at `a32b326`.** B05 qualifies protected verifier feasibility using one controlled benign fixture pair. The historical qualification results below retain their original scope. [B05 checklist](todo.md#b05--qualify-trusted-verifier-reuse)

Independent acceptance of the first actual candidate remains at B18–B19. It requires all G1–G12, including independent G6–G9 evidence and eight legitimate checks on the exact candidate. Benign feasibility results satisfy no candidate gate. [Mandatory gates](remediation-policy.md#mandatory-gates)

## B05 benign fixture result

**Passed on 2026-12-03 following separate owner authorization.** Docker Engine 29.7.2 ran two disposable containers from the same pinned local Linux AMD64 image, `sha256:8fb4cfa1a2616d7b8e0c2175cc6ad68f5729c34ea8488c0b360d2934b7be9024`. Each container held one read-only benign text fixture. The trusted host checked the container, image and source binding before and after collection, required successful exit, and matched the observed bytes to the pinned source digest. The host loaded the pinned functional verifier and schema bytes and applied its existing `document_download` check, which independently requires `Welcome` in the body. That check received the real fixture observation. The fixture verdicts expected by the harness stayed outside the verifier. Other functional responses supplied by the harness were synthetic and are outside this result.

| Fixture | Container ID | Source SHA-256 | Observation | Protected verdict |
|---|---|---|---|---|
| First | `dcfe1a8e382902ee293bccf1086a3ded245b73fc3220f9e7c01614e632e3f93c` | `fb9f8d54e090d4f063c33654a4af395a295136c174b5d0e97c30cd0de06f2764` | `Preview` | Failed for the expected reason, `RuntimeError: document download failed` |
| Second | `0846e55c97abf7c3d24f6db32513319e87a3f806bc58a52910611ef940dd09b9` | `0e90e1aa36481e399939d32680dab2005c299f2bb9c3ba6b151ac0cc821fec7a` | `Welcome` | Passed, `fixed normal-behavior check passed` |

The preliminary negative control used `Draft` for the second fixture and exited 1 as expected. The recorded run exited 0. Docker inspection confirmed network mode `none`, read-only root and sole fixture mount, UID/GID 10001, all capabilities dropped, no-new-privileges and configured CPU, memory and PID limits. The verifier and its data stayed on the host. Earlier B05 evidence covers generated-output separation. The before and after Docker container and image inventories matched. Stdout SHA-256 `4c20182cd57924bb1c6cd60e121082732fecf00fd24ef43bfd7ca8324f2e2ab3`.

Verified with `python3 -B tasks/blue-team/qualification/run_isolated.py .venv/bin/python -B tasks/blue-team/qualification/b05_benign.py`. B05 is complete for benign feasibility. [Benign fixture harness](qualification/b05_benign.py)

## Historical qualification review

The remainder of this report preserves the original review and its status at the time. See [Final signoff](#final-signoff) for current readiness.

**Reviewed 2026-12-03. Phase 0 remains open.** The checkout is `feat/blue-team` at `5d9c5d46f2e72070bdaf0f3ec716d0135fd2895f`, with the previously recorded shared-verifier fixes in the worktree. B05 still requires independent owner evidence. The patched Blue dependency bundle was published and qualified separately. B10 requires B07, so Phase 1 is not authorized by this review.

## Evidence reviewed

| Task | Evidence used for B07 | Boundary |
| --- | --- | --- |
| B00 | Owner confirmed the active checkout, instruction authority and preservation of Red plans and evidence | Phase 0 task approval did not authorize Phase 1 |
| B01 | Ten frontend scripts and the build passed. The offline Python baseline was 504 passed and three live opt-in skips | Historical baseline on the recorded checkout |
| B02 | Host inventory, hash verification of 69 Python wheels and offline startup of pinned CRS | The combined Semgrep lock was scoped to controlled fixtures |
| B03 | AST correctly classified six eligible Python forms and six controls. LibCST produced six exact deterministic edits. Semgrep located the six forms and also flagged four extra lines | The corpus covers bounded forms and does not establish broader source coverage |
| B04 | Actual target-only import and offline compile, read-only isolated runtime, cgroup and disk tests, independent Git refs, bounded persistence, retention and log rotation | Startup and ordinary read workload only. Production gateway enforcement is a later implementation task |
| B05 | Approved shared import fix, default CLI regression, candidate-bound transport controls, eight normal checks on the pinned baseline and generated-output separation | The actual patched candidate's normal and secure behavior remains unverified |
| B06 | All 40 direct/proxy response pairs matched. The app logged all 80 requests. CRS logged all 40 requests routed through it. Missing source and cursor failure cases passed | Ordinary fixture traffic, with no inferred coverage for traffic that bypasses the proxy |

The commands, identities, report hashes and exceptions remain in [todo.md](todo.md). The B04 checkout-local reset and incident evidence remain recorded. Continue to use the isolated command wrapper for qualification and regression commands. [B04 incident](qualification/b04-incident.md) · [Fixture isolation wrapper](qualification/run_isolated.py)

## Localization and dependency decision

**Owner-approved on 2026-12-03. The Semgrep dependency gate is resolved by excluding Semgrep from the initial Blue runtime.** Use stdlib Python AST for applicability and location and LibCST for deterministic edits, limited to the B03-qualified Python forms. Unsupported or ambiguous source stays unresolved and goes to manual review. This choice preserves the three planned remediation families and their independent acceptance gates. B02's Semgrep wheel lock and evidence remain available as controlled fixture records. [B03 evidence](todo.md#b03--qualify-source-localization-and-transformation)

- PyPI and upstream releases both reported Semgrep CE 1.187.0 as latest. PyPI metadata for 1.185.0 through 1.187.0 declares `mcp==1.29.0`, `opentelemetry-api~=1.37.0` and `wcmatch~=8.3`. Those ranges exclude the applicable fixed versions (MCP 1.30.0 on the 1.x line, OpenTelemetry API 1.45.2 for both findings and wcmatch 11.2). There is no compatible fix in the recent published versions checked. [PyPI release metadata](https://pypi.org/pypi/semgrep/1.187.0/json) · [Upstream releases](https://github.com/semgrep/semgrep/releases) · [MCP advisory](https://osv.dev/vulnerability/GHSA-5h93-6whr-6q8j) · [OpenTelemetry advisory](https://osv.dev/vulnerability/GHSA-mf5v-w3w3-f6cg) · [wcmatch advisory](https://osv.dev/vulnerability/GHSA-53pm-wgxf-c6qf)
- B02's local rules, disabled metrics and version checks, and enforced no-egress namespace worked for the controlled smoke test. B04 isolation can constrain effects, but it does not establish that the affected dependency paths are unreachable or that scanning arbitrary source remains reliable under resource exhaustion. Moving the same CLI into a container gives no evidence that those dependencies are fixed. Reconsider Semgrep only after a compatible patched release, an audited exact artifact and a measured improvement on authorized fixtures.
- The selected CPython 3.12 Linux AMD64 lock has LibCST 1.9.0 and its required PyYAML 6.0.4 dependency. Both cached wheel hashes matched current non-yanked PyPI release metadata, OSV returned no matches for the two exact versions, and an offline pip dry-run with hash enforcement resolved exactly those two packages. No package was installed. Lock SHA-256 `b768a3afd5afa7eda58c3317d613300acaa5b080ed842a0e1cedc3e7470273b9`. [Selected tooling lock](qualification/tools-cp312-linux-amd64.lock) · [LibCST metadata](https://pypi.org/pypi/libcst/1.9.0/json) · [PyYAML metadata](https://pypi.org/pypi/PyYAML/6.0.4/json)
- Omit Bandit, the Semgrep package closure, and separate code-search services from initial Blue provisioning. Keep Git CLI and SQLite in the trusted gateway. A Git wrapper library, external queue or second persistence engine has no measured qualification benefit at this checkpoint. CRS uses the single qualified image as an optional monitor. Existing Red tools and caches stay under the Red plan.

### B15 Store SQLAlchemy localization extension

**Owner-authorized on 2026-12-04.** This extends the B03 localization decision for one read-only Store shape. The AST must link the qualified Store entry point to a single static prefixed router mount, a yielded SQLAlchemy session from the sibling session factory, and the POST handler's typed request fields. The qualified query is a single textual SELECT with two scalar value interpolations and a fixed row limit. One value comes directly from the typed request and the second comes through the Store's deterministic fixture hash helper. The query must flow directly to the qualified SQLAlchemy text execution and result lookup. Symbols, paths and input names are resolved from the authorized source and confirmed route metadata. Parameterized queries, dynamic dispatch or prefixes, ambiguous registrations, shadowed imports, and unsupported input or query construction stay unresolved.

**Offline qualification evidence.** The fixture suite exercised the accepted form in two source locations and verified grouping by the shared source site. Negative cases covered parameter binding, unknown inputs, rebound text and hash helpers, duplicate or altered registrations, unqualified session providers, and aliased request fields. The pinned-source test read the 15 authorized Git blobs from `5d9c5d46f2e72070bdaf0f3ec716d0135fd2895f` and checked the B14 manifest SHA-256 `ac7a3d407ebb8917295d5e38a3878c4441917f6dce450d560d0b81a77919721f`. With simulated confirmed route evidence it located `vulnerable_login` at lines 46–53 in `dummy_apps/vulnerable_store/app/scenario_routes.py`. The file SHA-256 was `f8675d5bed857138f49cdf717bd4c696aad7e4e42c5f14cd41b4623b140a6e5d`.

The SQLAlchemy result has a source location and a cause, with no remediation strategy assigned. The qualification exercised static localization. It used simulated runtime and receipt identities. Historical Red evidence still requires fresh authorized confirmation and actual candidate acceptance remains governed by the mandatory gates.

**Verification.** All 48 B15 tests passed. The full offline suite passed 621 tests with four opt-in lab skips. Ruff lint, Ruff format and `git diff --check` passed. The standards and specification reviews covered route ambiguity, source scope and binding checks.

```sh
.venv/bin/python -B tasks/blue-team/qualification/run_isolated.py \
  .venv/bin/python -m pytest -q tests/test_blue_code_analysis.py
```

### Separate production target and verifier dependency gate

The 30-wheel CPython 3.13 Linux AMD64 lock used in B04 and B05 is a historical Red/qualification input. Its SHA-256 is `3d84eb8eaa26e493ac8ef8394a064145f54d6d40cfd54e85dbdcea0764c30028`. The B07 OSV check found the following exact pins. PyPI lists non-yanked wheels for each fixed minimum. These were the starting points for the patched role locks below.

| Locked package | Fixed minimum reported | Provisioning consequence |
| --- | --- | --- |
| certifi 2026.7.22 | 2026.10.18 | HTTPX and httpcore declare certifi, so refresh the closure where those are required. [Advisory](https://osv.dev/vulnerability/GHSA-6q48-6c7w-9gw2) |
| OpenTelemetry API 1.45.1 | 1.45.2 | FastAPI requires at least 1.44.0 in the inspected wheel, so this fix fits that declared minimum. [Advisory](https://osv.dev/vulnerability/GHSA-mf5v-w3w3-f6cg) |
| setuptools 84.0.0 | 84.1.0 | Omit from a wheels-only runtime closure if resolution confirms it is unnecessary. If retained as a build input, pin and audit a fixed version. [Advisory](https://osv.dev/vulnerability/GHSA-xmj3-9gf7-h52w) |

The approved [target lock](qualification/target-cp313-linux-amd64.lock) resolves FastAPI, SQLAlchemy and Uvicorn to 15 exact wheels, including OpenTelemetry API 1.45.2. The [verifier lock](qualification/verifier-cp313-linux-amd64.lock) resolves HTTPX and Pydantic to 11, including certifi 2026.10.18. Setuptools is absent from both role closures. A current OSV batch check returned zero matches for the 20 unique pins across target, verifier and tooling. That audit covers the Python locks. The Docker archive checks below establish identity and compatibility rather than an OS package vulnerability assessment. [certifi release metadata](https://pypi.org/pypi/certifi/2026.10.18/json) · [OpenTelemetry API release metadata](https://pypi.org/pypi/opentelemetry-api/1.45.2/json)

## Persistent provisioning plan

Use one owner-configured absolute artifact root outside the checkout and disposable runtime paths. For a single-user installation, the proposed default is `${XDG_DATA_HOME:-$HOME/.local/share}/mars/blue/provision`. Resolve it once in trusted launcher configuration. The provisioning identity owns it. Candidate and generated-test processes receive no access to the root or the Docker daemon. Grant the trusted launcher read access to an immutable published version.

1. **Pin the inputs.** Store reviewed locks, target source digest, trusted verifier digest, fixture-independent configuration digests and platform in a version manifest. Record CPython and pip versions, OS/architecture/glibc, Git and Docker versions, licenses, wheel SHA-256 values and image identities. Start with the qualified Linux AMD64 profile. The B02 host was Linux Mint 22.3 with glibc 2.39, four logical CPUs and 7,815 MiB RAM. Requalify another platform before admitting it.
2. **Stage wheelhouses separately.** On approved provisioning runs, use the matching interpreter with `pip download --only-binary=:all: --require-hashes` from the approved index. Keep exact selected files under the lock fingerprint. Publish independent tooling, target and verifier locks. In an offline build or venv creation, use `--no-index --only-binary=:all: --require-hashes --find-links <approved-wheelhouse>` followed by `pip check`. A missing artifact or hash mismatch blocks admission. [pip secure installs](https://pip.pypa.io/en/stable/topics/secure-installs/)
3. **Stage the two image inputs by digest.** Record Linux AMD64 manifest digest and local image/config identity. For offline restoration, archive the verified platform image and record the archive SHA-256. Validate `docker image load` in a separate approved environment before relying on a restored bundle. Compare platform and image identity to the manifest. A tag alone is insufficient. Production sessions use only the validated local image and offline dependency inputs. [Docker image save](https://docs.docker.com/reference/cli/docker/image/save/) · [Docker image load](https://docs.docker.com/reference/cli/docker/image/load/)
4. **Publish and check.** Verify ownership, hashes, exact files and image identity in an incoming directory under the same persistent root. Publish a new version atomically only after approved offline validation. Retain the versions referenced by runs and accepted evidence. Never resolve dependencies, pull images or fall back to a temporary wheelhouse from a session.

| Image input | Qualified B02/B04 manifest |
| --- | --- |
| Python 3.13 slim | `python:3.13-slim@sha256:8fb4cfa1a2616d7b8e0c2175cc6ad68f5729c34ea8488c0b360d2934b7be9024` |
| CRS 4.31.0, ModSecurity 3.0.17, nginx Alpine | `owasp/modsecurity-crs@sha256:108ce7127569c9680bb1b581a705f5d001a6db3922c6be9310bf9f9e502a2775` |

### Provisioned bundle and evidence

Owner-approved staging published release `16c0ef83a27ff63a4179b401f6d2cae314cef8dced3b7554061b5481e1f1fba8` under `/home/zain/.local/share/mars/blue/provision`. It contains the persistent tooling venv, three hashed wheelhouses with 28 wheel files, and four image archives (pinned Python, pinned CRS, target dependencies, and verifier dependencies). The manifest records archive hashes, source and restored image identities, filesystem layers and lock/wheel hashes. Docker export and restore can change the manifest ID. The verifier checked platform, startup configuration and filesystem-layer identity, and the restored images passed the runtime checks. The dependency images contain neither qualification harnesses nor application or oracle source. Fixture source was mounted read-only for the checks only.

- The tooling venv passed offline hash-checked installation, `pip check` and an AST/LibCST smoke test. Both role images installed from their own verified wheelhouses with networking disabled and passed `pip check`.
- The restored target image imported the actual isolated Store and passed checks for seeded files and the health handler. The restored verifier passed all eight ordinary expectations with mocked responses. These are provisioning compatibility checks. B05 still needs actual candidate evidence.
- Manifest SHA-256 `4cf1719f5b7705d54b7f91298165f0c1f6b24a0bdbad2e0b881ed679184fd314`. Dependency audit SHA-256 `43bf4ad0d445ad38fc975b7bcca7bb6f0f5079427864dc57ecdf91b8642ebcd8`. Provision record SHA-256 `373876dc2787f38aba4478f29a688841eaf35de57d330a9c8538e77d63e6af7e`. All three files are in the published directory. Previously captured qualification evidence was preserved.
- To reproduce after approval, run [the provisioning harness](qualification/b07_provision.py) through the isolated wrapper with an approved absolute persistent artifact root and an unpublished release destination. Activation in a launcher remains later work. Candidate sessions use validated image IDs and offline inputs from the persistent manifest.

## Qualified controls and provisional policy

| Boundary | Carry forward from Phase 0 |
| --- | --- |
| Source and runtime | Import immutable allowlisted target blobs. The measured import had 15 files and only the logging/common shared schema modules and package marker. Keep repository metadata, oracle, credentials and host mounts outside candidate access. Separate resource identities and writable fixture paths, no published ports, non-root UID/GID 10001, read-only root/source, dropped capabilities, seccomp and no-new-privileges. B04 tested network denials on an isolated profile and startup/ordinary reads without network access. |
| Candidate resource profile | 0.5 CPU, 256 MiB memory, 64 PIDs and an 8 MiB runtime tmpfs. The actual target peaked at 58.74 MiB, 9 PIDs and 44 KiB of runtime storage. The 16 MiB temporary mount was configured. Keep one heavy verification worker as the planned admission rule. Session and attempt timeouts, budgets and transient retry behavior still need workload evidence in B11/B42. Keep the approved ceiling of three distinct attempts per root cause. |
| Patch size | Retain the provisional 3 application files plus 2 generated-test files, 150 inserted and 150 deleted lines and 32 KiB diff. Six fixture edits fit those bounds. B16 still owns enforcement, and the ceilings grant no write authorization. |
| Git | Independent target-only store, pinned object/ref identities and expected-old ref updates. The persistent bundle prototype denied overflow at 4 MiB per bundle with at most two files (8 MiB peak file-content budget), preserved the previous publication and restored the ref. The measured limits apply at the trusted publication path. The underlying Docker volume has no filesystem quota. Later gateway work owns reconciliation and accepted history preservation. |
| Evidence and retention | The prototype enforced a 16 MiB database cap plus a 16 MiB rollback-journal file ceiling. A full write rolled back. Seven-day expiry removed inactive raw entries and preserved active and protected provenance. Later work must integrate bounded retention, preserve accepted evidence and test recovery. Docker log rotation retained the newest records under two 1 MiB files. |
| Trusted verification | Keep the protected verifier external to candidate and generated-test state. Match container, image, source and expected normal request sequence both around collection and before accepting results. Exit and transport failures fail closed. The generated phase has a fresh writable runtime and no oracle mount or verdict authority. B05 established normal checks only on the baseline, with mismatched binding cases exercised separately. |
| Acceptance policy | Keep G1–G12 mandatory. Inconclusive, blocked, failed or cancelled results are ineligible. Risk stays separate from original severity, with maximum ordinal factor governing eligible approvals. B20 will freeze measurable risk thresholds once independent candidate evidence exists. |

## Passive monitoring and Red compatibility

Use structured Docker stdout as the primary proposed application source. The Store emitter writes JSON to stdout, the running Red container uses Docker's `json-file` driver, and the registry's declared JSONL path is absent. Read from the registered container through a bounded trusted collector and allowlist fields before persistence. Treat request IDs as hints corroborated by trusted source and runtime identity. Missing, unavailable, truncated or rotated input must surface coverage transitions.

CRS is supplementary and operates in detection-only mode for traffic actually routed through it. B06 measured full visibility on the disposable proxy path and zero visibility for direct requests at CRS. It established normal response equivalence for the measured body, status and content type. Keep existing Red routing. Use Q99 to report missing visibility and preserve supported application observations. Changes to Red routing or monitoring scope require separate owner approval. [B06 evidence](todo.md#b06--qualify-passive-monitoring-visibility)

## Readiness and dependency blocks

- **B05 remains open for independent owner verification.** The required evidence must cover the baseline defect, secure behavior of the exact patched candidate and the evidence-derived generated test's baseline-fail/candidate-pass result under the independent verifier. The patched candidate also needs all eight legitimate checks. The existing baseline normal run and harmless identity tests cannot establish G6–G9 on a candidate.
- **B18 and B19 cannot claim live acceptance without that evidence.** This also blocks genuine candidate eligibility, approval and commit in B20–B23, the remaining remediation-family acceptance in B24–B26, combined verification in B44, and the live end-to-end gate in B62. B63 and the frozen evaluation in B70–B72 inherit the end-to-end gate.
- **B07 and Phase 1 remain blocked.** B05 is a direct dependency of B07. The production dependency provisioning gate is resolved for the qualified profile. B10 depends on a signed-off B07, and B11–B13 depend on the foundation chain. This review does not change those dependencies or authorize implementation.
