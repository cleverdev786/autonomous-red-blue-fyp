# Threat model — local research environment

## Scope and assumptions
Single authorized local operator, controlled Vulnerable Store, synthetic data, three registered vulnerability classes. Target code, generated tests, logs, HTTP responses and scanner output are untrusted even if received through local channels. Control plane, trusted verifier, owner-managed provisioning, OS and Docker engine are trusted computing base; compromise of host administrator/kernel/daemon is outside assurance. Docker reduces exposure, not an absolute sandbox. No public IPs, external systems, LAN exposure or production deployment. No LLM. Security claims limited to tested configuration. Future targets require independent qualification.

## Assets and boundaries
Assets: host and main repo, original lab and baseline, scope/revocation, control-plane DB, queue, Git refs, source snapshots, oracle/ground truth, evidence, logs, session credentials, resource capacity, evaluation validity. Boundaries:
- TB1 browser → API: untrusted requests, authentication, CSRF/origin, per-operation authorization, validation.
- TB2 Red evidence/target logs → Blue: untrusted content, stable scope references, attributable receipts, corroboration.
- TB3 trusted control plane → tool launcher: typed operation allowlist, current authorization/budget, no arbitrary commands.
- TB4 candidate filesystem/build/runtime → host/control plane: narrow mounts, trusted build, non-root, network/resource isolation, no daemon access.
- TB5 candidate-generated tests/runtime → trusted verifier: no shared writable oracle or report; independent observations and gate evaluation.
- TB6 Git/artifact storage → persistence/recovery: exact identity, expected refs, durable intents and ownership; no candidate writes to Git metadata.
- TB7 evidence → browser/export: safe text rendering, schema, redaction, access/retention and size constraints.

## STRIDE register
Ratings preliminary impact/priority (not CVSS or measured likelihood); validate mitigations in B60–B63. S spoofing, T tampering, R repudiation, I disclosure, D denial, E escalation.
| ID / STRIDE | Boundary and abuse | Impact | Mitigation / negative test |
|---|---|---|---|
| T01 T/E | TB4 candidate writes MARS checkout | Critical | Target-only mount, no main .git; attempted access denied |
| T02 E | TB4 candidate reaches daemon or host privileges | Critical | No socket, privileged, host namespace or credentials; inspect config and deny reachability |
| T03 T | TB5 generator alters trusted tests | Critical | Separate ownership/read-only oracle; mutated protected tree fails G3/G12 |
| T04 S/T | TB5 forged success report | Critical | External observation independent of candidate output; fabricated result fails gate |
| T05 T/E | TB6 commit without valid approval | High | Protected Git gateway, exact tree/ref intent; unauthorized commit denied |
| T06 T | TB1 stale/replayed approval | High | Bind report/policy/snapshot/actor/expiry; stale revision rejected, idempotent operation |
| T07 E/I | TB4 path escape or link swap | High | Canonical no-follow under owned root, controlled hierarchy; malicious paths fail |
| T08 S/T | TB2 fabricated logs/duplicate events | High | Provenance, grouping, independent corroboration, bounded parser |
| T09 T/D | TB4 candidate hits original Red lab or resets it | High | Isolated project/network/data, shared admission; verify no collision |
| T10 E | TB7 malicious rendered evidence | High | Render text, safe syntax rendering, no HTML execution; browser test |
| T11 D | TB2/TB3 oversized observations/hung tool | High | Quotas, timeouts, leases, bounded retries; controlled flood/timeout test |
| T12 E | TB3 unsafe dependency, rule or hook | High | Pinned qualified artifacts, fixed local rules, no runtime installation/hook execution |
| T13 T | TB6 cleanup deletes unrelated files/volumes | High | Trusted ownership, strict child root, no broad fallback; refuse ambiguous ownership |
| T14 I/T | TB5 ground truth leaks into localization | High | Separate protected evaluation data; scan only allowed source; access denial test |
| T15 I | TB7 secrets in evidence/export | High | Field allowlist, sanitize, redact, bounded retention; secret sentinel test |
| T16 T/R | TB6 crash between Git and DB update | High | Durable intent + reconcile exact refs/tree; duplicate command test |
| T17 S/E | TB1 unauthorized operator or cross-origin command | High | Existing auth+origin protections, resource scope; negative API test |
| T18 T | TB2 old source evidence attributed to new runtime | High | Source provenance + fresh baseline confirmation; mismatch blocks |
| T19 R/T | TB6 audit deletion or hash and file replacement | High | Trusted writes, immutable linked audit, protected copies; verify integrity, distinguish host-admin limitation |
| T20 D/T | TB3 revoked scope/job resumes after cancellation | High | Check admission before effects; cancel/reconcile; no automatic resume |
| T21 I | TB4 candidate/analysis egress or DNS/redirect escape | High | Network isolation and trusted destination pinning; negative connectivity tests in authorized lab |
| T22 T | TB5 generated tests mutate runtime/oracle or hide regressions | High | Separate runtime reset, protected external verifier, generated tests untrusted, run independent checks against clean exact candidate |

## Incident handling
Reject unauthorized or invalid input without side effect; ordinary validation error is not a compromise. Suspected boundary violation or evidence tamper blocks affected work and quarantines it; stop dependent shared work if required, record reason and affected resources, preserve evidence, require authorized recovery after trust restored. Do not automatically restart cancelled/quarantined sessions or broaden permissions. Clean only owned resources. UI shows security restriction without exposing secrets or stack traces. Residual risk: trusted host/operator, incomplete detection and test coverage, dependency/engine vulnerabilities, Docker shared-kernel risk, uncalibrated risk matrix. Reassess if deployment or target changes.
