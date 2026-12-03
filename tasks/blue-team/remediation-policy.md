# Remediation and acceptance policy

## Eligibility and strategy selection
Confirmed finding + independently localized root cause + exact authorized snapshot + applicable qualified strategy + remaining budget. Root cause grouping requires evidence; never group just by class. Analyze authorized source tree without protected ground truth. Select only vetted strategy with explicit supported pattern, syntax/scope/context preconditions, exclusions, deterministic transformation, intended legitimate behavior and test template. Ambiguous or unsupported → unresolved, reason and manual guidance. No approximate arbitrary text replacement, LLM fallback, hardcoded known file/function answer or copying a fixed implementation. Strategies may use Python AST/LibCST metadata and qualified Semgrep results. Candidate test expectations derive from independently established behavior, not patch output.

| Family | Supported direction to qualify | Reject / require review |
|---|---|---|
| SQL injection | Parameterized query using actual driver and correct binding semantics, preserving result behavior | dynamic identifiers/unsupported query construction, ambiguous driver or semantics |
| Reflected XSS | Context-specific output encoding or safe template rendering for known HTML context | unknown JS/URL/CSS context, double encoding, unrelated sanitization or disabling output |
| Path traversal | Canonical containment within allowed directory, correct authorized file behavior | ambiguous root, unsupported symlink/race model, changes disabling legitimate file reads |

Every family needs positive and negative applicability tests and independently prepared variations; strategy version, location, rationale, exact source digest and resulting diff recorded. Do not modify dependency manifests, trusted tests, build/reset/seed/registry/oracles, MARS source or unrelated behavior. No changes to active original lab.

## Hard modification policy
Existing registry has max files 2, inserts/deletes 120 each, bytes 20,000; fields legacy for Red fingerprint, not active Blue authority. Preserve unchanged. Proposed qualification starting values: **3 application files + 2 generated test files, total 5; 150 inserted and 150 deleted lines; 32 KiB diff**. These are provisional delegated defaults, not validated values. Determine exact bounds in B04 from actual strategies; never exceed authorization even with human approval. Independently validate full tree delta incl untracked files, paths, modes, symlinks, binary/rename/delete semantics, no hidden config changes; reject unsupported file operations by default. New tests only designated generated root; protect sensitive files even if inside writable root. Combined scope independently authorized aggregate limits, not loophole for single candidate bounds. No candidate may change its own policy.

## Candidate branch lifecycle
Proposal explicitly requires a separate branch per proposed fix. On generation create unique local target-only candidate branch from imported baseline commit; working candidate diff may be uncommitted in a disposable isolated worktree, with immutable retained diff/tree identity. Branch name alone is not acceptance. Accepted commit only after independent verification and applicable approval. Rejected/unaccepted branch/workspace cleanup only as authorized after evidence preservation; persistent accepted branches never pruned/reset automatically. Main MARS .git is absent from candidate runtime; no remote operations. Candidate repo management only trusted gateway; use expected-old-ref comparison, verify parent/tree and exact staged paths; no arbitrary Git args, hooks, credentials, filters or external remotes. Durable intent and operation ID before commit; on crash reconcile exact ref and tree; if unclear block recovery, not retry blindly. Record commit hash and original MARS snapshot linkage. Accepted ≠ committed ≠ deployed.

## Mandatory gates
| ID | Required outcome |
|---|---|
| G1 | Valid target/session authorization, permitted operations and limits |
| G2 | Provenance: exact baseline tree, runtime/build and candidate identity |
| G3 | Diff/path/write scope, size, protected assets, no unauthorized side effects |
| G4 | Candidate integrity matches immutable artifact and staged tree |
| G5 | Syntax/build/runtime health succeeds with trusted build configuration |
| G6 | Original vulnerability reproduced against authorized baseline with independent receipt |
| G7 | Original registered replay on candidate demonstrates expected secure behavior, not simply timeout/error or missing exploit marker |
| G8 | Generated evidence-derived test detects baseline defect for expected reason and passes candidate; bounded independent check of expectations |
| G9 | All required legitimate behavior checks pass (eight retained functional checks qualified for candidate) |
| G10 | Required regression checks pass, including unaffected behaviors; no new known in-scope regressions |
| G11 | Isolation identity/network/resource checks pass, no candidate control-plane access |
| G12 | Evidence complete, attributable, protected, bound to exact source/diff/report/policy/environment |

Some checks occur before build/verification; final acceptance rechecks all applicable identities. All mandatory gates PASS, no majority or override. Failed (definite incorrect behavior), inconclusive (missing/ambiguous evidence), blocked (scope/policy), cancelled are ineligible. Do not conflate original vulnerability-demonstration tests, which intentionally expect insecure behavior, with fixed-candidate regressions. Keep baseline suite unchanged; run baseline expectations only against baseline, trusted functional/security oracle against candidate. Generated tests execute as untrusted code, not authoritative verdict. Separate source snapshots/runtime resets, protect independent verifier and its data. For individual fixes, other known baseline vulnerabilities may remain: report coverage honestly and check no new regressions; combined run replays all covered cases plus full legitimate behavior.

## Risk model (Q35 confirmed, exact criteria qualification pending)
Each dimension ordinal 0/1/2; risk = maximum, not average. Hard gate failure is prohibited, not high risk. Evaluate after verification for approval, and preflight scope earlier. Reasons and policy version persisted. Provisional scoring rubric:
| Dimension | 0 | 1 | 2 |
|---|---|---|---|
| Footprint | localized small single source edit | larger local edit | multiple affected source locations |
| Behavioral impact | contained and known | shared behavior | security-sensitive/shared authentication or broad behavior |
| Strategy maturity | qualified common supported pattern | supported variation | complex qualified supported case |
| Interaction | independent | shared dependencies | significant interaction |
| Residual uncertainty | strong evidence | limited non-blocking concern | substantial non-blocking concern requiring expert review |

Any uncertainty affecting mandatory correctness is inconclusive, never high-risk eligible. B20 must freeze measurable criteria and thresholds before auto-acceptance; unknown dimension means no automatic acceptance. Severity of original finding independent. R=0 low; R=1 medium; R=2 high. Manual all verified candidates require explicit approval. Autonomous low auto only when specifically authorized and all gates still pass; medium review, high enhanced review with recorded justification and exact evidence. Server binds approval to session, candidate/diff/tree, baseline, report digest, policy version, operator identity, expiry and active grant. Any material change or revocation invalidates. No blanket approval; no bulk bypass. Reject with reason; request another supported distinct attempt, not free editing. Up to three distinct attempts/root cause, less if no applicable alternate or budgets exhausted; infrastructure retries separately bounded and idempotent; no duplicate diff reattempt. Store attempt outcome even if failed; no fabricated variation.

## Combined verification
Assemble committed compatible members from same authorized baseline in separate combined branch; deterministic ordering, detect conflicts, no automatic conflict resolution or blind merge. Verify exact aggregate diff within authorized aggregate limits; repeat all mandatory applicable tests including full functional suite and all covered registered replays. Separate report, risk and approval for combined candidate. Member acceptance remains tied to original snapshot, not evidence of composition. If subset combined, label member coverage and unresolved causes; conflicts do not invalidate independently verified original fixes automatically. No deployment. Preserve branch records and evidence.
