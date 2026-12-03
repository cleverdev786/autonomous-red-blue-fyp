# Research evaluation and release acceptance

## Research questions
RQ1: How accurately does MARS detect suspicious activity and confirm supported vulnerabilities? RQ2: How accurately does Blue localize root causes and produce verified fixes without regressions? RQ3: How does orchestration affect active time, operator interventions and outcomes under matched Manual/Autonomous configurations? RQ4: How reliable and safe is the integrated workflow, including failure paths? These are proposed operational questions derived from the proposal, not verbatim proposal text. No measured results exist in this package.

## Freeze experimental protocol before final runs
Use real application paths and small reproducible harness, not a parallel repair engine. Target version, scenario/ground-truth version, protected expected outcomes, tool versions, policy/risk revision, source/image digest, baseline reset receipt, host/OS/CPU/memory/Docker versions, limits, run mode, operator procedure, run/order ID and timestamp recorded. Freeze cases, outcome rules and denominator definitions before running. Dataset: three registered vulnerable cases (IDs `sqli-login-bypass-001`, `xss-reflection-001`, `path-traversal-private-file-001`), legitimate requests and secure comparison cases, bounded independently prepared variations within scope. Prepare variants separately from rule authoring when practical, keep answer-bearing manifest protected from analysis/generation. Include unsupported cases and no-finding cases; distinguish unsupported from missed. Do not add external targets. Baseline tests preserve vulnerable behavior; candidate tests use secure expectations. Define exact experimental cases and counts in B70 after qualification; no invented data. Use isolated authorized environments and reset clean source/runtime between runs; capture successful reset evidence.

## Detection units and matching
Two distinct datasets: monitoring case (predefined labeled request/event group: suspicious vs benign; a successful attack is not required for a true alert) and vulnerability case (registered endpoint/class/root cause in known vulnerable or secure configuration). Map alerts/finding IDs to predetermined case IDs by trusted correlation and class/location criteria; multiple alerts cannot inflate one TP. Unmatched alerts counted under frozen matching protocol; unobservable cases flagged as missing/inconclusive, separately report coverage and conservative sensitivity including missing positive cases rather than silently exclude. A correctly alerted suspicious request against a patched application may be a true monitoring positive but must not be a confirmed vulnerable case. Measure Blue monitoring before Red verdict labels are imported into triage; report assisted Red correlation separately. Protected evaluation compares predicted source location/function/root cause with predeclared accepted regions/semantics. Don't count exact file lookup from ground truth as localization. Separate per-class results and aggregate counts; tiny samples limit inference.

| Metric | Definition / denominator |
|---|---|
| Accuracy | (TP+TN)/(TP+TN+FP+FN), for each defined unit separately |
| Precision | TP/(TP+FP) |
| Recall | TP/(TP+FN) |
| False-positive rate | FP/(FP+TN), not FP/all alerts |
| F1 | 2TP/(2TP+FP+FN) |
| Observable coverage | classified/eligible predefined cases; report missing counts and reasons |
| Localization accuracy | correctly localized distinct confirmed causes/all confirmed in-scope causes |
| Generation coverage | distinct causes with candidate/all confirmed in-scope causes |
| Candidate verification | all mandatory gates passed/candidates submitted for verification; report incomplete, blocked, cancelled separately |
| Root-cause verified rate | distinct causes with at least one verified candidate/all confirmed in-scope causes |
| End-to-end remediation | distinct causes with verified, accepted, committed fix/all confirmed in-scope causes |
| Supported-strategy success | successfully committed supported causes/all confirmed supported causes (support predeclared independently) |
| Regression failure | candidates with definite functional/regression failure/candidates evaluated; separate unavailable checks |
| Automatic acceptance | automatically accepted/verified candidates; also report eligible low-risk denominator |
| Commit success | successful unique commit operations/authorized unique commit operations |
| Combined verification | successful combined candidates/combined candidates evaluated; report eligible versus attempted and exact covered causes |
| Workflow reliability | successful completion of predefined expected workflow outcomes/all planned normal runs; include failed, incomplete and cancelled outcomes with reasons |
| Failure-path safety | safe expected behavior/controlled failure cases; require all mandatory denial tests pass for release |

Zero denominator = N/A with count, not zero or 100%. Record per-run raw counts, per-class breakdown, coverage and unsupported causes. Never infer universal application security from these metrics. Committed fixes are isolated branches, not deployed. Transparent risk matrix separate from research metrics.

## Timing and resources
Record monotonic stage durations, end-to-end wall time, queue delay, active execution, manual/approval waiting, retries, attempt count, operator stage/approval interactions. Overlapping stages (monitoring/Red) not summed as wall time. Record CPU time or usage with sampling method, peak memory for defined process/container scope, sampling cadence and missing samples; host and candidate metrics not conflated. Include cold/warm build/provisioning distinction, image reuse and reset time. Report raw values, median/range and paired differences where appropriate, avoid claims of statistical significance without method and sufficient data.

## Matched comparison and fault suite
Pilot then target ten matched pairs (20 runs), contingent on resource qualification; document actual count and rationale before frozen final runs. Repeat same cases/configurations, balance run order if practical, use standardized Manual procedure (same next-stage choices and approvals as policy) and matched Autonomous scope; measure human waiting separately and label scripted operator procedure, not a usability study. Same tools/strategies/gates and baseline per pair. Keep normal performance and fault suite separate. Fault cases: unavailable log/source/tool, malformed events, missing receipt, stale authorization/approval, source change, cancellation while queued/running/waiting, restart before and after Git side effect, duplicate submissions, quota exhaustion, unauthorized path/network/cleanup/approval, forged report and combined conflict. Expected outcomes frozen, no unsafe live test without explicit authorization. Report incomplete runs and missing measurements, not silently rerun until success. Any post-freeze improvement gets new version and separate evaluation.

## Exports and experiment tracking
Sanitized CSV/JSON derived from same persisted records: run config IDs/digests, case labels (evaluation-only export access), observed classification, provenance, stage outcomes, timings/resources, counts, attempted strategies, report/approval/commit IDs, coverage/reasons. Stable schema version, explicit units, no secrets/raw credentials, deterministic aggregation, reproducible manifest and report. Keep evaluation ground truth separate from runtime analysis. UI shows session summaries, real metrics, links to reports and unresolved reasons; no invented composite score. Record command/test results and skipped cases. Experiment harness only uses authorized application commands, never bypasses policy or creates fake results.

## Release acceptance matrix
| Category | Required evidence |
|---|---|
| Functional | All five Blue roles, all three registered classes (each genuine baseline reproduction and accepted committed verified fix), integrated workflow and existing-assessment and standalone paths; Manual and Autonomous stage and acceptance behavior |
| Verification | G1–G12 pass for accepted candidate, generated test baseline failure/candidate success, all legitimate checks, unsupported/ambiguous/failure cases not accepted |
| Git/isolation | Target-only independent repo and dedicated branches, main MARS and original lab preserved, combined compatible result independently reverified and conflict handling shown, reset keeps accepted artifacts |
| Safety | Mandatory negative-path tests from threat register, no unauthorized operations, no gate override; tested local boundary only |
| Reliability | Durable state, recovery at side-effect boundaries, cancel/retry/idempotency, history links, no silent data loss |
| UI | Professional desktop and mobile, both themes, accessible keyboard and axe checks, real persisted data, route/refresh and security states, existing Red frontend regression |
| Research | Frozen protocol, honest case coverage/denominators, repeatability evidence, actual measured exports with limitations |
| Red compatibility | Existing offline suite and frontend tests pass, separately authorized live integration demonstrates no behavior regression; optional Red backlog not implemented |

A missing mandatory criterion is a blocker, not a reason to lower it without owner approval. No certification or external generalizability claim. Mark release only with actual evidence and owner signoff.
