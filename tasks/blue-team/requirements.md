# Product requirements and decision register

## Problem and solution
MARS already has a deterministic Red-only workflow. Add defensive monitoring, classification, independent localization, context-aware remediation, independently verified candidate changes, controlled local Git acceptance and reproducible reporting in the same authenticated application. Target the registered local Vulnerable Store and three supported classes (SQL injection, reflected XSS, directory/path traversal). Preserve original vulnerable source and runtime reproducibility. No arbitrary targets or external scans; no new LLM or separate research platform.

## Authority
The 104 selected answers below are normative, paraphrased from the accepted rounds (not alternative-response numbering). Additional notes about future targets, tool delegation, professional UI, app-flow/code structure and post-Blue improvement assessment are captured here. Numeric examples, diagram paths, file limits and research counts are provisional where explicitly marked. Acceptance is not deployment. No implementation permission is implied. Cross-reference task IDs in [todo.md](todo.md); each task group includes focused acceptance checks. Red compatibility remains mandatory throughout.

| ID | Choice | Accepted requirement | Specification / tasks |
|---|---|---|---|
| Q1 | C | Manual and Autonomous modes with explicit authorization; remembered preferences never authorize execution. | app-flow.md; B10–B13,B40–B42 |
| Q2 | C | Monitor controlled lab and correlate Red evidence; unmatched observations triaged but not automatically authorized for patching. | architecture.md; B30–B35 |
| Q3 | A | Deterministic context-aware vetted transformations, not LLM generation. | remediation-policy.md; B03,B17,B24–B25 |
| Q4 | A | Write only authorized target source and designated generated security tests; protect MARS and test oracles. | security-design.md; B04,B16–B18 |
| Q5 | B | Verified candidate accepted/committed on dedicated branch under risk policy; no automatic deployment. | remediation-policy.md; B21–B23 |
| Q6 | B | Patch risk separate from vulnerability severity; risk-based acceptance. | remediation-policy.md; B20–B22 |
| Q7 | B | Bounded genuinely distinct attempts; stop if no alternative. | remediation-policy.md; B19,B26 |
| Q8 | C | Technical operators primary, accessible summaries for examiners. | ui-design.md; B50–B55 |
| Q9 | C | Assessment-scoped and separately authorized standalone monitoring. | app-flow.md; B30,B35 |
| Q10 | B | Application/server logs and passive ModSecurity/CRS observations. | research.md; B06,B30–B32 |
| Q11 | C | Monitor/triage during Red assessment; begin remediation only after Red finishes. | architecture.md; B34,B40 |
| Q12 | C | Unmatched alerts investigated; independent confirmation before remediation. | app-flow.md; B33,B35 |
| Q13 | B | Group related observations while preserving underlying evidence and counts. | architecture.md; B31,B33 |
| Q14 | B | Category, severity, confidence and verification status separately. | architecture.md; B33,B51 |
| Q15 | C | Explicit degraded monitoring; safe independent operations continue, missing-evidence-dependent decisions blocked. | security-design.md; B32,B34 |
| Q16 | C | Actionable investigation workspace with summarized alerts and expandable evidence. | ui-design.md; B50–B51 |
| Q17 | B | Scan authorized target source tree, narrow to relevant files/functions. | architecture.md; B03,B15 |
| Q18 | B | B07 owner-approved initial stack uses Python AST and LibCST for the B03-qualified forms. Unsupported cases go to manual review. Semgrep is deferred and Bandit remains optional when evidence justifies it. | qualification-results.md; B03,B07,B15 |
| Q19 | B | Bounded evidence gathering, review if localization ambiguous; no guessed fix. | remediation-policy.md; B15 |
| Q20 | B | Reusable defined insecure patterns with applicability checks within three classes. | remediation-policy.md; B17,B24–B25 |
| Q21 | B | Smallest coherent change per root cause, multi-file only if justified. | remediation-policy.md; B16–B17 |
| Q22 | B | Evidence-derived generated security tests via vetted templates and independent outcomes. | remediation-policy.md; B18–B19 |
| Q23 | B | Unsupported patterns remain unresolved with evidence and guidance. | app-flow.md; B15,B26 |
| Q24 | B | Bind investigation/candidate to immutable source revision; invalidate/reanalyze stale candidates. | security-design.md; B14,B16 |
| Q25 | B | Structured root cause, source, code, diff, evidence and verification UI; no full IDE. | ui-design.md; B52 |
| Q26 | B | Bind historical evidence to immutable snapshot or perform freshly authorized baseline confirmation. | architecture.md; B14–B15 |
| Q27 | B | Exclude answer-bearing ground truth from localization and generation, allow legitimate operational metadata. | security-design.md; B03,B04,B15 |
| Q28 | B | Orchestrator-mediated bounded confirmation explicitly authorized; otherwise unconfirmed. | security-design.md; B33–B35 |
| Q29 | B | Separate baseline and candidate test expectations; protect trusted oracles; generated test detects original defect and passes candidate. | remediation-policy.md; B05,B18–B19 |
| Q30 | B | Qualify and reuse existing verification where compatible; minimal adapters only. | research.md; B05,B19 |
| Q31 | B | Independently reviewable candidate per distinct root cause, link related findings with evidence. | architecture.md; B15,B26 |
| Q32 | B | Five logical Blue roles, no per-agent microservices; isolate execution where justified. | architecture.md; B10,B15–B19,B30–B33 |
| Q33 | B | Reject functionality-breaking fix; distinguish verification, acceptance, commit, deployment. | remediation-policy.md; B19–B23 |
| Q34 | B | All mandatory gates must pass, human cannot override failed/inconclusive/blocked checks. | remediation-policy.md; B19–B22 |
| Q35 | B | Maximum-risk ordinal matrix with reasons and hard gates. | remediation-policy.md; B20 |
| Q36 | B | Qualify existing limits, separate Blue enforcement, independently authorized hard bounds. | remediation-policy.md; B04,B16 |
| Q37 | B | Manual explicit acceptance every candidate; Autonomous low-risk auto only if authorized; higher risk review. | app-flow.md; B20–B22,B41 |
| Q38 | B | Dedicated local remediation branches; no auto push/merge or developer checkout modifications. | security-design.md; B04,B23 |
| Q39 | B | Independent fixes plus isolated combined candidate when possible; full re-verification. | remediation-policy.md; B43–B44 |
| Q40 | B | Approval binds exact candidate, snapshot, report, policy, operator; invalidate on change/expiry. | security-design.md; B21,B23 |
| Q41 | B | High-risk review includes risk, source, diff, evidence and recorded justification. | ui-design.md; B21–B22,B53 |
| Q42 | B | Up to three distinct attempts per root cause, subject to stricter budgets; stop early when no alternative. | remediation-policy.md; B19,B26 |
| Q43 | B | Preserve historical evidence; owned temporary cleanup; no automatic accepted-history rewrite. | security-design.md; B23,B45 |
| Q44 | B | Approve/reject with reason/request another supported attempt; read-only code review. | app-flow.md; B22,B26,B53 |
| Q45 | B | Independent target-only Git repository in managed persistent Docker storage; disposable verification runtime. | security-design.md; B04,B14,B23 |
| Q46 | B | Additive top-level coordinator, existing Red internals retained, Blue-specific workflow. | architecture.md; B10–B13,B40 |
| Q47 | B | Blue session identity, optional Red association and integrated workflow ID. | architecture.md; B10,B12 |
| Q48 | B | Eligible completed (including limitations) confirmed findings; explicit recovery/standalone for failed/cancelled. | app-flow.md; B12,B34 |
| Q49 | B | Manual stage-level advancement with internal automation; no per-tool user commands. | app-flow.md; B41 |
| Q50 | B | Durable SQLite Blue jobs; compatible scheduling/recovery reuse, shared admission. | architecture.md; B11,B42 |
| Q51 | B | Lightweight concurrent work/passive monitor where safe; one heavy verification environment initially; preserve Red lab. | architecture.md; B11,B40,B42 |
| Q52 | B | Blue-owned durable SQLite records and protected evidence; stable Red refs; database-file decision qualified. | architecture.md; B01,B10,B13 |
| Q53 | B | Reconcile crash-window Git state from durable intent; ambiguous recovery blocked. | architecture.md; B23,B42 |
| Q54 | B | Cancellation stops admission, reconciles inflight effects; approval waiting releases resources. | app-flow.md; B42,B45 |
| Q55 | B | Session time/job/storage/CPU/memory/operation limits and bounded infrastructure retries. | security-design.md; B04,B11,B42 |
| Q56 | B | Preserve Blue provenance if Red history deleted; block deletion while active dependency requires it. | architecture.md; B13,B46 |
| Q57 | B | Persisted state authoritative; incremental updates/polling matching existing architecture. | ui-design.md; B12,B50 |
| Q58 | A | Single-user authorized local lab, documented threat-model exclusions; future local targets possible. | threat-model.md; B01,B04 |
| Q59 | B | Immutable bounded Blue authorization snapshot incl target, source, operations, scope, budgets, mode, expiry; recheck revocation. | security-design.md; B10,B11 |
| Q60 | B | Reuse MARS authentication, explicit Blue operation permissions; no enterprise roles. | security-design.md; B10,B12,B60 |
| Q61 | A | Separate tightly restricted Docker execution; not an absolute sandbox. | security-design.md; B04,B14 |
| Q62 | B | Local tools; deny unnecessary networking; registered internal communication only. | security-design.md; B04,B06,B60 |
| Q63 | B | Generated tests in isolated candidate environment; trusted verification external/protected, no candidate writes. | security-design.md; B05,B18–B19 |
| Q64 | B | Treat logs as untrusted observations; provenance and corroboration. | threat-model.md; B31–B33 |
| Q65 | B | Sanitized bounded retention; longer protected research/accepted-patch provenance. | security-design.md; B13,B45 |
| Q66 | B | Protected attributable audit and integrity verification; not blockchain. | security-design.md; B13,B23,B60 |
| Q67 | A | Block/quarantine affected workflow, suspend dependent work on shared compromise; ordinary errors distinct. | app-flow.md; B42,B60 |
| Q68 | B | Qualified pinned tools and reproducible dependencies; provisioning separate from sessions. | research.md; B02–B06 |
| Q69 | A | Local-only access default; mobile responsive does not enable LAN/remote access. | ui-design.md; B12,B60 |
| Q70 | B | Mandatory negative paths plus successful demonstrations. | evaluation.md; B60–B63 |
| Q71 | B | Overview, Red Team, Blue Team primary navigation; internal Blue areas. | ui-design.md; B12,B50 |
| Q72 | B | Integrated workflow entry in Overview; preserve Red-only entry and Blue setup. | app-flow.md; B40,B50 |
| Q73 | B | Prioritize active sessions, actionable investigations, approvals, history. | ui-design.md; B50 |
| Q74 | B | Context-aware session setup with relevant fields, scope summary and authorization. | app-flow.md; B12,B50 |
| Q75 | B | Separate monitoring and investigations; linked evidence and context. | ui-design.md; B51 |
| Q76 | B | Dedicated deep-linkable investigation workspace with contextual sections. | ui-design.md; B51–B52 |
| Q77 | B | Shared stage indicator, contextual Manual actions and detailed agent activity. | ui-design.md; B41,B51 |
| Q78 | B | Read-only file changes, unified diff, optional wide split diff, references. | ui-design.md; B52 |
| Q79 | B | Filtered approval queue linked to candidate-specific evidence; no bypassing individual review. | ui-design.md; B53 |
| Q80 | B | Reuse MARS Cobalt Command, tokens, primitives and both themes. | ui-design.md; B50–B55 |
| Q81 | B | Few meaningful visualizations from actual data, no invented overall score. | ui-design.md; B54 |
| Q82 | B | Responsive inspection and authorized actions; same security requirements. | ui-design.md; B55 |
| Q83 | B | Context-specific loading/failure/stale/blocked/recovery states; truthful state. | ui-design.md; B50–B55 |
| Q84 | B | Desktop/mobile, both themes, keyboard/accessibility, real persisted data, deep links, refresh recovery and Red regression. | evaluation.md; B55,B63 |
| Q85 | B | Production workflow results, small reproducible experiment harness and exports. | evaluation.md; B70–B72 |
| Q86 | B | Vulnerable, legitimate, secure cases and bounded independent variations. | evaluation.md; B70 |
| Q87 | B | Independently reviewed/frozen ground truth, protected from agents. | evaluation.md; B70 |
| Q88 | B | Separate monitoring event/case-level and confirmed finding/root-cause-level metrics. | evaluation.md; B71 |
| Q89 | B | Pilot then target ten matched runs per mode subject to practical qualification; report repeats versus unique cases. | evaluation.md; B72 |
| Q90 | B | Matched configurations and standardized Manual operator procedure; separate waiting/interventions. | evaluation.md; B72 |
| Q91 | B | Overall in-scope root-cause denominator plus supported-strategy rate; unsupported visible. | evaluation.md; B71 |
| Q92 | B | Stage/end-to-end, queue/human time, relevant CPU/memory, attempts/interventions. | evaluation.md; B54,B71 |
| Q93 | B | Separate controlled failure suite for recovery, cancellation, tool failures, stale approvals, policy violations. | evaluation.md; B60–B63,B72 |
| Q94 | B | Session result summaries and reproducible CSV/JSON exports; same records for aggregates. | evaluation.md; B54,B71 |
| Q95 | B | All three categories, integrated/standalone paths, verification, approvals, isolated commits, combined checks, security and Red compatibility. | evaluation.md; B63,B73 |
| Q96 | B | Report all predefined cases, failures, denominators, limitations, reproducibility; freeze evaluation. | evaluation.md; B72–B73 |
| Q97 | B | Extend existing conventions; cohesive Blue modules, small interfaces, explicit dependencies; no gratuitous files. | code-structure.md; B01,B10–B13 |
| Q98 | B | Dedicated target-only candidate image with trusted build and qualified deps; separate protected assets. | security-design.md; B04 |
| Q99 | B | Qualify additive passive monitoring; disclose gaps, continue supported logging, seek approval for routing changes. | research.md; B06,B32 |
| Q100 | B | Minimal end-to-end vertical slice first; expand categories and workflows after proof. | plan.md; B10–B23 |
| Q101 | B | Combine compatible changes only, aggregate scope and full re-verification, unresolved conflicts explicit. | remediation-policy.md; B43–B44 |
| Q102 | B | Early qualification criteria, simplest justified tools; scope-changing fallbacks require owner approval. | research.md; B01–B07 |
| Q103 | B | Document Red blockers, minimal necessary fix and approval before existing behavior changes; deferred backlog separate. | plan.md; B00,B46,B73 |
| Q104 | B | Coherent traceable Markdown package, review before implementation. | README.md; B00 |

## User stories (grouped; the decision register is normative)
1. As an operator I can start integrated, existing-assessment remediation, or standalone monitoring from a context-aware form, inspect scope, and authorize explicitly (Q1,9,47,59,72,74).
2. As an operator I can see passive monitoring status, source coverage, alert grouping and independent confirmation without equating suspicious traffic with a vulnerability (Q2,10–16,28,64,75).
3. As an operator I can investigate a confirmed finding, see source provenance, root cause and ambiguity, and get guidance if unsupported (Q17–27,31,76).
4. As an operator I can inspect candidate source and generated test changes, see protected verification results, and request a distinct bounded retry (Q21–25,29–30,42,44,78).
5. As a reviewer I can see risk reasons, approve exact verified changes in accordance with mode, reject with reasons, and see accepted versus committed state (Q34–41,79).
6. As a developer I can inspect isolated accepted patches and combined results without changing my working tree or original lab (Q38–39,43,45,98,101).
7. As an operator I can cancel, refresh, recover, review historical sessions and understand blocked or degraded state with no false success (Q48–57,67,83).
8. As a researcher I can evaluate detection separately from remediation, reproduce runs, inspect failure outcomes, export records and compare modes fairly (Q85–96).
9. As a maintainer I can understand module ownership, test interfaces and implement small slices while preserving Red and documenting blockers (Q97–104).
10. As an examiner I can follow real agent progression, see evidence and transparent metrics in a professional responsive interface without accessing raw private data or unrestricted tools (Q8,77,80–84,94–95).

## Out of scope
External/public targets; internet/LAN deployment; automatic merge/push/deploy; LLMs; arbitrary programming languages; arbitrary payloads, commands, paths or target onboarding; IDE; enterprise multi-tenancy; separate research app; broker/cluster; Red redesign or optional cleanup. Future additional registered local targets are a possible later extension, not a present release criterion. Red/Overview improvements outside required additive integration are deferred; see separate backlog.
