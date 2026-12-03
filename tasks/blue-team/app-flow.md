# Application flow

## Routes and navigation (proposed)
Keep `/dashboard/` Overview, `/dashboard/red-team` and `/dashboard/red-team/assessments/:id` unchanged. Add `/dashboard/blue-team`, `/dashboard/blue-team/sessions/:id`, `/dashboard/blue-team/investigations/:id`, `/dashboard/blue-team/candidates/:id`, `/dashboard/workflows/:id`. Contextual tab/query state for monitoring, history, evidence and approvals; one workspace, no extra global History/Settings. Respect actual lightweight resolver, validate opaque IDs, unknown routes show not found. Deep links and back/refresh never start work. Authenticated navigation preserves theme/account controls. Overview adds integrated entry and summary only; Red-only form remains.

## Journey A — integrated workflow
1. Overview → New integrated workflow. Select registered target, mode, allowed tests and monitoring/confirmation/patch permissions; show both Red and Blue scope, budget, risk policy and expiry; no arbitrary input. Review and explicitly authorize both. If either authorization fails, no integrated run starts; no silent partial operation.
2. Create linked workflow, Blue session and Red assessment under admitted capacity. Start passive monitoring before Red traffic if possible; show coverage/degraded state. Red uses existing runtime; Blue collects and triages only. While Red runs, remediation stays blocked; Red-only user entry must not be auto-enrolled.
3. At eligible Red completion, import confirmed findings exactly once per Blue session, preserve receipts and revalidate provenance. Completed-with-limitations retains coverage warnings. Failed/cancelled requires explicit recovery/standalone action. Unknown historical source requires authorized fresh baseline verification.
4. Group evidence into investigations/root causes, run localization; ambiguous → review/unresolved. Confirmed independently supported → generate candidate, verify; unsupported → unresolved guidance. Manual mode exposes next permitted stage; Autonomous schedules it. See [remediation-policy.md](remediation-policy.md).
5. Verified candidate enters risk decision. Manual → approval regardless of risk. Autonomous low-risk may auto-accept only if authorized. Medium/high → candidate-specific review; high requires justification. Rejection reason persists; request another applicable distinct attempt subject to budget. Inconclusive/failed/blocked cannot approve. Approval expiry or mutation invalidates grant.
6. Commit exact accepted change on isolated target branch. UI distinguishes accepted/committing/committed or commit failed/recovery required. No main repo mutation or deployment. Once appropriate member candidates committed, assemble compatible changes and independently verify combined scope; conflicts/partial coverage reported.
7. Results summarize confirmed, localized, generated, verified, accepted, committed, unresolved, combined coverage and resource metrics. Export sanitized records. Clean up owned temporary environments, retain accepted Git/evidence. Final status may be completed with limitations; target baseline remains vulnerable.

## Journey B — existing Red assessment
Blue workspace → New session → remediate existing assessment → filter eligible completed Red records → select findings/target, inspect evidence availability → scope authorization → import/confirm provenance → same common investigation/remediation path as A. Missing/deleted originals: retained authorized copy may be inspected; if insufficient evidence, block/reconfirm under new authorized scope. Failed/cancelled historical source requires explicitly authorized recovery/standalone path. No full Red rerun silently.

## Journey C — standalone defensive monitoring
Blue → New session → Standalone monitoring → choose registered local target and duration/source scope → authorize monitoring (and optional separately explicit bounded confirmation/remediation permissions). Observe legitimate and suspicious events; group by session/runtime/route/class/evidence. Alert ≠ confirmed finding. Request confirmation through orchestrator only if explicitly authorized and registered test available; otherwise unconfirmed with reason. Confirm against snapshot, then same remediation path. Monitoring expiry stops new observation admission; safe bounded completion/cancellation reconciles. No always-on SIEM or arbitrary active probing.

## Stage controls and exceptions
| Event | UI action / state | Backend behavior |
|---|---|---|
| Manual stage ready | Next action (analyze/generate/verify/commit review) | validate state, revision, grant, budget; queue typed job |
| Autonomous next stage | status and cancellation | automatically admit only eligible scoped work |
| No authorized confirmation | explanation and request scope review | no test execution |
| Source mismatch | revalidate under new authorization | invalidate dependent candidate/report/approval |
| Tool/log missing | degraded, show source and coverage | continue independent safe work only; block dependent gates |
| Verification failed | report, retry if supported | no override; consume candidate attempt once |
| Verification inconclusive | missing evidence, recovery action | no acceptance; retry infrastructure only under budget |
| Approval waiting | review queue, expiry | release heavy lab; persist exact candidate/report |
| User cancels | cancelling then terminal | close admission, reconcile in-flight effects; preserve completed commits |
| Crash/connection loss | stale last known view; refresh/recovery | reconcile persisted intent, lease and owned effects; no blind retry |
| Policy violation | blocked/quarantined, reason | stop affected operations; suspend shared dependent work if needed |
| Deletion | explicit eligible history action | preserve linked provenance; block active dependencies; no cascade |
| Reset | confirm precise scope | reset runtime or create fresh snapshot/candidate; never delete accepted branches/evidence |

## Workflow controls and UX constraints
No progress percentage unless derived from known work; show stage, completed checks, queued operations and actual timestamps. Distinguish navigation from execution. Display allowed actions and disabled reasons, but server enforces all state/policy. Candidate detail → diff → report → review; mobile uses sequential sections and explicit review confirmations. Reopen historical session without starting work. Notification center links to exact record; notifications not sole source of truth. Recover stale approvals with fresh scope/report as required, not permanent investigation-wide permission.
