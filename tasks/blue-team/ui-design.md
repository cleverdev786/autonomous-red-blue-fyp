# UI design — Cobalt Command extension

## Design read and product rules
Desktop-first security operations workspace, technical operators primary, accessible examiner summaries. Use actual existing MARS tokens/primitives, both themes, no new marketing design or decorative charts. Keep primary navigation Overview / Red Team / Blue Team, existing sidebar/mobile drawer and theme/account controls. Red pages unchanged. Overview additive integrated-workflow action and Blue outcome summary. Design density medium-high, restrained motion, clear hierarchy, functional progress. No fake security score, oversized cards, gradients, neon or decorative animations. Treat illustrative layout as design specification, not live screenshot. Reuse actual components from `dashboard/frontend/src/components/ui`, `ui.tsx`, `tokens.css`; don't invent a new global design system.

Existing tokens from prior source inspection (verify in actual checkout): light canvas #f3f7fc, surface #ffffff, nav #0c1b30, text #14243b, action #2563eb; dark canvas #101318, surface #1a1f27, nav #14181e, text #e1e6ed, action #a9bddb. Retain existing type scale and spacing; extend semantic colors only where needed and contrast-tested. Proposed design guidance: compact table rows ~40–48px, body 13–14px desktop, readable mobile 14–16px, headings 20–24px, spacing 4/8/12/16/24/32; qualify against existing tokens, not global overrides. Tabular numerals for counts/time; monospace code only. Status text + icon, never color alone. Clear active route, focus ring, consistent hover/pressed/disabled/pending states. Respect reduced motion.

## Surface specification
| Surface | Required content and actions |
|---|---|
| Overview extension | New integrated workflow action; actual active workflow/Blue summary with link; preserve Red summary |
| Setup | Context-aware integrated / existing Red / standalone choices; registered target, mode, relevant tests/sources, scope and limits summary, explicit authorization confirmation; validation and disabled reasons |
| Blue workspace | Active sessions, pending approvals, unresolved investigations, recent history; search/filter/sort and clear next action; no redundant giant cards |
| Session detail | Session ID, target/source/mode, authorization/coverage, stage progress, allowed manual actions, cancel and budgets; event history and results |
| Monitoring | Source health/coverage, event counts/timeline only if meaningful, grouped alerts, severity/confidence, time filter, expandable sanitized observations; malformed/dropped indicators |
| Investigation list/detail | Finding, verification status, severity, class, source and remediation state; root cause and evidence links, source analysis, attempts, verification and activity contextual tabs |
| Patch review | Candidate identity, file list and line counts, read-only unified diff, optional split on wide display, source location and strategy, generated test, risk reasons, gate status |
| Verification report | Separate baseline/candidate results, per-gate status/duration/details, legitimate checks, report identity, limitations; failed/inconclusive not passed |
| Approval queue | Candidate-specific review links, risk and reason, waiting time, scope validity; approve/reject/request distinct attempt, high-risk justification; no bulk bypass |
| Integrated results | Red coverage, Blue funnel, independent fixes, combined scope/conflicts, unresolved findings, measured execution/resource results, export |
| Activity/evidence | Chronological attributable audit, stable IDs, filters and protected evidence inspector; redaction/truncation explicit |

## Desktop wireframe (layout, not production rendering)
```
+---------+-------------------------------------------------------------+
| MARS    | Workspace / Blue Team                          Account     |
| Overview| Blue Team                                   + New session  |
| Red Team| Active session: target | mode | monitoring | Open session   |
| Blue    | Investigations | Verified | Awaiting review | Committed    |
|         | Investigations   Remediation   Monitoring   Session history|
|         | Search [____________]  Filter   Sort                        |
|         | Finding       Severity   Remediation state       Updated   |
|         | ...           ...        ...                     ...       |
| theme   | Results / pagination                                       |
+---------+-------------------------------------------------------------+
```
Investigation/candidate detail wide desktop: breadcrumb, title + independent severity/confirmation/remediation statuses; contextual sections; left/main file/diff/evidence (~65–70%) and right review summary (~30–35%); narrow desktop stack as needed. Review panel includes identity, risk dimensions, mandatory gate summary, applicable approval actions, reason entry. No arbitrary editor. Notifications link to durable records, not sole state source. Charts limited to real counts/times, accessible text equivalents, honest denominators, no zero when unknown.

## Mobile and accessibility
Reuse drawer; prioritize rows (name/status/severity) and details; no whole-page horizontal overflow, diff can scroll within labeled region. Sequential summary → evidence/diff → verification → review, preserve same authorization and explicit review. Touch targets and keyboard focus, labels, semantic headings/tables, dialog focus trap/return and Escape, live status announced without noise, accessible error association, contrast/reduced motion. Target WCAG 2.2 AA, verify manually and with axe; do not claim formal compliance from automated scans. Proposed widths 320/390/768/1024/1280/1440/1920; representative light and dark screenshots; check zoom, no clipped controls, real data and all essential states. Responsive does not imply LAN access.

## State matrix
| State | UI treatment |
|---|---|
| Empty | useful explanation and permitted next action |
| Loading/refreshing | skeleton/status preserving context, no fabricated counts |
| Queued/running | actual stage/time, cancellable when allowed; no optimistic completion |
| Degraded/missing source | explicit source status and coverage gaps |
| No findings | no confirmed findings in observed scope, not safe verdict |
| Unconfirmed/ambiguous/unsupported | evidence and reason, permitted confirmation/review guidance |
| Verification failed/inconclusive/blocked | exact gate and next eligible recovery, acceptance unavailable |
| Awaiting review | separate technical pass, risk, approval status |
| Stale/expired | last-known data labelled; reject stale commands; reauthorization path |
| Committing/commit failed | separate accepted state, reconciliation status, no duplicate command |
| Cancelling/cancelled | pending shutdown vs terminal, completed side effects preserved |
| Quarantined | affected workflow and safe explanation, no unsafe continue |
| Recovered/connection loss | persisted revision, stale indicator, retry read without starting execution |
| Completed with limitations | coverage, unresolved reasons, combined subset explicitly labelled |

## Acceptance
Browser checks use actual persisted records as well as clearly labelled synthetic QA. Test deep links/back/refresh, no side effects on navigation, both modes, all review paths, permission errors, responsive and keyboard/axe checks, stale/cancellation/recovery and existing Red regression. Check screenshots and visual hierarchy at representative sizes; avoid generic card spam. B50–B55 and B63. Exact components/layouts remain implementation proposals subject to visual validation; no live frontend inspected in package generation.
