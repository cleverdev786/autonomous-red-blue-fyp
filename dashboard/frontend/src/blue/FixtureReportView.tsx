import { Fragment, type ReactNode } from "react";
import { LoadingState, Notice } from "../ui";
import { FixtureTime } from "./BlueSessionViews";
import type { FixtureAttemptHistory, FixtureVerificationReport } from "./api";

const gateNames = ["Authorization", "Provenance", "Diff scope", "Candidate integrity", "Build and runtime health",
  "Baseline reproduction", "Candidate behavior", "Generated evidence check", "Legitimate behavior",
  "Regression", "Isolation", "Evidence integrity"];
export const gateLabels = { fixture_pass: "Fixture pass", failed: "Failed", inconclusive: "Inconclusive",
  blocked: "Blocked", cancelled: "Cancelled", not_run: "Not run" } as const;
export const unresolvedLabels = { unsupported: "Unsupported pattern", ambiguous: "Ambiguous root cause",
  no_supported_alternative: "No supported alternative", budget_exhausted: "Attempt budget exhausted",
  inconclusive: "Inconclusive verification" } as const;

function sentenceLabel(value: string) {
  return value.replaceAll("_", " ").replace(/^./, character => character.toUpperCase());
}

function CandidatePatch({ candidate, identity }: Pick<FixtureVerificationReport, "candidate" | "identity">) {
  const lines = candidate.diff.split("\n");
  let inHunk = false;
  return <section className="panel blue-patch-panel" aria-labelledby="blue-fixture-diff">
    <div className="blue-fixture-heading">
      <h3 id="blue-fixture-diff" tabIndex={-1}>Candidate patch</h3>
      <span className="blue-patch-totals">{candidate.insertions} added · {candidate.deletions} removed</span>
    </div>
    <dl className="blue-fixture-details blue-patch-identity">
      <dt>Candidate branch</dt><dd><code>{identity.branch_ref}</code></dd>
      <dt>Candidate tree</dt><dd><code>{identity.candidate_tree}</code></dd>
      <dt>Patch SHA-256</dt><dd><code>{identity.patch_sha256}</code></dd>
    </dl>
    <h4>Changed files</h4>
    <ul className="blue-fixture-paths">
      {candidate.paths.map(path => {
        const header = lines.indexOf(`diff --git a/${path} b/${path}`);
        return <li key={path}>{header === -1 ? <code>{path}</code>
          : <a href={`#blue-patch-line-${header}`}><code>{path}</code></a>}</li>;
      })}
    </ul>
    <h4 id="blue-patch-code">Unified fixture diff</h4>
    <pre className="blue-fixture-diff blue-patch-code" role="region" aria-labelledby="blue-patch-code" tabIndex={0}>
      <code>{lines.map((line, index) => {
        const fileHeader = line.startsWith("diff --git ");
        const hunkHeader = line.startsWith("@@ ");
        if (fileHeader || hunkHeader) inHunk = hunkHeader;
        const kind = fileHeader ? "file" : hunkHeader ? "hunk" : !inHunk ? "meta"
          : line.startsWith("+") ? "added" : line.startsWith("-") ? "removed" : "context";
        return <span key={index} id={fileHeader ? `blue-patch-line-${index}` : undefined}
          tabIndex={fileHeader ? -1 : undefined} data-line={kind}>
          {line}{index < lines.length - 1 ? "\n" : ""}
        </span>;
      })}</code>
    </pre>
    <details className="blue-evidence-disclosure blue-patch-sources">
      <summary>Source and generated artifact references</summary>
      <dl className="blue-fixture-details">
        <dt>Fixture target</dt><dd>{identity.baseline.target_id}</dd>
        <dt>Baseline commit</dt><dd><code>{identity.baseline.commit}</code></dd>
        <dt>Baseline tree</dt><dd><code>{identity.baseline.tree}</code></dd>
        <dt>Source snapshot SHA-256</dt><dd><code>{identity.baseline.source_sha256}</code></dd>
        <dt>Candidate base commit</dt><dd><code>{identity.base_commit}</code></dd>
        <dt>Candidate base tree</dt><dd><code>{identity.base_tree}</code></dd>
        {identity.generated_tests.map(test => <Fragment key={test.path}>
          <dt>Generated artifact</dt><dd><code>{test.path}</code></dd>
          <dt>Artifact SHA-256</dt><dd><code>{test.sha256}</code></dd>
        </Fragment>)}
      </dl>
    </details>
  </section>;
}

function FixtureRisk({ risk }: { risk: FixtureVerificationReport["patch_risk"] }) {
  return <section className="panel blue-review-risk" aria-labelledby="blue-patch-risk">
    <div className="blue-fixture-heading">
      <h3 id="blue-patch-risk">Fixture patch risk</h3>
      <span className="blue-evidence-tag">{risk.level ? sentenceLabel(risk.level) : "Unassessed"}</span>
    </div>
    <p className="muted">{risk.policy_version}</p>
    {risk.verification_issue && <p>{sentenceLabel(risk.verification_issue)}</p>}
    {risk.blocking_gates.length > 0 && <p>Blocking gates · {risk.blocking_gates.join(", ")}</p>}
    <details className="blue-evidence-disclosure">
      <summary>Risk factors</summary>
      <dl className="blue-review-factors">
        {risk.factors.map(factor => <div key={factor.dimension}>
          <dt>{sentenceLabel(factor.dimension)} · {factor.score ?? "Unassessed"}</dt>
          <dd>{factor.reason}</dd>
        </div>)}
      </dl>
    </details>
  </section>;
}

type HistoryState = "loading" | "unavailable";

function AttemptHistory({ history, state }: { history: FixtureAttemptHistory | null; state?: HistoryState }) {
  if (state === "loading") return <LoadingState label="Refreshing attempt history…" />;
  if (state === "unavailable") return <Notice title="Attempt history unavailable" tone="warning">
    Refresh the report to read the current case.
  </Notice>;
  if (!history) return <p className="muted">No retained attempt history for this fixture case.</p>;
  return <>
    <p className="blue-attempt-root">Root cause <code>{history.root_cause_id}</code></p>
    <p>{history.attempts.length} of {history.attempt_limit} attempts recorded</p>
    {history.unresolved && <div className="blue-unresolved">
      <strong>Unresolved · {unresolvedLabels[history.unresolved.code]}</strong>
      <p>{history.unresolved.guidance}</p>
    </div>}
    {history.attempts.length > 0 && <ol className="blue-attempts">
      {history.attempts.map(attempt => <li key={attempt.patch_sha256}>
        <strong>{sentenceLabel(attempt.outcome)}</strong>
        <span className="blue-evidence-meta muted"><FixtureTime value={attempt.recorded_at} /></span>
        <span className="blue-evidence-meta">Patch SHA-256</span>
        <code>{attempt.patch_sha256}</code>
      </li>)}
    </ol>}
  </>;
}

function GateOutcomes({ gates }: { gates: FixtureVerificationReport["gates"] }) {
  const passes = gates.filter(gate => gate.status === "fixture_pass").length;
  return <section className="panel blue-gates" aria-labelledby="blue-gate-outcomes">
    <div className="blue-fixture-heading">
      <h3 id="blue-gate-outcomes" tabIndex={-1}>Gate outcomes</h3>
      <span className="blue-evidence-tag">{passes} of {gates.length} fixture passes</span>
    </div>
    <p className="muted">Baseline and candidate execution results are N/A. The gate outcomes and functional checks are preset examples.</p>
    <ul className="blue-evidence-list">
      {gates.map((gate, index) => <li key={gate.gate} className="blue-gate-row">
        <div className="blue-fixture-heading">
          <strong><span className="blue-gate-id">{gate.gate}</span> {gateNames[index]}</strong>
          <span className="blue-evidence-tag blue-gate-status" data-status={gate.status}>{gateLabels[gate.status]}</span>
        </div>
        {gate.status !== "fixture_pass" && <p className="muted">{sentenceLabel(gate.reason)}</p>}
        {gate.checks.length > 0 && <details className="blue-evidence-disclosure blue-gate-checks">
          <summary>Functional checks ({gate.checks.length})</summary>
          <ul className="blue-evidence-list">
            {gate.checks.map(check => <li key={check.check_id} className="blue-fixture-heading">
              <span>{sentenceLabel(check.check_id)}</span>
              <span>{gateLabels[check.status]}</span>
            </li>)}
          </ul>
        </details>}
      </li>)}
    </ul>
  </section>;
}

export function FixtureReportView({ report, decision, historyState }: {
  report: FixtureVerificationReport; decision?: ReactNode; historyState?: HistoryState;
}) {
  return <>
    <Notice title="Operational acceptance disabled" tone="warning">
      This review contains isolated fixture data. Fixture outcomes satisfy zero operational gates.
    </Notice>
    <nav className="blue-evidence-nav blue-review-nav" aria-label="Candidate review sections">
      <a href="#blue-fixture-diff">Patch</a>
      <a href="#blue-gate-outcomes">Gate outcomes</a>
      <a href="#blue-attempt-history">Attempt history</a>
    </nav>
    <div className="blue-review-grid">
      <CandidatePatch candidate={report.candidate} identity={report.identity} />
      <GateOutcomes gates={report.gates} />
      <div className="blue-review-summary">
        <FixtureRisk risk={report.patch_risk} />
        <section className="panel blue-case-review" aria-labelledby="blue-attempt-history">
          <h3 id="blue-attempt-history" tabIndex={-1}>Attempt history</h3>
          <AttemptHistory history={report.attempt_history} state={historyState} />
          {decision}
        </section>
      </div>
    </div>
  </>;
}
