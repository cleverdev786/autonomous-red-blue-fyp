import { Fragment, useEffect, useRef, useState } from "react";
import { ApiRequestError } from "../api";
import { blueRoute, blueSessionPath } from "../routes";
import { ActionButton, EmptyState, LoadingState, Notice } from "../ui";
import {
  FIXTURE_SNAPSHOT, FIXTURE_TARGET, createFixtureSession, listFixtureSessions,
  readFixtureSession, readFixtureVerificationReport, rejectFixtureCandidate, revokeFixtureSession,
  type FixtureScope, type FixtureStatus, type FixtureVerificationReport,
} from "./api";

const statusLabels = { active: "Authorized", expired: "Expired", revoked: "Revoked" } as const;

function message(error: unknown): string {
  if (error instanceof ApiRequestError) {
    if (error.status === 401) return "Your login expired. Reload to sign in.";
    if (error.status === 403) return "The request or fixture scope was denied. Refresh to check the current state.";
    if (error.status === 404) return "This fixture session is unavailable to the signed-in operator.";
    if (error.status === 409) return "The fixture state changed. Refresh before retrying.";
    if (error.status === 422) return "The fixture scope is invalid.";
  }
  return "The fixture request could not be confirmed. Try again.";
}

function FixtureReportPanel({ sessionId, revision, busy, run }: {
  sessionId: string;
  revision: number;
  busy: boolean;
  run: (action: (signal: AbortSignal) => Promise<void>) => Promise<void>;
}) {
  const [report, setReport] = useState<FixtureVerificationReport | null>(null);
  const [loadError, setLoadError] = useState("");
  const [reason, setReason] = useState("");
  const [reviewError, setReviewError] = useState("");
  const reviewStatus = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const controller = new AbortController();
    void readFixtureVerificationReport(sessionId, controller.signal).then(result => {
      if (!controller.signal.aborted) setReport(result);
    }).catch(error => {
      if (!controller.signal.aborted) setLoadError(message(error));
    });
    return () => controller.abort();
  }, [sessionId]);

  return <section className="panel" aria-labelledby="blue-verification-report">
    <h2 id="blue-verification-report">Fixture verification report</h2>
    {loadError ? <Notice title="Fixture report unavailable" tone="danger">{loadError}</Notice>
      : !report ? <LoadingState label="Loading fixture report…" /> : <>
        <Notice title="Operational acceptance disabled" tone="warning">
          This example shows preset outcomes for illustration. Fixture outcomes satisfy zero operational gates.
        </Notice>
        <dl className="blue-fixture-details">
          <dt>Baseline tree</dt><dd><code>{report.identity.baseline.tree}</code></dd>
          <dt>Candidate branch</dt><dd><code>{report.identity.branch_ref}</code></dd>
          <dt>Candidate tree</dt><dd><code>{report.identity.candidate_tree}</code></dd>
          <dt>Patch SHA-256</dt><dd><code>{report.identity.patch_sha256}</code></dd>
          {report.identity.generated_tests.map(test => <Fragment key={test.path}>
            <dt>Generated artifact</dt><dd><code>{test.path}</code><br/><code>{test.sha256}</code></dd>
          </Fragment>)}
        </dl>
        <h3 id="blue-fixture-diff">Fixture candidate diff</h3>
        <p>{report.candidate.insertions} added · {report.candidate.deletions} removed</p>
        <ul className="blue-fixture-paths">
          {report.candidate.paths.map(path => <li key={path}><code>{path}</code></li>)}
        </ul>
        <pre className="blue-fixture-diff" role="region" aria-labelledby="blue-fixture-diff" tabIndex={0}>
          <code>{report.candidate.diff}</code>
        </pre>
        <h3>Fixture patch risk</h3>
        <p>{report.patch_risk.level ?? "Unassessed"} · {report.patch_risk.policy_version}</p>
        {report.patch_risk.verification_issue && <p>{report.patch_risk.verification_issue}</p>}
        {report.patch_risk.blocking_gates.length > 0 &&
          <p>Blocking gates · {report.patch_risk.blocking_gates.join(", ")}</p>}
        <dl className="blue-fixture-details">
          {report.patch_risk.factors.map(factor => <Fragment key={factor.dimension}>
            <dt>{factor.dimension.replaceAll("_", " ")}</dt>
            <dd>{factor.score ?? "Unassessed"} · {factor.reason}</dd>
          </Fragment>)}
        </dl>
        <dl className="blue-fixture-details">
          {report.gates.map(gate => <Fragment key={gate.gate}>
            <dt>{gate.gate}</dt><dd>
              {gate.status === "fixture_pass" ? "Fixture pass" : `${gate.status} · ${gate.reason.replaceAll("_", " ")}`}
              {gate.checks.length > 0 && <details>
                <summary>Functional checks ({gate.checks.length})</summary>
                <ul>{gate.checks.map(check => <li key={check.check_id}>
                  {check.check_id.replaceAll("_", " ")} · {check.status.replaceAll("_", " ")}
                </li>)}</ul>
              </details>}
            </dd>
          </Fragment>)}
        </dl>
        <h3>Review decision</h3>
        <p className="muted">Retry is unavailable until attempt controls are in place.</p>
        <div role="status" ref={reviewStatus} tabIndex={-1}>
          {report.review.rejection && <>
            <p><strong>Fixture candidate rejected</strong></p>
            <p className="blue-fixture-reason">{report.review.rejection.reason}</p>
          </>}
        </div>
        {reviewError && <Notice title="Fixture rejection failed" tone="danger">{reviewError}</Notice>}
        {report.review.can_reject ? <form className="blue-fixture-form" onSubmit={event => {
          event.preventDefault();
          if (!reason.trim()) return;
          setReviewError("");
          void run(async signal => {
            try {
              const rejection = await rejectFixtureCandidate(sessionId, revision, report.identity.patch_sha256, reason, signal);
              if (!signal.aborted) {
                setReport({ ...report, review: { can_reject: false, rejection } });
                reviewStatus.current?.focus();
              }
            } catch (error) {
              if (!signal.aborted) setReviewError(message(error));
            }
          });
        }}>
          <label htmlFor="blue-fixture-rejection">Rejection reason</label>
          <textarea id="blue-fixture-rejection" rows={3} maxLength={300} required disabled={busy}
            value={reason} onChange={event => setReason(event.target.value)} />
          <ActionButton type="submit" variant="secondary" disabled={busy || !reason.trim()}>
            Reject fixture candidate
          </ActionButton>
        </form> : !report.review.rejection && <p>Fixture rejection is unavailable for this session.</p>}
      </>}
  </section>;
}

export function BlueWorkspace({ sessionId, onNavigate }: {
  sessionId?: string; onNavigate: (path: string) => void;
}) {
  const [records, setRecords] = useState<FixtureStatus[] | null>(null);
  const [refresh, setRefresh] = useState(0);
  const [readError, setReadError] = useState("");
  const [commandError, setCommandError] = useState("");
  const [busy, setBusy] = useState(false);
  const [mode, setMode] = useState<FixtureScope["mode"]>("manual");
  const [confirmed, setConfirmed] = useState(false);
  const pendingSetup = useRef<{ id: string; scope: FixtureScope } | null>(null);
  const command = useRef<AbortController | null>(null);
  const current = records?.[0];

  useEffect(() => {
    const controller = new AbortController();
    const load = sessionId
      ? readFixtureSession(sessionId, controller.signal).then(record => [record])
      : listFixtureSessions(controller.signal);
    void load.then(result => {
      if (!controller.signal.aborted) setRecords(result);
    }).catch(error => {
      if (!controller.signal.aborted) setReadError(message(error));
    });
    return () => controller.abort();
  }, [sessionId, refresh]);

  useEffect(() => () => command.current?.abort(), []);

  function refreshStatus() {
    setRecords(null);
    setReadError("");
    setRefresh(value => value + 1);
  }

  async function run(action: (signal: AbortSignal) => Promise<void>) {
    if (command.current) return;
    const controller = new AbortController();
    command.current = controller;
    setBusy(true);
    setCommandError("");
    try {
      await action(controller.signal);
    } catch (error) {
      if (!controller.signal.aborted) setCommandError(message(error));
    } finally {
      command.current = null;
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return <>
    <p className="muted">Fixture sessions use isolated state. Execution is disabled.</p>
    {!sessionId && !readError && records && <section className="panel" aria-labelledby="blue-setup">
      <h2 id="blue-setup">Authorize a fixture session</h2>
      <form className="blue-fixture-form" onSubmit={event => {
        event.preventDefault();
        if (!confirmed) return;
        void run(async signal => {
          if (pendingSetup.current && Date.parse(pendingSetup.current.scope.expires_at) <= Date.now()) {
            pendingSetup.current = null;
          }
          const setup = pendingSetup.current ??= {
            id: crypto.randomUUID(),
            scope: { target_id: FIXTURE_TARGET, source_snapshot: FIXTURE_SNAPSHOT, mode,
              expires_at: new Date(Date.now() + 30 * 60 * 1000).toISOString() },
          };
          const session = await createFixtureSession(setup.id, setup.scope, signal);
          if (!signal.aborted) onNavigate(blueSessionPath(session.session_id));
        });
      }}>
        <p>Target <code>{FIXTURE_TARGET}</code> · Snapshot <code>{FIXTURE_SNAPSHOT}</code> · 30 minutes</p>
        <label htmlFor="blue-mode">Mode</label>
        <select id="blue-mode" value={mode} disabled={busy} onChange={event => {
          pendingSetup.current = null;
          setMode(event.target.value === "autonomous" ? "autonomous" : "manual");
        }}>
          <option value="manual">Manual</option>
          <option value="autonomous">Autonomous</option>
        </select>
        <label className="blue-fixture-confirm">
          <input type="checkbox" checked={confirmed} required disabled={busy}
            onChange={event => setConfirmed(event.target.checked)} />
          I authorize this fixture scope.
        </label>
        <ActionButton type="submit" disabled={!confirmed || busy}>
          {busy ? "Authorizing…" : "Authorize fixture session"}
        </ActionButton>
      </form>
    </section>}
    {commandError && <Notice title="Fixture command failed" tone="danger">{commandError}</Notice>}
    <section className="panel" aria-labelledby="blue-status">
      <div className="blue-fixture-heading">
        <h2 id="blue-status">{sessionId ? "Session status" : "Recent fixture sessions"}</h2>
        <ActionButton variant="secondary" disabled={busy || (!records && !readError)}
          onClick={refreshStatus}>Refresh status</ActionButton>
      </div>
      {sessionId && <a href={blueRoute.path}>All fixture sessions</a>}
      {readError ? <Notice title="Fixture status unavailable" tone="danger">{readError}</Notice>
        : !records ? <LoadingState label="Loading fixture status…" />
        : sessionId && current ? <>
          <dl className="blue-fixture-details">
            <dt>Authorization</dt><dd>{statusLabels[current.status]}</dd>
            <dt>Revision</dt><dd>{current.revision}</dd>
            <dt>Session</dt><dd><code>{current.session.session_id}</code></dd>
            <dt>Target</dt><dd>{current.session.scope.target_id}</dd>
            <dt>Snapshot</dt><dd>{current.session.scope.source_snapshot}</dd>
            <dt>Mode</dt><dd>{current.session.scope.mode}</dd>
            <dt>Expires</dt><dd><time dateTime={current.session.scope.expires_at}>
              {new Date(current.session.scope.expires_at).toLocaleString()}
            </time></dd>
          </dl>
          {current.status === "active" && <ActionButton variant="secondary" disabled={busy}
            onClick={() => { void run(async signal => {
              await revokeFixtureSession(sessionId, current.revision, signal);
              if (!signal.aborted) refreshStatus();
            }); }}>{busy ? "Revoking…" : "Revoke fixture scope"}</ActionButton>}
        </> : records.length ? <ul className="blue-fixture-list">{records.map(record =>
          <li key={record.session.session_id}><a href={blueSessionPath(record.session.session_id)}>
            {record.session.session_id}</a> <span>{statusLabels[record.status]}</span></li>)}</ul>
        : <EmptyState title="No fixture sessions" description="Authorize a fixture scope to create a session." />}
    </section>
    {sessionId && current?.session.session_id === sessionId && !readError &&
      <FixtureReportPanel key={`${sessionId}:${refresh}`} sessionId={sessionId} revision={current.revision}
        busy={busy} run={run} />}
  </>;
}
