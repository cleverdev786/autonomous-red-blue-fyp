import { useEffect, useRef, useState } from "react";
import { Button } from "../components/ui/button";
import { blueRoute, blueSessionPath, blueSetupPath } from "../routes";
import { ActionButton, LoadingState, Notice } from "../ui";
import {
  FIXTURE_SNAPSHOT, FIXTURE_TARGET, createFixtureSession,
  revokeFixtureSession, type FixtureScope,
} from "./api";
import { FixtureHistory, FixtureTime, fixtureErrorMessage, modeLabels, statusLabels, useFixtureSessionRead } from "./BlueSessionViews";
import { BlueEvidenceNavigation } from "./BlueEvidenceWorkspace";
import { FixtureReportPanel } from "./FixtureReportPanel";

export function BlueWorkspace({ sessionId, onNavigate }: {
  sessionId?: string; onNavigate: (path: string) => void;
}) {
  const { state, refresh, refreshing } = useFixtureSessionRead(sessionId);
  const [commandError, setCommandError] = useState("");
  const [busy, setBusy] = useState(false);
  const [mode, setMode] = useState<FixtureScope["mode"]>("manual");
  const [confirmed, setConfirmed] = useState(false);
  const pendingSetup = useRef<{ id: string; scope: FixtureScope } | null>(null);
  const command = useRef<AbortController | null>(null);
  const current = state.kind === "ready" ? state.records[0] : undefined;

  const statusLoading = refreshing || state.kind === "loading";
  const scopeCurrent = state.kind === "ready" && !refreshing && !state.refreshError;

  useEffect(() => () => command.current?.abort(), []);

  async function run(action: (signal: AbortSignal) => Promise<void>) {
    if (command.current) return;
    const controller = new AbortController();
    command.current = controller;
    setBusy(true);
    setCommandError("");
    try {
      await action(controller.signal);
    } catch (error) {
      if (!controller.signal.aborted) setCommandError(fixtureErrorMessage(error));
    } finally {
      command.current = null;
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return <div className="mars-content blue-fixture-workspace">
    {sessionId && current && <BlueEvidenceNavigation sessionId={sessionId} />}
    <div className="blue-fixture-heading">
      <p>Isolated fixture records and preset outcomes. Operational execution and approval are unavailable.</p>
      {!sessionId && <Button asChild variant="outline"><a href={blueSetupPath}>Preview setup paths</a></Button>}
    </div>
    {commandError && <Notice title="Fixture command failed" tone="danger">{commandError}</Notice>}
    <section className="panel" aria-labelledby="blue-status" aria-busy={statusLoading}>
      <div className="blue-fixture-heading">
        <h2 id="blue-status">{sessionId ? "Session status" : "Fixture session history"}</h2>
        {/* Keep keyboard focus on Refresh across the loading and retry states. */}
        <ActionButton variant="secondary" aria-disabled={busy || statusLoading}
          onClick={() => { if (!busy && !statusLoading) refresh(); }}>Refresh status</ActionButton>
      </div>
      {sessionId && <a href={blueRoute.path}>All fixture sessions</a>}
      {state.kind === "error" ? <Notice title="Fixture status unavailable" tone="danger">{state.detail}</Notice>
        : state.kind === "loading" ? <LoadingState label="Loading fixture status…" />
        : <>
          {refreshing && <LoadingState label="Refreshing fixture status…" />}
          {state.refreshError && <Notice title="Status refresh failed" tone="warning">
            {state.refreshError} Showing the last successful read.
          </Notice>}
          <p className="blue-fixture-checked muted">Status as of <FixtureTime value={state.checkedAt} /></p>
          {sessionId && current ? <>
            <dl className="blue-fixture-details">
              <dt>Authorization</dt><dd>{statusLabels[current.status]}</dd>
              <dt>Revision</dt><dd>{current.revision}</dd>
              <dt>Session ID</dt><dd>{current.session.session_id}</dd>
              <dt>Target</dt><dd>{current.session.scope.target_id}</dd>
              <dt>Snapshot</dt><dd>{current.session.scope.source_snapshot}</dd>
              <dt>Mode</dt><dd>{modeLabels[current.session.scope.mode]}</dd>
              <dt>Expires</dt><dd><FixtureTime value={current.session.scope.expires_at} /></dd>
              <dt>Operational results</dt><dd>N/A</dd>
            </dl>
            {current.status === "active" && <ActionButton variant="secondary" disabled={busy || !scopeCurrent}
              onClick={() => { void run(async signal => {
                await revokeFixtureSession(sessionId, current.revision, signal);
                if (!signal.aborted) refresh();
              }); }}>{busy ? "Revoking…" : "Revoke fixture scope"}</ActionButton>}
          </> : <FixtureHistory records={state.records} />}
        </>}
    </section>
    {!sessionId && <section className="panel" aria-labelledby="blue-setup">
      <h2 id="blue-setup">Standalone fixture setup</h2>
      {state.kind !== "ready" ? <p className="muted">Fixture status must be available before authorization.</p> :
      <form className="blue-fixture-form" onSubmit={event => {
        event.preventDefault();
        if (!confirmed || !scopeCurrent) return;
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
        <ActionButton type="submit" disabled={!confirmed || busy || !scopeCurrent}>
          {busy ? "Authorizing…" : "Authorize fixture session"}
        </ActionButton>
      </form>}
    </section>}
    {sessionId && current &&
      <FixtureReportPanel key={current.status} sessionId={current.session.session_id} revision={current.revision}
        busy={busy} scopeCurrent={scopeCurrent && current.status === "active"} run={run} />}
  </div>;
}
