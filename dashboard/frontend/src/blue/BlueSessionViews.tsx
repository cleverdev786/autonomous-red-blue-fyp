import { useEffect, useState } from "react";
import { ApiRequestError } from "../api";
import { Button } from "../components/ui/button";
import { blueRoute, blueSessionPath, blueSetupPath } from "../routes";
import { EmptyState, LoadingState, Notice } from "../ui";
import { FIXTURE_SNAPSHOT, FIXTURE_TARGET, listFixtureSessions, readFixtureSession, type FixtureStatus } from "./api";

export const statusLabels = { active: "Authorized", expired: "Expired", revoked: "Revoked" } as const;
export const modeLabels = { manual: "Manual", autonomous: "Autonomous" } as const;

export function fixtureErrorMessage(error: unknown) {
  if (error instanceof ApiRequestError) {
    if (error.status === 401) return "Your login expired. Reload to sign in.";
    if (error.status === 403) return "The request or fixture scope was denied. Refresh to check the current state.";
    if (error.status === 404) return "This fixture session is unavailable to the signed-in operator.";
    if (error.status === 409) return "The fixture state changed. Refresh before retrying.";
    if (error.status === 422) return "The fixture scope is invalid.";
  }
  return "The fixture request could not be confirmed. Try again.";
}

export function canRetainFixtureRead(error: unknown) {
  return error instanceof ApiRequestError &&
    (error.kind === "network" || error.kind === "timeout" || error.kind === "schema" || (error.status ?? 0) >= 500);
}

type SessionRead =
  | { kind: "loading" }
  | { kind: "error"; detail: string }
  | { kind: "ready"; records: FixtureStatus[]; exampleSessionId: string | null; checkedAt: string; refreshError?: string };

export function useFixtureSessionRead(sessionId?: string) {
  const [state, setState] = useState<SessionRead>({ kind: "loading" });
  const [refreshing, setRefreshing] = useState(false);
  const [revision, setRevision] = useState(0);
  useEffect(() => {
    const controller = new AbortController();
    const load = sessionId
      ? readFixtureSession(sessionId, controller.signal).then(record => ({ records: [record], exampleSessionId: null }))
      : listFixtureSessions(controller.signal);
    void load.then(page => {
      if (!controller.signal.aborted) setState({ kind: "ready", ...page, checkedAt: new Date().toISOString() });
    }).catch(error => {
      if (controller.signal.aborted) return;
      const detail = fixtureErrorMessage(error);
      setState(previous => previous.kind === "ready" && canRetainFixtureRead(error)
        ? { ...previous, refreshError: detail }
        : { kind: "error", detail });
    }).finally(() => {
      if (!controller.signal.aborted) setRefreshing(false);
    });
    return () => controller.abort();
  }, [sessionId, revision]);
  function refresh() {
    setRefreshing(true);
    setState(previous => previous.kind === "ready" ? previous : { kind: "loading" });
    setRevision(value => value + 1);
  }
  return { state, refresh, refreshing };
}

function authorizedSummary(records: FixtureStatus[]) {
  const count = records.filter(record => record.status === "active").length;
  return `${count} authorized fixture session${count === 1 ? "" : "s"}`;
}

export function FixtureTime({ value, utc = false }: { value: string; utc?: boolean }) {
  return <time dateTime={value}>{new Date(value).toLocaleString(undefined,
    utc ? { timeZone: "UTC", timeZoneName: "short" } : undefined)}</time>;
}

export function BlueOverview() {
  const { state, refresh } = useFixtureSessionRead();
  return <div className="grid gap-6">
    <FixtureOverviewExample loading={state.kind === "loading"}
      sessionId={state.kind === "ready" && !state.refreshError ? state.exampleSessionId : null} />
    <article className="team-card" aria-labelledby="blue-entry-title" aria-busy={state.kind === "loading"}>
      <span className="eyebrow">Isolated fixture console</span>
      <h2 id="blue-entry-title">Blue Team</h2>
      <p>Inspect saved fixture sessions and review the sample verification report.</p>
      {state.kind === "loading" && <LoadingState label="Checking Blue fixture sessions…" />}
      {state.kind === "error" && <>
        <Notice title="Fixture history unavailable" tone="danger">{state.detail}</Notice>
        <Button variant="outline" onClick={refresh}>Retry Blue data</Button>
      </>}
      {state.kind === "ready" && <p role="status">{state.records.length
        ? `${authorizedSummary(state.records)} in the latest ${state.records.length} records.`
        : "No saved fixture sessions."}</p>}
      <div className="blue-fixture-actions">
        <Button asChild><a href={blueRoute.path}>Open Blue Team</a></Button>
        <Button asChild variant="outline"><a href={blueSetupPath}>Preview integrated setup</a></Button>
      </div>
    </article>
  </div>;
}

export function FixtureOverviewExample({ sessionId, loading }: { sessionId: string | null; loading: boolean }) {
  return <article className="team-card" aria-labelledby="fixture-example-title">
    <h2 id="fixture-example-title">Synthetic Red assessment</h2>
    <p>Completed fixture assessment for the demo Store. Its paired Blue session shows a sample review.</p>
    {loading ? <LoadingState label="Checking paired Blue fixture session…" />
      : sessionId ? <Button asChild><a href={blueSessionPath(sessionId)}>Open paired Blue fixture session</a></Button>
      : <p role="status">Paired Blue fixture session unavailable.</p>}
  </article>;
}

export function BlueSetupPreview() {
  return <div className="mars-content blue-fixture-workspace">
    <Notice title="Read-only fixture preview">
      Integrated and Red-linked setup require an operational workflow. A fixture grants zero authority to run security work.
    </Notice>
    <section className="panel" aria-labelledby="blue-setup-paths">
      <h2 id="blue-setup-paths">Setup paths</h2>
      <dl className="blue-fixture-details">
        <dt>Integrated workflow</dt><dd>Unavailable in the fixture console.</dd>
        <dt>Existing Red assessment</dt><dd>Unavailable. This console has no access to Red assessment records.</dd>
        <dt>Standalone Blue fixture</dt><dd>Available with explicit fixture scope confirmation.</dd>
      </dl>
      <h3>Fixture scope</h3>
      <dl className="blue-fixture-details">
        <dt>Target</dt><dd>{FIXTURE_TARGET}</dd>
        <dt>Snapshot</dt><dd>{FIXTURE_SNAPSHOT}</dd>
        <dt>Modes</dt><dd>Manual or Autonomous. Both use fixture data.</dd>
        <dt>Authorization</dt><dd>30-minute fixture grant. Explicit confirmation is required in standalone setup.</dd>
        <dt>Live sources and tests</dt><dd>N/A</dd>
      </dl>
      <Button asChild variant="outline"><a href={`${blueRoute.path}#blue-setup`}>Open standalone fixture setup</a></Button>
    </section>
  </div>;
}

export function FixtureHistory({ records }: { records: FixtureStatus[] }) {
  const [search, setSearch] = useState("");
  const [status, setStatus] = useState("");
  const [oldestFirst, setOldestFirst] = useState(false);
  const query = search.trim().toLowerCase();
  const results = records.filter(record => (!status || record.status === status) &&
    record.session.session_id.toLowerCase().includes(query));
  if (oldestFirst) results.reverse();
  if (!records.length && !query && !status) return <EmptyState title="No fixture sessions"
    description="Use standalone fixture setup to create a saved session." />;
  return <>
    <p>{authorizedSummary(records)} in the latest {records.length} records.</p>
    <div className="blue-fixture-actions blue-fixture-controls">
      <label>Search by session ID<input type="search" value={search} onChange={event => setSearch(event.target.value)} /></label>
      <label>Authorization<select value={status} onChange={event => setStatus(event.target.value)}>
        <option value="">All statuses</option>
        {Object.entries(statusLabels).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
      </select></label>
      <label>Order<select value={oldestFirst ? "oldest" : "newest"} onChange={event => setOldestFirst(event.target.value === "oldest")}>
        <option value="newest">Newest first</option>
        <option value="oldest">Oldest first</option>
      </select></label>
    </div>
    {results.length === 0 ? <EmptyState title="No matching fixture sessions" description="Change the search or authorization filter." />
      : <>
        <p className="muted" role="status">{results.length} of {records.length} sessions shown</p>
        <ul className="blue-history-list" aria-label="Fixture sessions" role="list">
          {results.map(({ session, status }) => <li className="blue-history-row" key={session.session_id}>
            <a href={blueSessionPath(session.session_id)}>{session.session_id}</a>
            <dl>
              <div><dt>Mode</dt><dd>{modeLabels[session.scope.mode]}</dd></div>
              <div><dt>Authorization</dt><dd>{statusLabels[status]}</dd></div>
              <div><dt>Expires</dt><dd><FixtureTime value={session.scope.expires_at} /></dd></div>
            </dl>
          </li>)}
        </ul>
      </>}
  </>;
}
