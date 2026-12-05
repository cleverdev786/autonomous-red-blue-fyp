import { useEffect, useState } from "react";
import {
  blueInvestigationsPath, blueMonitoringPath, blueResultsPath, blueSessionPath, isFixtureReviewAnchor, type Route,
} from "../routes";
import { ActionButton, EmptyState, LoadingState, Notice } from "../ui";
import { readFixtureSession, readFixtureVerificationReport, type FixtureScope, type FixtureStatus, type FixtureVerificationReport } from "./api";
import { canRetainFixtureRead, FixtureTime, fixtureErrorMessage } from "./BlueSessionViews";
import {
  readFixtureCoverage, readFixtureInvestigations, readFixtureMonitor,
  type FixtureCoverage, type FixtureInvestigations, type FixtureMonitor,
} from "./evidenceApi";
import { InvestigationWorkspace } from "./InvestigationWorkspace";
import { MonitoringView } from "./MonitoringView";
import { FixtureResultsView, type ResultsTelemetry } from "./FixtureResultsView";

type EvidenceView = NonNullable<Route["blueEvidence"]>;
type EvidenceRead =
  | { kind: "loading" | "empty" }
  | { kind: "error"; detail: string }
  | { kind: "monitoring"; monitor: FixtureMonitor; coverage: FixtureCoverage; checkedAt: string; refreshError?: string }
  | { kind: "results"; session: FixtureStatus; report: FixtureVerificationReport; telemetry: ResultsTelemetry | null; checkedAt: string; refreshError?: string }
  | { kind: "investigations"; monitor: FixtureMonitor; report: FixtureInvestigations; mode: FixtureScope["mode"]; checkedAt: string; refreshError?: string };

export function BlueEvidenceNavigation({ sessionId, view, groupId }: {
  sessionId: string; view?: EvidenceView; groupId?: string;
}) {
  const [inReview, setInReview] = useState(false);
  useEffect(() => {
    if (view) return;
    function syncLocation() {
      setInReview(isFixtureReviewAnchor(window.location.hash));
    }
    syncLocation();
    window.addEventListener("hashchange", syncLocation);
    return () => window.removeEventListener("hashchange", syncLocation);
  }, [view]);
  return <nav className="blue-evidence-nav" aria-label="Fixture session navigation">
    <a href={blueSessionPath(sessionId)} aria-current={!view && !inReview ? "page" : undefined}>Session status</a>
    <a href={blueMonitoringPath(sessionId)} aria-current={view === "monitoring" ? "page" : undefined}>Monitoring</a>
    <a href={blueInvestigationsPath(sessionId)} aria-current={view === "investigations" && !groupId ? "page" : undefined}>
      {groupId ? "All investigations" : "Investigations"}
    </a>
    <a href={`${blueSessionPath(sessionId)}#blue-verification-report`} aria-current={!view && inReview ? "location" : undefined}>
      Candidate review
    </a>
    <a href={blueResultsPath(sessionId)} aria-current={view === "results" ? "page" : undefined}>Results</a>
  </nav>;
}

export function BlueEvidenceWorkspace({ sessionId, view, groupId }: {
  sessionId: string; view: EvidenceView; groupId?: string;
}) {
  const [state, setState] = useState<EvidenceRead>({ kind: "loading" });
  const [refreshing, setRefreshing] = useState(false);
  const loading = refreshing || state.kind === "loading";
  const [revision, setRevision] = useState(0);
  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    async function load(): Promise<EvidenceRead> {
      const status = await readFixtureSession(sessionId, signal);
      const { session } = status;
      const monitor = await readFixtureMonitor(session.session_id, signal);
      if (view === "results") {
        const telemetry = monitor ? {
          monitor,
          coverage: await readFixtureCoverage(session.session_id, signal),
          investigations: await readFixtureInvestigations(session.session_id, signal),
        } : null;
        const report = await readFixtureVerificationReport(session.session_id, signal);
        return { kind: "results", session: status, report, telemetry, checkedAt: new Date().toISOString() };
      }
      if (!monitor) return { kind: "empty" };
      if (view === "monitoring") {
        const coverage = await readFixtureCoverage(session.session_id, signal);
        return { kind: "monitoring", monitor, coverage, checkedAt: new Date().toISOString() };
      }
      const report = await readFixtureInvestigations(session.session_id, signal);
      return { kind: "investigations", monitor, report, mode: session.scope.mode, checkedAt: new Date().toISOString() };
    }
    void load().then(result => {
      if (!signal.aborted) setState(result);
    }).catch(error => {
      if (signal.aborted) return;
      const detail = fixtureErrorMessage(error);
      setState(previous => "checkedAt" in previous && canRetainFixtureRead(error)
        ? { ...previous, refreshError: detail }
        : { kind: "error", detail });
    }).finally(() => {
      if (!signal.aborted) setRefreshing(false);
    });
    return () => controller.abort();
  }, [sessionId, view, revision]);

  return <div className="mars-content blue-fixture-workspace">
    <BlueEvidenceNavigation sessionId={sessionId} view={view} groupId={groupId} />
    <div className="blue-fixture-heading blue-evidence-toolbar">
      <div>
        <p>{view === "results" ? "Isolated fixture session results." :
          "Isolated fixture telemetry. Operational findings and measurements are unavailable."}</p>
        {"checkedAt" in state &&
          <p className="muted">Last read <FixtureTime value={state.checkedAt} /></p>}
      </div>
      <ActionButton variant="secondary" aria-disabled={loading} onClick={() => {
        if (loading) return;
        setRefreshing(true);
        setState(previous => "checkedAt" in previous ? previous : { kind: "loading" });
        setRevision(value => value + 1);
      }}>Refresh evidence</ActionButton>
    </div>
    {loading && <LoadingState label={refreshing ? "Refreshing fixture evidence…" : "Loading fixture evidence…"} />}
    {"checkedAt" in state && state.refreshError && <Notice title="Evidence refresh failed" tone="warning">
      {state.refreshError} Showing the last successful read.
    </Notice>}
    {state.kind === "error" && <Notice title="Fixture evidence unavailable" tone="danger">{state.detail}</Notice>}
    {state.kind === "empty" && <section className="panel">
      <EmptyState title="No fixture monitor" description="This session has no recorded monitor or observation groups." />
    </section>}
    {state.kind === "monitoring" && <MonitoringView monitor={state.monitor} coverage={state.coverage} />}
    {state.kind === "investigations" && <InvestigationWorkspace report={state.report}
      monitor={state.monitor} mode={state.mode} groupId={groupId} />}
    {state.kind === "results" && <FixtureResultsView session={state.session} report={state.report} telemetry={state.telemetry} />}
  </div>;
}
