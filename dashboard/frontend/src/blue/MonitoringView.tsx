import { useEffect, useState } from "react";
import { ActionButton, EmptyState } from "../ui";
import { FixtureTime } from "./BlueSessionViews";
import type { CoverageStatus, FixtureCoverage, FixtureMonitor, FixtureSource, ObservationCounts } from "./evidenceApi";

export const sourceLabels: Record<FixtureSource, string> = {
  "fixture-application": "Application",
  "fixture-server": "Server",
  "fixture-crs": "CRS proxy",
};
export const monitorLabels = { active: "Active", stopped: "Stopped", cancelled: "Cancelled",
  expired: "Expired", revoked: "Revoked" } as const;
export const coverageLabels: Record<CoverageStatus, string> = {
  out_of_scope: "Out of scope",
  missing: "Missing source",
  pending: "Pending",
  available: "Available",
  unavailable: "Unavailable",
  degraded: "Degraded",
  inactive: "Inactive",
};
const coverageReasons: Record<CoverageStatus, string> = {
  out_of_scope: "CRS was outside the selected scope.",
  missing: "CRS was selected, but this fixture has no bound proxy source.",
  pending: "The first proxy read is pending.",
  available: "Proxy observations are available within the recorded scope.",
  unavailable: "The proxy source could not be read.",
  degraded: "Source health or collection gaps limit proxy coverage.",
  inactive: "Monitoring has ended. Retained proxy observations are still available.",
};

export function ObservationTotals({ counts }: { counts: ObservationCounts }) {
  return <dl className="blue-evidence-totals">
    <div><dt>Accepted</dt><dd>{counts.accepted}</dd></div>
    <div><dt>Malformed</dt><dd>{counts.malformed}</dd></div>
    <div><dt>Dropped</dt><dd>{counts.dropped}</dd></div>
    <div><dt>Duplicates</dt><dd>{counts.duplicates}</dd></div>
    <div><dt>Coverage gaps</dt><dd>{counts.coverage_gaps}</dd></div>
  </dl>;
}

export function MonitoringView({ monitor, coverage }: { monitor: FixtureMonitor; coverage: FixtureCoverage }) {
  const proxyUnmeasured = ["out_of_scope", "missing", "pending"].includes(coverage.status);
  const applicationMeasured = monitor.sources["fixture-application"]?.status === "available" ||
    coverage.unlinked_application > 0 || coverage.links.length > 0;
  const [fromDate, setFromDate] = useState("");
  const [throughDate, setThroughDate] = useState("");
  const invalidDates = fromDate && throughDate && Date.parse(fromDate) > Date.parse(throughDate);
  const audits = coverage.audits.filter(audit => {
    const date = new Date(audit.observed_at).toISOString().slice(0, 10);
    return (!fromDate || date >= fromDate) && (!throughDate || date <= throughDate);
  }).sort((left, right) => Date.parse(right.observed_at) - Date.parse(left.observed_at));
  useEffect(() => {
    function selectObservation() {
      if (!window.location.hash.startsWith("#observation-")) return;
      const target = document.getElementById(window.location.hash.slice(1));
      const details = target?.querySelector("details");
      if (!details) return;
      details.open = true;
      details.querySelector("summary")?.focus({ preventScroll: true });
      target?.scrollIntoView({ block: "start" });
    }
    selectObservation();
    window.addEventListener("hashchange", selectObservation);
    return () => window.removeEventListener("hashchange", selectObservation);
  }, []);
  return <>
    <div className="blue-evidence-grid">
      <section className="panel" aria-labelledby="blue-monitor-sources">
        <div className="blue-fixture-heading">
          <h2 id="blue-monitor-sources">Source progress</h2>
          <span className="blue-evidence-tag">{monitorLabels[monitor.status]}</span>
        </div>
        <p className="muted">Revision {monitor.revision} · Scope expires <FixtureTime value={monitor.expires_at} /></p>
        <ul className="blue-evidence-list">
          {(Object.keys(sourceLabels) as FixtureSource[]).map(source => {
            const progress = monitor.sources[source];
            return <li key={source} className="blue-evidence-row">
              <strong>{sourceLabels[source]}</strong>
              <span>{progress ? `${progress.status[0].toUpperCase()}${progress.status.slice(1)} · Cursor ${progress.cursor}` : "Out of scope"}</span>
            </li>;
          })}
        </ul>
      </section>
      <section className="panel" aria-labelledby="blue-monitor-coverage">
        <div className="blue-fixture-heading">
          <h2 id="blue-monitor-coverage">CRS coverage</h2>
          <span className="blue-evidence-tag">{coverageLabels[coverage.status]}</span>
        </div>
        <p>{coverageReasons[coverage.status]} Direct traffic is outside proxy visibility.</p>
        <dl className="blue-evidence-totals">
          <div><dt>Proxy associations</dt><dd>{proxyUnmeasured ? "N/A" : coverage.links.length}</dd></div>
          <div><dt>Unlinked application observations</dt><dd>{applicationMeasured ? coverage.unlinked_application : "N/A"}</dd></div>
        </dl>
        {proxyUnmeasured ? <p className="muted">Proxy counters are unavailable.</p> : <ObservationTotals counts={coverage.counts} />}
      </section>
    </div>
    <section className="panel" aria-labelledby="blue-proxy-observations">
      <h2 id="blue-proxy-observations">Retained proxy observations</h2>
      {coverage.audits.length === 0 ? <EmptyState title="No retained proxy observations"
        description="Proxy observations appear when the fixture store has a detection-only record." />
        : <>
          <p className="muted">Sanitized detection-only records, newest first.</p>
          <fieldset className="blue-proxy-date-filter">
            <legend>Observation dates (UTC)</legend>
            <div className="blue-fixture-actions blue-fixture-controls">
              <label>From date<input id="blue-proxy-from" type="date" value={fromDate}
                onChange={event => setFromDate(event.target.value)} /></label>
              <label>Through date<input id="blue-proxy-through" type="date" value={throughDate}
                aria-invalid={!!invalidDates} aria-describedby={invalidDates ? "blue-proxy-date-error" : undefined}
                onChange={event => setThroughDate(event.target.value)} /></label>
              <ActionButton variant="secondary" disabled={!fromDate && !throughDate} onClick={() => {
                setFromDate("");
                setThroughDate("");
              }}>Clear date filter</ActionButton>
            </div>
          </fieldset>
          {invalidDates ? <p id="blue-proxy-date-error" role="alert">Enter an end date on or after the start date.</p>
            : <p className="muted" role="status">{audits.length} of {coverage.audits.length} observations shown</p>}
          {!invalidDates && (audits.length === 0 ? <EmptyState title="No matching proxy observations"
            description="Change or clear the observation dates." /> : <ul className="blue-evidence-list">
            {audits.map(audit => <li key={audit.observation_id} id={`observation-${audit.observation_id}`}>
              <details className="blue-evidence-disclosure">
                <summary>HTTP {audit.status_code} · <FixtureTime value={audit.observed_at} utc /></summary>
                <dl className="blue-fixture-details">
                  <dt>Observation ID</dt><dd>{audit.observation_id}</dd>
                  <dt>Runtime</dt><dd>{audit.runtime_id}</dd>
                  <dt>Rule IDs</dt><dd>{audit.rule_ids.join(", ") || "None recorded"}</dd>
                </dl>
              </details>
            </li>)}
          </ul>)}
        </>}
    </section>
  </>;
}
