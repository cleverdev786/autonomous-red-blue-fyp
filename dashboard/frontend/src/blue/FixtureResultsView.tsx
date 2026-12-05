import { Fragment } from "react";
import { blueInvestigationsPath, blueMonitoringPath, blueSessionPath } from "../routes";
import type { FixtureStatus, FixtureVerificationReport } from "./api";
import { modeLabels, statusLabels } from "./BlueSessionViews";
import type { FixtureCoverage, FixtureInvestigations, FixtureMonitor } from "./evidenceApi";
import { gateLabels, unresolvedLabels } from "./FixtureReportView";
import { coverageLabels } from "./MonitoringView";

export type ResultsTelemetry = { monitor: FixtureMonitor; coverage: FixtureCoverage; investigations: FixtureInvestigations };

const timingMetrics = ["Stage durations", "End-to-end wall time", "Active execution", "Queue delay",
  "Operator and approval waiting", "Retries", "Operational attempts", "Operator interventions"];
const resourceMetrics = ["Resource sampling status", "CPU time", "Peak memory"];
const scopeMetrics = ["Red coverage", "Combined cause coverage", "Combined conflicts", "Combined verification"];
const funnelMetrics = ["Confirmed causes", "Causes with a candidate", "Verified fixes", "Accepted fixes", "Committed fixes"];

function UnavailableMetrics({ labels }: { labels: string[] }) {
  return <dl className="blue-fixture-details">
    {labels.map(label => <Fragment key={label}><dt>{label}</dt><dd>N/A</dd></Fragment>)}
  </dl>;
}

export function FixtureResultsView({ session, report, telemetry }: {
  session: FixtureStatus; report: FixtureVerificationReport; telemetry: ResultsTelemetry | null;
}) {
  const id = session.session.session_id;
  const { groups, application_counts: applicationCounts, application_progress: applicationProgress } =
    telemetry?.investigations ?? {};
  const coverage = telemetry?.coverage;
  const unconfirmed = groups?.filter(group => group.verification === "unconfirmed").length;
  const applicationMeasured = applicationCounts && (applicationProgress?.status === "available" ||
    Object.values(applicationCounts).some(count => count > 0));
  const proxyMeasured = coverage && !["out_of_scope", "missing", "pending"].includes(coverage.status) &&
    (coverage.status === "available" || telemetry.monitor.sources["fixture-crs"]?.status === "available" ||
      Object.values(coverage.counts).some(count => count > 0));
  const gateCount = report.gates.length;
  const fixturePasses = report.gates.filter(gate => gate.status === "fixture_pass").length;
  const otherOutcomes = Object.entries(gateLabels).flatMap(([status, label]) => {
    if (status === "fixture_pass") return [];
    const count = report.gates.filter(gate => gate.status === status).length;
    return count ? [`${count} ${label.toLowerCase()}`] : [];
  });
  const history = report.attempt_history;

  return <div className="blue-results">
    <div className="blue-evidence-grid">
      <section className="panel" aria-labelledby="blue-results-evidence">
        <div className="blue-fixture-heading">
          <h2 id="blue-results-evidence">Retained fixture evidence</h2>
          <span className="blue-evidence-tag">{modeLabels[session.session.scope.mode]} · {statusLabels[session.status]}</span>
        </div>
        <p className="muted">Session <span className="blue-fixture-paths">{id}</span></p>
        {!telemetry && <p>No retained fixture monitor for this session.</p>}
        <dl className="blue-fixture-details">
          <dt>Application observations</dt><dd>{applicationMeasured ? applicationCounts?.accepted : "N/A"}</dd>
          <dt>CRS proxy observations</dt><dd>{proxyMeasured ? coverage?.counts.accepted : "N/A"}</dd>
          <dt>CRS source coverage</dt><dd>{coverage ? coverageLabels[coverage.status] : "N/A"}</dd>
          <dt>Retained observation groups</dt><dd>{groups?.length ?? "N/A"}</dd>
          <dt>Unconfirmed groups</dt><dd>{groups?.length ? `${unconfirmed} of ${groups.length}`
            : groups ? "N/A (0 groups)" : "N/A"}</dd>
        </dl>
        {telemetry && <>
          <p className="muted">Proxy visibility excludes direct traffic.</p>
          <div className="blue-fixture-actions">
            <a href={blueMonitoringPath(id)}>Inspect monitoring</a>
            <a href={blueInvestigationsPath(id)}>Inspect investigations</a>
          </div>
        </>}
      </section>
      <section className="panel" aria-labelledby="blue-results-report">
        <h2 id="blue-results-report">Fixture verification</h2>
        <p className="muted">Preset gate observations grant zero operational gate credit.</p>
        <p className="blue-results-outcome">
          <strong>{gateCount ? `${fixturePasses} of ${gateCount} fixture passes` : "N/A (0 gates)"}</strong>
          {otherOutcomes.length > 0 && <span>{otherOutcomes.join(" · ")}</span>}
        </p>
        <dl className="blue-fixture-details">
          <dt>Retained fixture attempts</dt><dd>{history ? `${history.attempts.length} of ${history.attempt_limit}` : "N/A"}</dd>
          <dt>Review outcome</dt><dd>{report.review.rejection ? "Rejected" : "No recorded rejection"}</dd>
        </dl>
        {history?.unresolved && <div className="blue-unresolved">
          <strong>Unresolved · {unresolvedLabels[history.unresolved.code]}</strong>
          <p>{history.unresolved.guidance}</p>
        </div>}
        <p><a href={`${blueSessionPath(id)}#blue-verification-report`}>Inspect fixture verification report</a></p>
      </section>
    </div>
    <section aria-labelledby="blue-results-operational" className="panel blue-results-operational">
      <h2 id="blue-results-operational">Operational results</h2>
      <p className="muted">This fixture session has no operational measurements. N/A indicates unavailable data.</p>
      <div className="blue-evidence-grid">
        <section aria-labelledby="blue-results-timing">
          <h3 id="blue-results-timing">Timing and operator activity</h3>
          <UnavailableMetrics labels={timingMetrics} />
        </section>
        <section aria-labelledby="blue-results-resources">
          <h3 id="blue-results-resources">Resources</h3>
          <UnavailableMetrics labels={resourceMetrics} />
        </section>
        <section aria-labelledby="blue-results-funnel">
          <h3 id="blue-results-funnel">Remediation funnel</h3>
          <UnavailableMetrics labels={funnelMetrics} />
        </section>
        <section aria-labelledby="blue-results-scope">
          <h3 id="blue-results-scope">Red and combined scope</h3>
          <UnavailableMetrics labels={scopeMetrics} />
        </section>
      </div>
    </section>
  </div>;
}
