import { useState } from "react";
import { blueInvestigationsPath, blueMonitoringPath } from "../routes";
import { EmptyState, Notice } from "../ui";
import { ObservationTotals, monitorLabels } from "./MonitoringView";
import type { FixtureScope } from "./api";
import type { FixtureInvestigations, FixtureMonitor, InvestigationGroup } from "./evidenceApi";

const categories: Record<InvestigationGroup["category"], string> = {
  no_signal: "No signal",
  insufficient_metadata: "Insufficient metadata",
  validation_rejection: "Validation rejection",
  file_access_denied: "File access denied",
  server_error: "Server error",
  proxy_rule_match: "Proxy rule match",
};
const origins: Record<InvestigationGroup["origin"], string> = {
  application: "Application", server: "Server", crs: "CRS proxy", unknown: "Unknown source",
};
const classifications: Record<InvestigationGroup["classification"], string> = {
  suspicious: "Unconfirmed alert", unknown: "Unclassified observations", no_signal: "No alert signal",
};

function InvestigationDetail({ report, monitor, mode, group }: {
  report: FixtureInvestigations; monitor: FixtureMonitor;
  mode: FixtureScope["mode"]; group: InvestigationGroup;
}) {
  const ids = new Set(group.observation_ids);
  const links = report.telemetry_links.filter(link => ids.has(link.application_id) || ids.has(link.proxy_id));
  const monitoringPath = blueMonitoringPath(report.session_id);
  return <>
    <section className="panel" aria-labelledby="blue-investigation-detail">
      <div className="blue-fixture-heading">
        <h2 id="blue-investigation-detail">{categories[group.category]}</h2>
        <span className="blue-evidence-tag">{classifications[group.classification]}</span>
      </div>
      <dl className="blue-fixture-details">
        <dt>Investigation ID</dt><dd>{group.group_id}</dd>
        <dt>Source</dt><dd>{origins[group.origin]}</dd>
        <dt>Route</dt><dd>{group.route_name ?? "Not recorded"}</dd>
        <dt>Runtime</dt><dd>{group.runtime_id}</dd>
        <dt>Severity</dt><dd className="capitalize">{group.severity}</dd>
        <dt>Confidence</dt><dd className="capitalize">{group.confidence}</dd>
        <dt>Verification</dt><dd>{group.verification === "unconfirmed" ? "Unconfirmed" : "Not applicable"}</dd>
      </dl>
      <Notice title={mode === "manual" ? "Manual stage actions unavailable" : "Autonomous scheduling unavailable"}>
        {group.verification === "unconfirmed"
          ? "Independent confirmation is required before this group can support a finding."
          : "This group records observations without an eligible confirmation step."}
        {" "}Fixture monitoring state is {monitorLabels[monitor.status].toLowerCase()}.
      </Notice>
    </section>
    <section className="panel blue-evidence-references" aria-labelledby="blue-evidence-references">
      <h2 id="blue-evidence-references">Retained observation references</h2>
      <p className="muted">{group.observation_count} observations · Rule IDs {group.rule_ids.join(", ") || "not recorded"}</p>
      {group.observation_ids.length > 0 && <ul className="blue-evidence-ids">
        {group.observation_ids.map(id => <li key={id}>{group.origin === "crs"
          ? <a href={`${monitoringPath}#observation-${id}`}>{id}</a> : id}</li>)}
      </ul>}
      {group.origin !== "crs" && <p className="muted">The group read provides references for application and server records.</p>}
      <h3>Proxy telemetry associations</h3>
      <p className="muted">{links.length ? "Each pair links telemetry without confirming attribution."
        : "No proxy association was retained for this group."}</p>
      {links.length > 0 && <ul className="blue-evidence-ids">{links.map(link =>
        <li key={link.application_id}>
          Application {link.application_id}<br />
          Proxy <a href={`${monitoringPath}#observation-${link.proxy_id}`}>{link.proxy_id}</a>
        </li>)}</ul>}
    </section>
  </>;
}

function InvestigationList({ report, monitor }: { report: FixtureInvestigations; monitor: FixtureMonitor }) {
  const [classification, setClassification] = useState("");
  const [source, setSource] = useState("");
  const alerts = report.groups.filter(group => group.classification === "suspicious");
  const others = report.groups.filter(group => group.classification !== "suspicious");
  const groups = [...alerts, ...others].filter(group => (!classification || group.classification === classification) &&
    (!source || group.origin === source));
  return <>
    <section className="panel" aria-labelledby="blue-investigation-groups">
      <h2 id="blue-investigation-groups">Alerts and observation groups</h2>
      <p className="muted">Alerts indicate suspicious fixture observations. Findings require independent confirmation.</p>
      {report.groups.length === 0 ? <EmptyState title="No retained observation groups"
        description="Check source progress and coverage for this fixture session." /> : <>
        <p>{alerts.length} unconfirmed {alerts.length === 1 ? "alert" : "alerts"} · {others.length} other {others.length === 1 ? "group" : "groups"}</p>
        <div className="blue-fixture-actions blue-fixture-controls">
          <label>Classification<select value={classification} onChange={event => setClassification(event.target.value)}>
            <option value="">All classifications</option>
            {Object.entries(classifications).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
          </select></label>
          <label>Source<select value={source} onChange={event => setSource(event.target.value)}>
            <option value="">All sources</option>
            {Object.entries(origins).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
          </select></label>
        </div>
        <p className="muted" role="status">{groups.length} of {report.groups.length} groups shown</p>
        {groups.length === 0 ? <EmptyState title="No matching groups" description="Change the classification or source filter." />
          : <ul className="blue-evidence-list">
            {groups.map(group => <li key={group.group_id} className="blue-evidence-row">
              <div>
                <a className="blue-evidence-title" href={blueInvestigationsPath(report.session_id, group.group_id)}>
                  {categories[group.category]}
                </a>
                <span className="muted blue-evidence-meta">{origins[group.origin]}
                  {group.route_name && ` · ${group.route_name}`} · {group.observation_count} {group.observation_count === 1 ? "observation" : "observations"}
                </span>
              </div>
              <div>
                <span className="blue-evidence-tag">{classifications[group.classification]}</span>
                <span className="muted blue-evidence-meta">Severity {group.severity} · Confidence {group.confidence}</span>
              </div>
            </li>)}
          </ul>}
      </>}
    </section>
    <section className="panel" aria-labelledby="blue-application-totals">
      <h2 id="blue-application-totals">Application collection totals</h2>
      {monitor.sources["fixture-application"] && report.application_progress.status !== "pending"
        ? <ObservationTotals counts={report.application_counts} />
        : <p className="muted">N/A · {monitor.sources["fixture-application"]
          ? "The first application read is pending." : "Application was outside the selected scope."}</p>}
    </section>
  </>;
}

export function InvestigationWorkspace({ report, monitor, mode, groupId }: {
  report: FixtureInvestigations; monitor: FixtureMonitor; mode: FixtureScope["mode"]; groupId?: string;
}) {
  if (!groupId) return <InvestigationList report={report} monitor={monitor} />;
  const group = report.groups.find(group => group.group_id.toLowerCase() === groupId.toLowerCase());
  return group ? <InvestigationDetail report={report} monitor={monitor} mode={mode} group={group} />
    : <Notice title="Investigation unavailable" tone="danger">
      The current fixture read has no group matching this link. Open the investigation list for retained groups.
    </Notice>;
}
