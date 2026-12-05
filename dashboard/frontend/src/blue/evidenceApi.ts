import { ApiRequestError, requestJson } from "../api";
import { isFixtureId } from "../routes";
import { fixtureSessionEndpoint } from "./api";

const sourceStatuses = ["pending", "available", "unavailable"] as const;
const monitorStatuses = ["active", "stopped", "cancelled", "expired", "revoked"] as const;
const coverageStatuses = ["out_of_scope", "missing", ...sourceStatuses, "degraded", "inactive"] as const;
const sourceIds = ["fixture-application", "fixture-server", "fixture-crs"] as const;
const categories = ["no_signal", "insufficient_metadata", "validation_rejection", "file_access_denied",
  "server_error", "proxy_rule_match"] as const;
const origins = ["application", "server", "unknown", "crs"] as const;
const classifications = ["no_signal", "unknown", "suspicious"] as const;
const severities = ["none", "unknown", "low", "medium"] as const;
const confidences = ["unknown", "low", "medium"] as const;
const routeNames = ["health", "login", "search", "documents", "file_read", "other"];
// Match the retained application and CRS caps so a malformed read cannot inflate the evidence view.
const maxApplicationObservations = 512;
const maxProxyObservations = 128;

type SourceStatus = typeof sourceStatuses[number];
export type FixtureSource = typeof sourceIds[number];
export type CoverageStatus = typeof coverageStatuses[number];
export type SourceProgress = { status: SourceStatus; cursor: number };
export type FixtureMonitor = {
  fixture_only: true;
  session_id: string;
  status: typeof monitorStatuses[number];
  revision: number;
  expires_at: string;
  sources: Partial<Record<FixtureSource, SourceProgress>>;
};
const countKeys = ["accepted", "malformed", "dropped", "duplicates", "coverage_gaps"] as const;
export type ObservationCounts = Record<typeof countKeys[number], number>;
type TelemetryLink = { application_id: string; proxy_id: string; attribution_confirmed: false };
type ProxyObservation = { observation_id: string; observed_at: string; runtime_id: string;
  status_code: number; rule_ids: number[]; detection_only: true };
export type FixtureCoverage = {
  status: CoverageStatus;
  application_status: SourceStatus;
  cursor: number;
  counts: ObservationCounts;
  audits: ProxyObservation[];
  links: TelemetryLink[];
  unlinked_application: number;
  direct_traffic_covered: false;
};
export type InvestigationGroup = {
  group_id: string;
  runtime_id: string;
  origin: typeof origins[number];
  route_name: string | null;
  category: typeof categories[number];
  classification: typeof classifications[number];
  severity: typeof severities[number];
  confidence: typeof confidences[number];
  verification: "not_applicable" | "unconfirmed";
  verification_reason: "independent_confirmation_required" | null;
  rule_ids: number[];
  observation_ids: string[];
  observation_count: number;
};
export type FixtureInvestigations = {
  fixture_only: true;
  session_id: string;
  application_progress: SourceProgress;
  application_counts: ObservationCounts;
  crs_status: CoverageStatus;
  crs_counts: ObservationCounts;
  groups: InvestigationGroup[];
  telemetry_links: TelemetryLink[];
};

const isCount = (value: unknown): value is number =>
  typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
const isTime = (value: unknown): value is string =>
  typeof value === "string" && Number.isFinite(Date.parse(value));
const isProgress = (value: SourceProgress | undefined): value is SourceProgress =>
  !!value && sourceStatuses.includes(value.status) && isCount(value.cursor);
const isCounts = (value: ObservationCounts | undefined): value is ObservationCounts =>
  !!value && countKeys.every(key => isCount(value[key]));
const isRules = (value: unknown): value is number[] =>
  Array.isArray(value) && value.length <= 32 && value.every(rule => isCount(rule) && rule > 0 && rule <= 999_999_999);
const isRuntimeId = (value: unknown) => typeof value === "string" && value.length > 0 && value.length <= 128;
const belongsTo = (value: string | undefined, id: string) => isFixtureId(value) && value.toLowerCase() === id.toLowerCase();
const isLink = (link: TelemetryLink | null) => link?.attribution_confirmed === false &&
  isFixtureId(link.application_id) && isFixtureId(link.proxy_id);

function invalid(): never {
  throw new ApiRequestError("schema", "Blue fixture API returned invalid telemetry.");
}

// The caller checks the session owner read before interpreting a missing monitor.
export async function readFixtureMonitor(id: string, signal?: AbortSignal): Promise<FixtureMonitor | null> {
  let monitor: FixtureMonitor | null;
  try {
    monitor = await requestJson<FixtureMonitor | null>(`${fixtureSessionEndpoint(id)}/monitoring`,
      { signal, readNotFoundCode: true });
  } catch (error) {
    if (error instanceof ApiRequestError && error.status === 404 && error.code === "monitor_not_found") return null;
    throw error;
  }
  if (monitor?.fixture_only !== true || !belongsTo(monitor.session_id, id) ||
      !monitorStatuses.includes(monitor.status) || !isCount(monitor.revision) || monitor.revision < 1 ||
      !isTime(monitor.expires_at) || !monitor.sources || typeof monitor.sources !== "object" ||
      Object.keys(monitor.sources).length === 0 ||
      !Object.entries(monitor.sources).every(([source, progress]) =>
        sourceIds.includes(source as FixtureSource) && isProgress(progress))) return invalid();
  return monitor;
}

export async function readFixtureCoverage(id: string, signal?: AbortSignal): Promise<FixtureCoverage> {
  const coverage = await requestJson<FixtureCoverage | null>(`${fixtureSessionEndpoint(id)}/monitoring/coverage`, { signal });
  if (coverage?.direct_traffic_covered !== false || !coverageStatuses.includes(coverage.status) ||
      !sourceStatuses.includes(coverage.application_status) || !isCount(coverage.cursor) ||
      !isCounts(coverage.counts) || !isCount(coverage.unlinked_application) ||
      !Array.isArray(coverage.links) || coverage.links.length > maxProxyObservations || !coverage.links.every(isLink) ||
      coverage.audits?.length > maxProxyObservations ||
      !Array.isArray(coverage.audits) || !coverage.audits.every(audit =>
        audit?.detection_only === true && isFixtureId(audit.observation_id) &&
        isTime(audit.observed_at) && isRuntimeId(audit.runtime_id) &&
        isCount(audit.status_code) && audit.status_code >= 100 && audit.status_code <= 599 &&
        isRules(audit.rule_ids))) return invalid();
  return coverage;
}

function isGroup(group: InvestigationGroup | null) {
  return !!group && isFixtureId(group.group_id) && isRuntimeId(group.runtime_id) &&
    (group.route_name === null || routeNames.includes(group.route_name)) && origins.includes(group.origin) &&
    categories.includes(group.category) && classifications.includes(group.classification) &&
    severities.includes(group.severity) && confidences.includes(group.confidence) &&
    (group.verification === "unconfirmed" ? group.verification_reason === "independent_confirmation_required"
      : group.verification === "not_applicable" && group.verification_reason === null) &&
    isRules(group.rule_ids) && Array.isArray(group.observation_ids) &&
    group.observation_ids.length <= maxApplicationObservations && group.observation_ids.every(isFixtureId) &&
    group.observation_count === group.observation_ids.length;
}

export async function readFixtureInvestigations(id: string, signal?: AbortSignal): Promise<FixtureInvestigations> {
  const report = await requestJson<FixtureInvestigations | null>(`${fixtureSessionEndpoint(id)}/investigations`, { signal });
  if (report?.fixture_only !== true || !belongsTo(report.session_id, id) ||
      !isProgress(report.application_progress) || !isCounts(report.application_counts) ||
      !coverageStatuses.includes(report.crs_status) || !isCounts(report.crs_counts) ||
      !Array.isArray(report.groups) || report.groups.length > maxApplicationObservations + maxProxyObservations ||
      !report.groups.every(isGroup) ||
      !Array.isArray(report.telemetry_links) || report.telemetry_links.length > maxProxyObservations ||
      !report.telemetry_links.every(isLink)) return invalid();
  return report;
}
