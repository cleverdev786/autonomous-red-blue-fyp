import { ApiRequestError, requestJson } from "../api";
import { isFixtureId } from "../routes";

const endpoint = "/api/blue/monitoring/captures";
export const countLabels = {
  accepted: "Retained", malformed: "Malformed", dropped: "Dropped", duplicates: "Duplicates",
} as const;
type Counts = Record<keyof typeof countLabels, number>;

export type CaptureSummary = {
  session_id: string;
  window_start: string;
  window_end: string;
  source: "application-stdout";
} & (
  { status: "captured"; coverage_reason: null; counts: Counts } |
  { status: "degraded"; coverage_reason: "continuity_unknown"; counts: null } |
  { status: "unavailable"; coverage_reason: "source_unavailable"; counts: null }
);

export const categories = {
  no_signal: "No signal", insufficient_metadata: "Insufficient metadata",
  validation_rejection: "Validation rejection", file_access_denied: "File access denied",
  server_error: "Server error",
} as const;

export type InvestigationGroup = {
  group_id: string;
  category: keyof typeof categories;
  route_name: string | null;
  classification: "no_signal" | "unknown" | "suspicious";
  severity: "none" | "unknown" | "low" | "medium";
  confidence: "unknown" | "low" | "medium";
  verification: "not_applicable" | "unconfirmed";
  observation_ids: string[];
};

export const eventLabels = {
  http_request: "HTTP request",
  validation_event: "Validation event",
  database_event: "Database event",
  file_access_event: "File access event",
  application_error: "Application error",
} as const;

type Observation = {
  observation_id: string;
  observed_at: string;
  event_type?: keyof typeof eventLabels | null;
  status_code?: number | null;
};
export type CaptureReport = CaptureSummary & { observations: Observation[]; groups: InvestigationGroup[] };

function invalid(): never {
  throw new ApiRequestError("schema", "Retained monitoring returned an invalid response.");
}

function isDate(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
}

function validObservation(observation: Observation): boolean {
  if (!isFixtureId(observation?.observation_id) || !isDate(observation.observed_at)) return false;
  const { event_type: event, status_code: status } = observation;
  return (event == null || (typeof event === "string" && Object.hasOwn(eventLabels, event))) &&
    (status == null || (Number.isInteger(status) && status >= 100 && status <= 599));
}

function summary(value: unknown): CaptureSummary {
  const capture = value as CaptureSummary | null;
  if (!capture || !isFixtureId(capture.session_id) || !isDate(capture.window_start) ||
      !isDate(capture.window_end) || capture.source !== "application-stdout") return invalid();
  if (capture.status === "captured" && capture.coverage_reason === null && capture.counts) {
    const counts: Counts = capture.counts;
    if ((Object.keys(countLabels) as (keyof Counts)[]).every(key =>
      Number.isSafeInteger(counts[key]) && counts[key] >= 0)) return capture;
  }
  if (capture.counts === null && (
    (capture.status === "degraded" && capture.coverage_reason === "continuity_unknown") ||
    (capture.status === "unavailable" && capture.coverage_reason === "source_unavailable")
  )) return capture;
  return invalid();
}

export async function listCaptures(signal: AbortSignal): Promise<CaptureSummary[]> {
  const page = await requestJson<{ items: unknown[] }>(endpoint, { signal });
  if (!Array.isArray(page?.items)) return invalid();
  return page.items.map(summary);
}

export async function readCapture(id: string, signal: AbortSignal): Promise<CaptureReport> {
  const report = await requestJson<CaptureReport>(`${endpoint}/${encodeURIComponent(id)}`, { signal });
  const capture = summary(report);
  if (capture.session_id.toLowerCase() !== id.toLowerCase() || !Array.isArray(report.observations) ||
      !Array.isArray(report.groups) || !report.observations.every(validObservation)) return invalid();
  const observationIds = new Set(report.observations.map(item => item.observation_id));
  if (!report.groups.every(group => isFixtureId(group?.group_id) &&
      Object.hasOwn(categories, group.category) &&
      (group.route_name === null || typeof group.route_name === "string") &&
      ["no_signal", "unknown", "suspicious"].includes(group.classification) &&
      ["none", "unknown", "low", "medium"].includes(group.severity) &&
      ["unknown", "low", "medium"].includes(group.confidence) &&
      ["not_applicable", "unconfirmed"].includes(group.verification) &&
      Array.isArray(group.observation_ids) && group.observation_ids.every(item => observationIds.has(item)))) return invalid();
  return report;
}
