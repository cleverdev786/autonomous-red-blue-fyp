import { ApiRequestError, requestJson } from "../api";
import { isFixtureId } from "../routes";

export const FIXTURE_TARGET = "blue-fixture";
export const FIXTURE_SNAPSHOT = "blue-fixture-v1";
const SESSIONS = "/api/blue/sessions";
export const fixtureSessionEndpoint = (id: string) => `${SESSIONS}/${encodeURIComponent(id)}`;

export type FixtureScope = {
  target_id: typeof FIXTURE_TARGET;
  source_snapshot: typeof FIXTURE_SNAPSHOT;
  mode: "manual" | "autonomous";
  expires_at: string;
};
type FixtureSession = { session_id: string; fixture_only: true; scope: FixtureScope };
export type FixtureStatus = {
  session: FixtureSession;
  status: "active" | "expired" | "revoked";
  revision: 1 | 2;
};
const gateStatuses = ["fixture_pass", "failed", "inconclusive", "blocked", "cancelled"] as const;
type FixtureGateStatus = typeof gateStatuses[number];
const riskLevels = ["low", "medium", "high"] as const;
type FixtureRejection = { patch_sha256: string; reason: string; rejected_at: string };
const attemptOutcomes = ["rejected", "failed", "inconclusive"] as const;
const unresolvedCodes = ["unsupported", "ambiguous", "no_supported_alternative", "budget_exhausted", "inconclusive"] as const;
export type FixtureAttemptHistory = {
  fixture_only: true;
  root_cause_id: string;
  attempt_limit: number;
  attempts: { patch_sha256: string; outcome: typeof attemptOutcomes[number]; recorded_at: string;
    has_supported_alternative: boolean }[];
  unresolved: { code: typeof unresolvedCodes[number]; guidance: string } | null;
};
export type FixtureVerificationReport = {
  fixture_only: true;
  eligible: false;
  candidate: { paths: string[]; insertions: number; deletions: number; diff: string };
  review: { can_reject: boolean; rejection: FixtureRejection | null };
  attempt_history: FixtureAttemptHistory | null;
  patch_risk: {
    level: typeof riskLevels[number] | null;
    policy_version: string;
    factors: { dimension: string; score: number | null; reason: string }[];
    blocking_gates: string[];
    verification_issue: string | null;
  };
  identity: {
    baseline: { target_id: typeof FIXTURE_TARGET; commit: string; tree: string; source_sha256: string };
    base_commit: string;
    base_tree: string;
    branch_ref: string;
    candidate_tree: string;
    patch_sha256: string;
    generated_tests: { path: string; sha256: string }[];
  };
  gates: {
    gate: string;
    status: FixtureGateStatus;
    reason: string;
    checks: { check_id: string; status: "fixture_pass" | "failed" | "not_run" }[];
  }[];
};

function schemaError(): never {
  throw new ApiRequestError("schema", "Blue fixture API returned an invalid session.");
}

function sessionRecord(value: unknown): FixtureSession {
  const session = value as Partial<FixtureSession> | null;
  const scope = session?.scope;
  if (session?.fixture_only !== true || !isFixtureId(session.session_id) ||
      !scope || scope.target_id !== FIXTURE_TARGET || scope.source_snapshot !== FIXTURE_SNAPSHOT ||
      !["manual", "autonomous"].includes(scope.mode) ||
      typeof scope.expires_at !== "string" || !Number.isFinite(Date.parse(scope.expires_at))) {
    return schemaError();
  }
  return session as FixtureSession;
}

function fixtureStatus(value: unknown): FixtureStatus {
  const view = value as Partial<FixtureStatus> | null;
  if (!view?.status || !["active", "expired", "revoked"].includes(view.status) ||
      view.revision !== (view.status === "revoked" ? 2 : 1)) return schemaError();
  sessionRecord(view.session);
  return view as FixtureStatus;
}

export async function listFixtureSessions(signal?: AbortSignal) {
  const page = await requestJson<{ items: unknown[]; example_session_id?: string | null }>(SESSIONS, { signal });
  const exampleSessionId = page?.example_session_id ?? null;
  if (!Array.isArray(page?.items) || (exampleSessionId !== null && !isFixtureId(exampleSessionId))) {
    return schemaError();
  }
  return { records: page.items.map(fixtureStatus), exampleSessionId };
}

export async function readFixtureSession(id: string, signal?: AbortSignal): Promise<FixtureStatus> {
  const record = fixtureStatus(await requestJson<unknown>(fixtureSessionEndpoint(id), { signal }));
  if (record.session.session_id.toLowerCase() !== id.toLowerCase()) return schemaError();
  return record;
}

function isFixtureRejection(value: unknown, patch: string): value is FixtureRejection {
  const record = value as Partial<FixtureRejection> | null;
  return record?.patch_sha256 === patch && typeof record.reason === "string" &&
    typeof record.rejected_at === "string" && Number.isFinite(Date.parse(record.rejected_at));
}

const isSha256 = (value: unknown) => typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
const isGitObject = (value: unknown) => typeof value === "string" && /^[a-f0-9]{40}$/.test(value);

function isAttemptHistory(history: FixtureAttemptHistory | undefined, rejection: FixtureRejection | null) {
  if (history?.fixture_only !== true || typeof history.root_cause_id !== "string" ||
      !/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,99}$/.test(history.root_cause_id) ||
      ![0, 1, 2, 3].includes(history.attempt_limit) || !Array.isArray(history.attempts) ||
      history.attempts.length > history.attempt_limit ||
      !history.attempts.every(attempt => isSha256(attempt?.patch_sha256) &&
        attemptOutcomes.includes(attempt.outcome) && typeof attempt.has_supported_alternative === "boolean" &&
        typeof attempt.recorded_at === "string" && Number.isFinite(Date.parse(attempt.recorded_at))) ||
      new Set(history.attempts.map(attempt => attempt.patch_sha256)).size !== history.attempts.length) return false;
  if (history.unresolved !== null && (!history.unresolved || !unresolvedCodes.includes(history.unresolved.code) ||
      typeof history.unresolved.guidance !== "string" || !history.unresolved.guidance.trim())) return false;
  return !rejection || history.attempts.some(attempt =>
    attempt.outcome === "rejected" && attempt.patch_sha256 === rejection.patch_sha256 &&
    Date.parse(attempt.recorded_at) === Date.parse(rejection.rejected_at));
}

export async function readFixtureVerificationReport(
  id: string, signal?: AbortSignal,
): Promise<FixtureVerificationReport> {
  const report = await requestJson<Partial<FixtureVerificationReport> | null>(
    `${fixtureSessionEndpoint(id)}/verification-report`, { signal },
  );
  const identity = report?.identity;
  const risk = report?.patch_risk;
  const candidate = report?.candidate;
  const review = report?.review;
  if (report?.fixture_only !== true || report.eligible !== false ||
      !candidate || !Array.isArray(candidate.paths) || candidate.paths.some(path => typeof path !== "string") ||
      !Number.isSafeInteger(candidate.insertions) || candidate.insertions < 0 ||
      !Number.isSafeInteger(candidate.deletions) || candidate.deletions < 0 || typeof candidate.diff !== "string" ||
      typeof review?.can_reject !== "boolean" ||
      !risk || (risk.level !== null && !riskLevels.includes(risk.level)) ||
      typeof risk.policy_version !== "string" || !Array.isArray(risk.factors) || risk.factors.length !== 5 ||
      risk.factors.some(factor => typeof factor?.dimension !== "string" ||
        (factor.score !== null && ![0, 1, 2].includes(factor.score)) || typeof factor.reason !== "string") ||
      !Array.isArray(risk.blocking_gates) || risk.blocking_gates.some(gate => typeof gate !== "string") ||
      (risk.verification_issue !== null && typeof risk.verification_issue !== "string") ||
      identity?.baseline?.target_id !== FIXTURE_TARGET || !isGitObject(identity.baseline.tree) ||
      !isGitObject(identity.baseline.commit) || !isSha256(identity.baseline.source_sha256) ||
      !isGitObject(identity.base_commit) || !isGitObject(identity.base_tree) ||
      typeof identity.branch_ref !== "string" || !isGitObject(identity.candidate_tree) ||
      !isSha256(identity.patch_sha256) || !Array.isArray(identity.generated_tests) ||
      (review.rejection !== null && (review.can_reject || !isFixtureRejection(review.rejection, identity.patch_sha256))) ||
      (report.attempt_history !== null && !isAttemptHistory(report.attempt_history, review.rejection)) ||
      identity.generated_tests.some(test => typeof test?.path !== "string" || !isSha256(test.sha256)) ||
      !Array.isArray(report.gates) || report.gates.length !== 12 ||
      report.gates.some((gate, index) => gate?.gate !== `G${index + 1}` ||
        !gateStatuses.includes(gate.status) || typeof gate.reason !== "string" || !Array.isArray(gate.checks) ||
        gate.checks.some(check => typeof check?.check_id !== "string" ||
          !["fixture_pass", "failed", "not_run"].includes(check.status)))) {
    throw new ApiRequestError("schema", "Blue fixture API returned an invalid verification report.");
  }
  return report as FixtureVerificationReport;
}

async function command(path: string, body: object, signal?: AbortSignal): Promise<unknown> {
  const token = await requestJson<{ csrf_token: string }>("/api/blue/operator/csrf", { signal });
  if (typeof token?.csrf_token !== "string" || !token.csrf_token) return schemaError();
  return requestJson<unknown>(path, {
    method: "POST", signal,
    headers: { "Content-Type": "application/json", "X-Blue-CSRF": token.csrf_token },
    body: JSON.stringify(body),
  });
}

export async function rejectFixtureCandidate(
  id: string, revision: number, patch: string, reason: string, signal?: AbortSignal,
): Promise<FixtureRejection> {
  const record = await command(`${fixtureSessionEndpoint(id)}/verification-report/rejection`, {
    expected_revision: revision, patch_sha256: patch, reason,
  }, signal);
  if (!isFixtureRejection(record, patch)) {
    throw new ApiRequestError("schema", "Blue fixture API returned an invalid rejection.");
  }
  return record;
}

export async function createFixtureSession(
  requestId: string, scope: FixtureScope, signal?: AbortSignal,
): Promise<FixtureSession> {
  return sessionRecord(await command(SESSIONS, { request_id: requestId, confirmed: true, scope }, signal));
}

export async function revokeFixtureSession(
  id: string, revision: number, signal?: AbortSignal,
): Promise<void> {
  await command(`${fixtureSessionEndpoint(id)}/commands`, {
    action: "revoke", expected_revision: revision,
  }, signal);
}
