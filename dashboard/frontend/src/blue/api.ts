import { ApiRequestError, requestJson } from "../api";

export const FIXTURE_TARGET = "blue-fixture";
export const FIXTURE_SNAPSHOT = "blue-fixture-v1";
const SESSIONS = "/api/blue/sessions";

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

function schemaError(): never {
  throw new ApiRequestError("schema", "Blue fixture API returned an invalid session.");
}

function sessionRecord(value: unknown): FixtureSession {
  const session = value as Partial<FixtureSession> | null;
  const scope = session?.scope;
  if (session?.fixture_only !== true || typeof session.session_id !== "string" ||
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

export async function listFixtureSessions(signal?: AbortSignal): Promise<FixtureStatus[]> {
  const page = await requestJson<{ items: unknown[] }>(SESSIONS, { signal });
  if (!Array.isArray(page?.items)) return schemaError();
  return page.items.map(fixtureStatus);
}

export async function readFixtureSession(id: string, signal?: AbortSignal): Promise<FixtureStatus> {
  return fixtureStatus(await requestJson<unknown>(`${SESSIONS}/${encodeURIComponent(id)}`, { signal }));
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

export async function createFixtureSession(
  requestId: string, scope: FixtureScope, signal?: AbortSignal,
): Promise<FixtureSession> {
  return sessionRecord(await command(SESSIONS, { request_id: requestId, confirmed: true, scope }, signal));
}

export async function revokeFixtureSession(
  id: string, revision: number, signal?: AbortSignal,
): Promise<void> {
  await command(`${SESSIONS}/${encodeURIComponent(id)}/commands`, {
    action: "revoke", expected_revision: revision,
  }, signal);
}
