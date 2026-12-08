import { useEffect, useRef, useState, type MouseEvent } from "react";
import { ApiRequestError, requestJson } from "../api";
import { Button } from "../components/ui/button";
import { blueRoute, importedInvestigationPath, isFixtureId } from "../routes";
import { EmptyState, LoadingState, Notice } from "../ui";

const endpoint = "/api/blue/investigations";
const categories = { sql_injection: "SQL injection", xss: "Cross-site scripting", path_traversal: "Path traversal" };
type ManualReview = {
  operator: string;
  recorded_at: string;
  evidence_revision: string;
  reason: "source_confirmation_unavailable";
};
type Investigation = {
  investigation_id: string;
  assessment_id: string;
  assessment_status: "completed" | "completed_with_limitations";
  finding_id: string;
  target_id: string;
  category: keyof typeof categories;
  status: "source_confirmation_pending";
  evidence_revision: string;
  manual_review: ManualReview | null;
  coverage: { executed: number; eligible: number; coverage_complete: boolean };
  receipts: { receipt_id: string; evidence_sha256: string; request_count: number }[];
};
type ImportList = { items: unknown[] };
type ImportSource = { items: { finding_id: string; category: keyof typeof categories }[]; total: number };
const pageSize = 50;
type Navigate = (event: MouseEvent<HTMLAnchorElement>, path: string) => void;
type ReadState<T> = { value: T } | { error: unknown } | null;
const isIdentifier = (value: unknown): value is string =>
  typeof value === "string" && /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,99}$/.test(value);
const isDigest = (value: unknown): value is string =>
  typeof value === "string" && /^[a-f0-9]{64}$/.test(value);

function investigation(value: unknown): Investigation {
  const item = value as Investigation | null;
  if (!item || !isFixtureId(item.investigation_id) || !isIdentifier(item.assessment_id) ||
      !isIdentifier(item.finding_id) || !isIdentifier(item.target_id) ||
      !Object.hasOwn(categories, item.category) || item.status !== "source_confirmation_pending" ||
      !isDigest(item.evidence_revision) ||
      !["completed", "completed_with_limitations"].includes(item.assessment_status) ||
      !Number.isSafeInteger(item.coverage?.executed) || !Number.isSafeInteger(item.coverage?.eligible) ||
      typeof item.coverage.coverage_complete !== "boolean" || !Array.isArray(item.receipts) ||
      item.receipts.length < 1 || item.receipts.length > 24 ||
      !item.receipts.every(receipt => isIdentifier(receipt?.receipt_id) &&
        isDigest(receipt.evidence_sha256) && Number.isSafeInteger(receipt.request_count))) {
    throw new ApiRequestError("schema", "Invalid investigation.");
  }
  const decision = item.manual_review;
  if (decision !== null && (!decision || typeof decision.operator !== "string" || !decision.operator ||
      typeof decision.recorded_at !== "string" || !Number.isFinite(Date.parse(decision.recorded_at)) ||
      decision.reason !== "source_confirmation_unavailable" || decision.evidence_revision !== item.evidence_revision)) {
    throw new ApiRequestError("schema", "Invalid manual-review disposition.");
  }
  return item;
}

async function readImports(signal: AbortSignal): Promise<Investigation[]> {
  const data = await requestJson<ImportList>(endpoint, { signal });
  if (!Array.isArray(data?.items) || data.items.length > 50) {
    throw new ApiRequestError("schema", "Invalid investigation list.");
  }
  return data.items.map(investigation);
}

async function readCsrf(signal: AbortSignal): Promise<string> {
  const data = await requestJson<{ csrf_token: unknown }>(`${endpoint}/csrf`, { signal });
  if (typeof data?.csrf_token !== "string" || !/^[a-f0-9]{64}$/.test(data.csrf_token)) {
    throw new ApiRequestError("schema", "Invalid import request token.");
  }
  return data.csrf_token;
}

async function readSource(assessmentId: string, offset: number, signal: AbortSignal): Promise<ImportSource> {
  const path = `${endpoint}/from/${encodeURIComponent(assessmentId)}?offset=${offset}`;
  const source = await requestJson<ImportSource>(path, { signal });
  if (!Array.isArray(source?.items) || source.items.length > pageSize ||
      !Number.isSafeInteger(source.total) || source.total < source.items.length ||
      !source.items.every(item => isIdentifier(item?.finding_id) && Object.hasOwn(categories, item.category))) {
    throw new ApiRequestError("schema", "Invalid Red finding list.");
  }
  return source;
}

function useImportRead<T>(load: (signal: AbortSignal) => Promise<T>, key?: string | number) {
  const [state, setState] = useState<ReadState<T>>(null);
  useEffect(() => {
    const controller = new AbortController();
    setState(null);
    void load(controller.signal).then(value => {
      if (!controller.signal.aborted) setState({ value });
    }).catch(error => {
      if (!controller.signal.aborted) setState({ error });
    });
    return () => controller.abort();
  }, [key]); // The caller keys the current read.
  return state;
}

export function ImportedInvestigations({ onNavigate }: { onNavigate: Navigate }) {
  const state = useImportRead(readImports);
  return <section className="team-card">
    <h2 className="text-xl font-semibold">Recent imported investigations</h2>
    {state === null ? <LoadingState label="Loading imported investigations…" />
      : "error" in state ? <Notice title="Imported investigations unavailable" />
      : !state.value.length ? <EmptyState title="No imported investigations"
        description="Choose a confirmed finding from a completed Red assessment to retain its evidence." />
      : <ul>{state.value.map(item => {
        const href = importedInvestigationPath(item.investigation_id);
        return <li className="wrap-anywhere" key={item.investigation_id}>
          <a className="font-medium underline underline-offset-2" href={href} onClick={event => onNavigate(event, href)}>
            {categories[item.category]} · {item.assessment_id} · {item.finding_id}
          </a>
          {item.manual_review && <span className="block text-sm">Unresolved · Referred for manual review</span>}
        </li>;
      })}</ul>}
  </section>;
}

export function ImportRedFinding({ assessmentId, onImported, onNavigate }: {
  assessmentId: string; onImported: (path: string) => void; onNavigate: Navigate;
}) {
  const [offset, setOffset] = useState(0);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  const command = useRef<AbortController | null>(null);
  useEffect(() => () => command.current?.abort(), []);
  const page = useImportRead(
    signal => readSource(assessmentId, offset, signal), offset,
  );

  async function submit(findingId: string) {
    if (command.current) return;
    const controller = new AbortController();
    command.current = controller;
    setPending(true);
    setError("");
    try {
      const csrfToken = await readCsrf(controller.signal);
      const item = investigation(await requestJson(endpoint, {
        method: "POST", signal: controller.signal,
        headers: { "Content-Type": "application/json", "X-Blue-CSRF": csrfToken },
        body: JSON.stringify({ assessment_id: assessmentId, finding_id: findingId }),
      }));
      if (item.assessment_id !== assessmentId || item.finding_id !== findingId) {
        throw new ApiRequestError("schema", "Investigation does not match the selected finding.");
      }
      if (!controller.signal.aborted) onImported(importedInvestigationPath(item.investigation_id));
    } catch (failure) {
      if (!controller.signal.aborted) setError(failure instanceof ApiRequestError && [401, 403].includes(failure.status ?? 0)
        ? "Access denied. Sign in again before retrying."
        : failure instanceof ApiRequestError && [404, 409].includes(failure.status ?? 0)
          ? "This finding is no longer eligible or its Red evidence could not be verified."
          : "The import could not be completed. Try again.");
    } finally {
      command.current = null;
      if (!controller.signal.aborted) setPending(false);
    }
  }

  return <div className="mars-content grid gap-4">
    <a className="w-fit underline" href={blueRoute.path} onClick={event => onNavigate(event, blueRoute.path)}>Back to Blue Team</a>
    <section className="team-card wrap-anywhere">
      <h2 className="text-xl font-semibold">Confirmed findings in {assessmentId}</h2>
      <p>Import one finding to retain its evidence for Blue review. Importing starts no execution.</p>
      {error && <div role="alert"><Notice title={error} tone="danger" /></div>}
      {page === null ? <LoadingState label="Loading confirmed findings…" />
        : "error" in page ? <Notice title="Confirmed findings unavailable">
          Import requires an eligible completed assessment and retained Red evidence.
        </Notice>
        : <>
          {page.value.items.length === 0 ? <EmptyState title="No confirmed findings on this page"
            description="Import requires a confirmed finding with retained evidence." />
            : <ul className="grid gap-3">
              {page.value.items.map(finding => <li className="flex flex-wrap items-center gap-2 border-t border-border pt-2"
                key={finding.finding_id}>
                <span>{categories[finding.category]} · {finding.finding_id}</span>
                <Button type="button" variant="outline" disabled={pending}
                  aria-label={`Import finding ${finding.finding_id}`}
                  onClick={() => void submit(finding.finding_id)}>Import finding</Button>
              </li>)}
            </ul>}
          {pending && <LoadingState label="Importing finding…" />}
          {(offset > 0 || page.value.total > pageSize) &&
            <nav aria-label="Confirmed finding pages" className="flex gap-2">
              <Button type="button" variant="outline" disabled={pending || offset === 0}
                onClick={() => setOffset(Math.max(offset - pageSize, 0))}>Previous</Button>
              <Button type="button" variant="outline" disabled={pending ||
                offset + pageSize >= page.value.total}
                onClick={() => setOffset(offset + pageSize)}>Next</Button>
            </nav>}
        </>}
    </section>
  </div>;
}

export function ImportedInvestigation({ id, onNavigate }: { id: string; onNavigate: Navigate }) {
  const state = useImportRead(async signal => {
    const item = investigation(await requestJson(`${endpoint}/${encodeURIComponent(id)}`, { signal }));
    if (item.investigation_id !== id.toLowerCase()) throw new ApiRequestError("schema", "Mismatched investigation.");
    return item;
  }, id);
  const [recorded, setRecorded] = useState<ManualReview | null>(null);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  const command = useRef<AbortController | null>(null);
  const reviewStatus = useRef<HTMLDivElement>(null);
  useEffect(() => () => command.current?.abort(), []);
  useEffect(() => { if (recorded) reviewStatus.current?.focus(); }, [recorded]);

  async function refer(item: Investigation) {
    if (command.current) return;
    const controller = new AbortController();
    command.current = controller;
    setPending(true);
    setError("");
    try {
      const csrfToken = await readCsrf(controller.signal);
      const result = investigation(await requestJson(
        `${endpoint}/${encodeURIComponent(item.investigation_id)}/manual-review`, {
          method: "POST", signal: controller.signal,
          headers: { "Content-Type": "application/json", "X-Blue-CSRF": csrfToken },
          body: JSON.stringify({ evidence_revision: item.evidence_revision }),
        },
      ));
      if (result.investigation_id !== item.investigation_id ||
          result.evidence_revision !== item.evidence_revision || !result.manual_review) {
        throw new ApiRequestError("schema", "Mismatched manual-review disposition.");
      }
      if (!controller.signal.aborted) setRecorded(result.manual_review);
    } catch (failure) {
      if (!controller.signal.aborted) setError(
        failure instanceof ApiRequestError && failure.status === 409
          ? "The retained evidence has changed. Reload this investigation before retrying."
          : "The referral could not be saved. Try again.",
      );
    } finally {
      command.current = null;
      if (!controller.signal.aborted) setPending(false);
    }
  }

  const item = state && "value" in state ? state.value : null;
  const decision = recorded ?? item?.manual_review;
  return <div className="mars-content grid gap-4">
    <a className="w-fit underline" href={blueRoute.path} onClick={event => onNavigate(event, blueRoute.path)}>Back to Blue Team</a>
    {state === null ? <LoadingState label="Loading imported investigation…" />
      : item === null ? <Notice title="Imported investigation unavailable" />
      : <section className="team-card grid gap-3 wrap-anywhere">
        <h2 className="text-xl font-semibold">{categories[item.category]} · {item.finding_id}</h2>
        <Notice title="Source confirmation pending">
          This investigation retains evidence from Red. Blue remediation remains blocked pending source confirmation.
        </Notice>
        <p>Assessment {item.assessment_id} · {item.target_id}</p>
        <p>{item.coverage.executed} of {item.coverage.eligible} eligible checks executed
          {item.assessment_status === "completed_with_limitations" && " · Completed with limitations"}
          {!item.coverage.coverage_complete && " · Coverage incomplete"}</p>
        <h3 className="font-semibold">Retained receipts</h3>
        <ul className="grid gap-2">
          {item.receipts.map(receipt => <li key={receipt.receipt_id}>
            {receipt.receipt_id} · {receipt.request_count} recorded {receipt.request_count === 1 ? "request" : "requests"}
            <span className="block text-sm">Evidence SHA-256 {receipt.evidence_sha256}</span>
          </li>)}
        </ul>
        {decision ? <div ref={reviewStatus} tabIndex={-1}>
          <h3 className="font-semibold">Unresolved · Referred for manual review</h3>
          <p>Source confirmation unavailable</p>
          <p className="text-sm">{decision.operator} · <time dateTime={decision.recorded_at}>
            {new Date(decision.recorded_at).toLocaleString()}
          </time></p>
        </div> : <div>
          {error && <p role="alert">{error}</p>}
          <Button type="button" variant="outline" disabled={pending} onClick={() => void refer(item)}>
            {pending ? "Recording referral…" : "Refer for manual review"}
          </Button>
        </div>}
      </section>}
  </div>;
}
