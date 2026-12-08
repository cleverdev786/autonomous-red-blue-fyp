import { useEffect, useState, type MouseEvent } from "react";
import { ApiRequestError } from "../api";
import { Button } from "../components/ui/button";
import { blueRoute, retainedMonitoringPath } from "../routes";
import { EmptyState, LoadingState, Notice } from "../ui";
import { categories, countLabels, eventLabels, listCaptures, readCapture, type CaptureSummary,
  type CaptureReport, type InvestigationGroup, dismissalReasons, dismissInvestigation, readDismissal,
  type DismissalReason, type DismissalReview } from "./retainedMonitoringApi";

type Navigate = (event: MouseEvent<HTMLAnchorElement>, path: string) => void;
type State = { kind: "loading" | "missing" | "denied" | "unavailable" }
  | { kind: "history"; items: CaptureSummary[] }
  | { kind: "report"; report: CaptureReport };

const coverage = { captured: "Snapshot retained", degraded: "Degraded coverage", unavailable: "Source unavailable" };
const classifications = { no_signal: "No signal", unknown: "Unknown", suspicious: "Suspicious" };
const timestamp = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "medium" });
const formatTime = (value: string) => timestamp.format(new Date(value));

export function RetainedMonitoring({ captureId, groupId, onNavigate }: {
  captureId?: string; groupId?: string; onNavigate: Navigate;
}) {
  const [state, setState] = useState<State>({ kind: "loading" });
  const [retry, setRetry] = useState(0);
  useEffect(() => {
    const controller = new AbortController();
    const load = captureId ? readCapture(captureId, controller.signal).then(report => ({ kind: "report", report } as const))
      : listCaptures(controller.signal).then(items => ({ kind: "history", items } as const));
    void load.then(result => {
      if (!controller.signal.aborted) setState(result);
    }).catch(error => {
      if (controller.signal.aborted) return;
      const status = error instanceof ApiRequestError ? error.status : undefined;
      setState({ kind: status === 404 ? "missing" : status === 401 || status === 403 ? "denied" : "unavailable" });
    });
    return () => controller.abort();
  }, [captureId, retry]);

  const back = groupId ? retainedMonitoringPath(captureId) : captureId ? retainedMonitoringPath() : blueRoute.path;
  const group = state.kind === "report" && groupId ? state.report.groups.find(
    item => item.group_id.toLowerCase() === groupId.toLowerCase()) : undefined;
  return <div className="mars-content grid gap-5">
    <a className="w-fit underline underline-offset-2" href={back} onClick={event => onNavigate(event, back)}>
      {groupId ? "Back to capture" : captureId ? "All captures" : "Blue Team"}
    </a>
    {state.kind === "loading" && <LoadingState label="Loading retained monitoring…" />}
    {state.kind === "denied" && <Notice title="Monitoring access denied">Sign in again to review captures.</Notice>}
    {state.kind === "unavailable" && <Notice title="Retained monitoring unavailable" tone="danger">
      <Button type="button" variant="outline" onClick={() => {
        document.getElementById("main-content")?.focus();
        setState({ kind: "loading" });
        setRetry(value => value + 1);
      }}>Retry</Button>
    </Notice>}
    {state.kind === "missing" && <EmptyState title="Capture unavailable" description="This capture is unavailable to your account." />}
    {state.kind === "history" && (state.items.length ? <section className="team-card min-w-0">
      <h2 className="text-lg font-semibold">Retained captures</h2>
      <ul role="list" className="grid gap-3">
        {state.items.map(item => {
          const path = retainedMonitoringPath(item.session_id);
          return <li key={item.session_id} className="grid gap-1 border-t border-border pt-3">
            <a className="w-fit font-medium underline underline-offset-2" href={path} onClick={event => onNavigate(event, path)}>
              Store capture ending {formatTime(item.window_end)}
            </a>
            <span className="text-sm text-muted-foreground">
              {coverage[item.status]}{item.counts && ` · ${item.counts.accepted} retained observations`}
            </span>
          </li>;
        })}
      </ul>
    </section> : <EmptyState title="No retained captures" description="Host-authorized Store stdout captures appear here after collection." />)}
    {state.kind === "report" && <>
      <CaptureCoverage capture={state.report} />
      {groupId ? group
        ? <Investigation group={group} report={state.report} />
        : <EmptyState title="Investigation unavailable" description="This group is unavailable in the retained capture." />
        : <InvestigationGroups report={state.report} onNavigate={onNavigate} />}
    </>}
  </div>;
}

function InvestigationGroups({ report, onNavigate }: { report: CaptureReport; onNavigate: Navigate }) {
  const [suspiciousOnly, setSuspiciousOnly] = useState(false);
  const groups = suspiciousOnly ? report.groups.filter(group => group.classification === "suspicious") : report.groups;
  return <section className="team-card min-w-0">
    <h2 className="text-lg font-semibold">Investigation groups</h2>
    {report.groups.length > 0 && <label className="flex w-fit flex-wrap items-center gap-2">
      Classification
      <select className="rounded-md border border-border bg-background px-2 py-1 text-foreground"
        value={suspiciousOnly ? "suspicious" : "all"}
        onChange={event => setSuspiciousOnly(event.target.value === "suspicious")}>
        <option value="all">All</option>
        <option value="suspicious">Suspicious</option>
      </select>
    </label>}
    <p role="status" className={groups.length ? "sr-only" : "text-muted-foreground"}>
      {groups.length ? `${groups.length} of ${report.groups.length} groups shown.` : suspiciousOnly
        ? "No suspicious groups were retained for this capture."
        : "No investigation groups were retained for this capture."}
    </p>
    {groups.length > 0 && <ul role="list" className="grid gap-3">
      {groups.map(item => {
        const path = retainedMonitoringPath(report.session_id, item.group_id);
        return <li key={item.group_id} className="grid gap-1 border-t border-border pt-3">
          <a className="w-fit font-medium underline underline-offset-2" href={path} onClick={event => onNavigate(event, path)}>
            {categories[item.category]}{item.route_name && ` · ${item.route_name}`}
          </a>
          <span className="text-sm text-muted-foreground">
            {classifications[item.classification]} · {item.observation_ids.length} observations
          </span>
        </li>;
      })}
    </ul>}
  </section>;
}

function CaptureCoverage({ capture }: { capture: CaptureSummary }) {
  const description = capture.status === "degraded"
    ? "The bounded stdout read could not establish continuity. Observation counts are unavailable."
    : capture.status === "unavailable"
      ? "The qualified stdout source could not be read safely. Observation counts are unavailable."
      : "Counts describe the retained read. Events outside the source's retained stdout are unknown.";
  return <section className="team-card min-w-0" aria-label="Source coverage">
    <h2 className="text-lg font-semibold">Store application stdout</h2>
    <p><time dateTime={capture.window_start}>{formatTime(capture.window_start)}</time>
      {" to "}<time dateTime={capture.window_end}>{formatTime(capture.window_end)}</time></p>
    <Notice title={coverage[capture.status]}>{description}</Notice>
    {capture.counts && <dl className="grid grid-cols-2 gap-3 sm:grid-cols-4">
      {Object.entries(countLabels).map(([key, label]) => <div key={key}>
        <dt className="text-sm text-muted-foreground">{label}</dt>
        <dd>{capture.counts?.[key as keyof typeof countLabels]}</dd>
      </div>)}
    </dl>}
  </section>;
}

function Investigation({ group, report }: { group: InvestigationGroup; report: CaptureReport }) {
  const ids = new Set(group.observation_ids);
  const timeline = report.observations.filter(item => ids.has(item.observation_id)).sort(
    (a, b) => Date.parse(a.observed_at) - Date.parse(b.observed_at));
  return <section className="team-card min-w-0">
    <h2 className="text-lg font-semibold">{categories[group.category]}{group.route_name && ` · ${group.route_name}`}</h2>
    <dl className="grid grid-cols-2 gap-3 sm:grid-cols-4">
      <div><dt>Classification</dt><dd>{classifications[group.classification]}</dd></div>
      <div><dt>Severity</dt><dd className="capitalize">{group.severity}</dd></div>
      <div><dt>Confidence</dt><dd className="capitalize">{group.confidence}</dd></div>
      <div><dt>Verification</dt><dd>{group.verification === "unconfirmed" ? "Unconfirmed" : "Not applicable"}</dd></div>
    </dl>
    {group.verification === "unconfirmed" && <p className="text-muted-foreground">Independent confirmation is required.</p>}
    {report.status === "captured" && group.classification === "suspicious" && group.verification === "unconfirmed" &&
      <InvestigationDismissal capture={report.session_id} group={group.group_id} />}
    <h3 className="font-semibold">Observation timeline</h3>
    <ol className="grid gap-2 pl-5 list-decimal">
      {timeline.map(item => {
        const time = <time dateTime={item.observed_at}>{formatTime(item.observed_at)}</time>;
        return <li key={item.observation_id}>
          {item.event_type == null && item.status_code == null ? <>
            {time}
            <p className="text-sm text-muted-foreground">Observation details unavailable.</p>
          </> : <details className="blue-evidence-disclosure">
            <summary>{time}</summary>
            <dl className="grid gap-2 pb-2 text-sm sm:grid-cols-2">
              <div><dt>Event type</dt><dd>{item.event_type ? eventLabels[item.event_type] : "Unavailable"}</dd></div>
              <div><dt>HTTP status</dt><dd>{item.status_code ?? "Unavailable"}</dd></div>
            </dl>
          </details>}
        </li>;
      })}
    </ol>
  </section>;
}

function InvestigationDismissal({ capture, group }: { capture: string; group: string }) {
  const [review, setReview] = useState<DismissalReview>();
  const [reason, setReason] = useState<DismissalReason | "">("");
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  const [retry, setRetry] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    void readDismissal(capture, group, controller.signal).then(result => {
      if (!controller.signal.aborted) setReview(result);
    }).catch(() => {
      if (!controller.signal.aborted) setError("Investigation review unavailable.");
    });
    return () => controller.abort();
  }, [capture, group, retry]);

  if (!review) return error ? <Notice title={error}>
    <Button type="button" variant="outline" onClick={() => {
      setError("");
      setRetry(value => value + 1);
    }}>Retry</Button>
  </Notice> : <LoadingState label="Loading investigation review…" />;
  const decision = review.dismissal;
  return <div className="grid gap-2">
    <div role="status">{decision && <>
      <strong>Dismissed</strong>
      <p className="break-words">{dismissalReasons[decision.reason]} · {decision.operator} ·{" "}
        <time dateTime={decision.dismissed_at}>{formatTime(decision.dismissed_at)}</time></p>
    </>}</div>
    {!decision && <form className="grid gap-2" onSubmit={event => {
      event.preventDefault();
      if (!reason || pending) return;
      setPending(true);
      setError("");
      void dismissInvestigation(capture, group, reason, review.csrf_token)
        .then(dismissal => setReview({ ...review, dismissal }))
        .catch(() => {
          setError("Dismissal could not be confirmed. Check the saved decision before retrying.");
          setReview(undefined);
          setRetry(value => value + 1);
        }).finally(() => setPending(false));
    }}>
      <p>Dismissal is final for this investigation.</p>
      {error && <p role="alert">{error}</p>}
      <label className="flex flex-wrap items-center gap-2">
        Dismissal reason
        <select className="rounded-md border border-border bg-background px-2 py-1 text-foreground"
          value={reason} disabled={pending} required onChange={event => {
            const value = event.target.value;
            setReason(Object.hasOwn(dismissalReasons, value) ? value as DismissalReason : "");
          }}>
          <option value="">Choose a reason</option>
          {Object.entries(dismissalReasons).map(([value, label]) => <option value={value} key={value}>{label}</option>)}
        </select>
      </label>
      <Button className="w-fit" type="submit" variant="outline" disabled={!reason || pending}>
        {pending ? "Recording dismissal…" : "Dismiss investigation"}
      </Button>
    </form>}
  </div>;
}
