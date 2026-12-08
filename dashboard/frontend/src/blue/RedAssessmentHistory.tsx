import { useEffect, useRef, useState, type MouseEvent } from "react";
import { ApiRequestError } from "../api";
import { Button } from "../components/ui/button";
import { assessmentLabel, listRedAssessments, type Page, type RedAssessment } from "../red/api";
import { assessmentPath, importFindingPath, offlinePreviewPath, retainedMonitoringPath } from "../routes";
import { EmptyState, LoadingState, Notice } from "../ui";
import { ImportedInvestigations } from "./InvestigationImports";

type Navigate = (event: MouseEvent<HTMLAnchorElement>, path: string) => void;
type HistoryState = { kind: "loading" } | { kind: "ready"; page: Page<RedAssessment> }
  | { kind: "denied" } | { kind: "unavailable" };

export function RedAssessmentHistory({ onNavigate }: { onNavigate: Navigate }) {
  const monitoringPath = retainedMonitoringPath();
  return <div className="mars-content grid gap-6">
    <a className="w-fit font-medium underline underline-offset-2" href={monitoringPath}
      onClick={event => onNavigate(event, monitoringPath)}>Passive monitoring</a>
    <a className="w-fit font-medium underline underline-offset-2" href={offlinePreviewPath()}
      onClick={event => onNavigate(event, offlinePreviewPath())}>Offline preview</a>
    <h2 className="text-xl font-semibold">Red assessment history</h2>
    <div className="grid gap-6 lg:grid-cols-2">
      <AssessmentGroup status="completed" title="Completed" onNavigate={onNavigate} />
      <AssessmentGroup status="completed_with_limitations" title="Completed with limitations" onNavigate={onNavigate} />
    </div>
    <ImportedInvestigations onNavigate={onNavigate} />
  </div>;
}

function AssessmentGroup({ status, title, onNavigate }: {
  status: "completed" | "completed_with_limitations"; title: string; onNavigate: Navigate;
}) {
  const [state, setState] = useState<HistoryState>({ kind: "loading" });
  const [offset, setOffset] = useState(0);
  const [retry, setRetry] = useState(0);
  const heading = useRef<HTMLHeadingElement>(null);

  useEffect(() => {
    const controller = new AbortController();
    void listRedAssessments("", {
      targetId: "", status, offset, sort: { key: "assessment", direction: "desc" },
    }, controller.signal).then(page => {
      if (!controller.signal.aborted) setState({ kind: "ready", page });
    }).catch(error => {
      if (!controller.signal.aborted) {
        const denied = error instanceof ApiRequestError && (error.status === 401 || error.status === 403);
        setState({ kind: denied ? "denied" : "unavailable" });
      }
    });
    return () => controller.abort();
  }, [status, offset, retry]);

  function load(update: () => void) {
    heading.current?.focus();
    setState({ kind: "loading" });
    update();
  }

  const headingId = `red-history-${status}`;
  const page = state.kind === "ready" ? state.page : null;
  return <section className="team-card" aria-labelledby={headingId}>
    <h3 className="text-lg font-semibold" id={headingId} ref={heading} tabIndex={-1}>{title}</h3>
    {state.kind === "loading" && <LoadingState label="Loading Red assessments…" />}
    {state.kind === "denied" && <Notice title="Assessment access denied">
      Sign in again to review Red assessment history.
    </Notice>}
    {state.kind === "unavailable" && <Notice title="Assessment history unavailable" tone="danger">
      <Button type="button" variant="outline" onClick={() => load(() => setRetry(value => value + 1))}>
        Retry
      </Button>
    </Notice>}
    {page && (page.items.length ? <ul role="list" className="m-0 grid w-full gap-3 p-0">
      {page.items.map(assessment => {
        const href = assessmentPath(assessment.assessment_id);
        const importHref = importFindingPath(assessment.assessment_id);
        const label = assessment.assessment_number ? assessmentLabel(assessment) : assessment.assessment_id;
        return <li key={assessment.assessment_id} className="grid gap-1 border-t border-border pt-3 wrap-anywhere">
          <a className="font-medium underline underline-offset-2" href={href}
            onClick={event => onNavigate(event, href)}>{label}</a>
          <span className="text-sm text-muted-foreground">{assessment.target_id}</span>
          <span className="text-sm text-muted-foreground">
            {assessment.coverage.executed} of {assessment.coverage.eligible} eligible checks executed
            {!assessment.coverage.coverage_complete && " · Coverage incomplete"}
          </span>
          <a className="w-fit font-medium underline underline-offset-2" href={importHref}
            aria-label={`Review findings for import from ${label}`}
            onClick={event => onNavigate(event, importHref)}>Review findings for import</a>
        </li>;
      })}
    </ul> : <EmptyState title="No assessments on this page" description="There are no Red assessments to review here." />)}
    {page && (offset > 0 || offset + page.pagination.limit < page.pagination.total) &&
      <nav aria-label={`${title} assessment pages`} className="flex flex-wrap gap-2">
        <Button type="button" variant="outline" disabled={offset === 0}
          onClick={() => load(() => setOffset(Math.max(0, offset - page.pagination.limit)))}>Previous</Button>
        <Button type="button" variant="outline" disabled={offset + page.pagination.limit >= page.pagination.total}
          onClick={() => load(() => setOffset(offset + page.pagination.limit))}>Next</Button>
      </nav>}
  </section>;
}
