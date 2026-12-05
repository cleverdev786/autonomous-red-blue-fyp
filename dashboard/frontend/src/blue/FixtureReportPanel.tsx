import { useEffect, useRef, useState } from "react";
import { ApiRequestError } from "../api";
import { isFixtureReviewAnchor } from "../routes";
import { ActionButton, LoadingState, Notice } from "../ui";
import { readFixtureVerificationReport, rejectFixtureCandidate, type FixtureVerificationReport } from "./api";
import { canRetainFixtureRead, FixtureTime, fixtureErrorMessage } from "./BlueSessionViews";
import { FixtureReportView } from "./FixtureReportView";

export function FixtureReportPanel({ sessionId, revision, busy, scopeBlockedReason, run }: {
  sessionId: string;
  revision: number;
  busy: boolean;
  scopeBlockedReason?: string;
  run: (action: (signal: AbortSignal) => Promise<void>) => Promise<void>;
}) {
  const [report, setReport] = useState<FixtureVerificationReport | null>(null);
  const [loading, setLoading] = useState(true);
  const [readVersion, setReadVersion] = useState(0);
  const [loadError, setLoadError] = useState("");
  const [reason, setReason] = useState("");
  const [reviewError, setReviewError] = useState("");
  const reviewStatus = useRef<HTMLDivElement>(null);
  const initialAnchor = useRef(typeof window === "undefined" ? "" : window.location.hash);

  useEffect(() => {
    const anchor = initialAnchor.current;
    if (!isFixtureReviewAnchor(anchor) || window.location.hash !== anchor) return;
    // Nested report targets only exist after the authenticated read.
    const target = document.getElementById(anchor.slice(1));
    if (!target) return;
    initialAnchor.current = "";
    target.focus({ preventScroll: true });
    target.scrollIntoView({ block: "start" });
  }, [report]);
  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    void readFixtureVerificationReport(sessionId, signal).then(result => {
      if (!signal.aborted) setReport(result);
    }).catch(error => {
      if (signal.aborted) return;
      if (!canRetainFixtureRead(error)) setReport(null);
      setLoadError(fixtureErrorMessage(error));
    }).finally(() => {
      if (!signal.aborted) setLoading(false);
    });
    return () => controller.abort();
  }, [sessionId, readVersion]);

  function refresh() {
    setLoading(true);
    setLoadError("");
    setReviewError("");
    setReadVersion(version => version + 1);
  }

  const decisionBlockedReason = scopeBlockedReason ?? (loading ? "Wait for the current report."
    : loadError ? "Refresh the fixture report before submitting a decision." : undefined);

  return <section className="blue-fixture-report" aria-labelledby="blue-verification-report">
    <div className="blue-fixture-heading blue-report-header">
      <h2 id="blue-verification-report" tabIndex={-1}>Fixture verification report</h2>
      <ActionButton variant="secondary" aria-disabled={loading || busy} onClick={() => {
        if (!loading && !busy) refresh();
      }}>Refresh report</ActionButton>
    </div>
    {loadError && <Notice title={report ? "Report refresh failed" : "Fixture report unavailable"} tone="danger">
      {loadError}{report && " The patch and gates shown are from the previous read."}
    </Notice>}
    {!report && loading && <LoadingState label="Loading fixture report…" />}
    {report && <FixtureReportView report={report} historyState={loading ? "loading" : loadError ? "unavailable" : undefined}
      decision={<div className="blue-review-decision">
        <h4>Review decision</h4>
        <div role="status" ref={reviewStatus} tabIndex={-1}>
          {report.review.rejection && <>
            <strong>Fixture candidate rejected</strong>
            <p className="muted"><FixtureTime value={report.review.rejection.rejected_at} /></p>
            <p className="blue-fixture-reason">{report.review.rejection.reason}</p>
          </>}
        </div>
        {reviewError && <div id="blue-rejection-error"><Notice title="Fixture rejection failed" tone="danger">
          {reviewError}
        </Notice></div>}
        {report.review.can_reject && !loadError ? <form className="blue-fixture-form" onSubmit={event => {
          event.preventDefault();
          if (!reason.trim() || busy || decisionBlockedReason) return;
          setReviewError("");
          void run(async signal => {
            try {
              const rejection = await rejectFixtureCandidate(sessionId, revision, report.identity.patch_sha256, reason, signal);
              if (signal.aborted) return;
              setReport({ ...report, review: { can_reject: false, rejection } });
              refresh();
              reviewStatus.current?.focus();
            } catch (error) {
              if (!signal.aborted) {
                if (error instanceof ApiRequestError && [401, 403, 404].includes(error.status ?? 0)) refresh();
                setReviewError(fixtureErrorMessage(error));
              }
            }
          });
        }}>
          <label htmlFor="blue-fixture-rejection">Rejection reason</label>
          <textarea id="blue-fixture-rejection" rows={3} maxLength={300} required
            disabled={busy || !!decisionBlockedReason}
            aria-describedby={reviewError ? "blue-rejection-error" : undefined}
            value={reason} onChange={event => setReason(event.target.value)} />
          {decisionBlockedReason && <p className="muted" id="blue-decision-blocked">{decisionBlockedReason}</p>}
          <ActionButton type="submit" variant="secondary" disabled={busy || !!decisionBlockedReason || !reason.trim()}
            aria-describedby={decisionBlockedReason ? "blue-decision-blocked" : undefined}>
            Reject fixture candidate
          </ActionButton>
        </form> : !report.review.rejection && <p>{decisionBlockedReason ?? "Fixture rejection is unavailable for this report."}</p>}
      </div>} />}
  </section>;
}
