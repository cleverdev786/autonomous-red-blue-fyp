import { useEffect, useRef, useState } from "react";
import { ApiRequestError } from "../api";
import { ActionButton, LoadingState, Notice } from "../ui";
import { readFixtureVerificationReport, rejectFixtureCandidate, type FixtureVerificationReport } from "./api";
import { FixtureTime, fixtureErrorMessage } from "./BlueSessionViews";
import { FixtureReportView } from "./FixtureReportView";

export function FixtureReportPanel({ sessionId, revision, busy, scopeCurrent, run }: {
  sessionId: string;
  revision: number;
  busy: boolean;
  scopeCurrent: boolean;
  run: (action: (signal: AbortSignal) => Promise<void>) => Promise<void>;
}) {
  const [report, setReport] = useState<FixtureVerificationReport | null>(null);
  const [loading, setLoading] = useState(true);
  const [readVersion, setReadVersion] = useState(0);
  const [loadError, setLoadError] = useState("");
  const [reason, setReason] = useState("");
  const [reviewError, setReviewError] = useState("");
  const reviewStatus = useRef<HTMLDivElement>(null);
  const reportHeading = useRef<HTMLHeadingElement>(null);

  useEffect(() => {
    if (window.location.hash === "#blue-verification-report") {
      reportHeading.current?.focus({ preventScroll: true });
      reportHeading.current?.scrollIntoView();
    }
  }, []);
  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    void readFixtureVerificationReport(sessionId, signal).then(result => {
      if (!signal.aborted) setReport(result);
    }).catch(error => {
      if (signal.aborted) return;
      if (error instanceof ApiRequestError && [401, 403, 404].includes(error.status ?? 0)) setReport(null);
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

  return <section className="blue-fixture-report" aria-labelledby="blue-verification-report">
    <div className="blue-fixture-heading blue-report-header">
      <h2 id="blue-verification-report" ref={reportHeading} tabIndex={-1}>Fixture verification report</h2>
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
        {reviewError && <Notice title="Fixture rejection failed" tone="danger">{reviewError}</Notice>}
        {report.review.can_reject && !loadError ? <form className="blue-fixture-form" onSubmit={event => {
          event.preventDefault();
          if (!reason.trim() || loading || busy || !scopeCurrent) return;
          setReviewError("");
          void run(async signal => {
            try {
              const rejection = await rejectFixtureCandidate(sessionId, revision, report.identity.patch_sha256, reason, signal);
              if (signal.aborted) return;
              setReport({ ...report, review: { can_reject: false, rejection } });
              refresh();
              reviewStatus.current?.focus();
            } catch (error) {
              if (!signal.aborted) setReviewError(fixtureErrorMessage(error));
            }
          });
        }}>
          <label htmlFor="blue-fixture-rejection">Rejection reason</label>
          <textarea id="blue-fixture-rejection" rows={3} maxLength={300} required disabled={busy || loading || !scopeCurrent}
            value={reason} onChange={event => setReason(event.target.value)} />
          <ActionButton type="submit" variant="secondary" disabled={busy || loading || !scopeCurrent || !reason.trim()}>
            Reject fixture candidate
          </ActionButton>
        </form> : !report.review.rejection && <p>Fixture rejection is unavailable for this report.</p>}
      </div>} />}
  </section>;
}
