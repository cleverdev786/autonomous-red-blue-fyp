import { useEffect, useState } from "react";
import { ApiRequestError, requestJson } from "../api";
import { Button } from "../components/ui/button";
import { blueRoute, isFixtureId, offlinePreviewPath } from "../routes";
import { EmptyState, LoadingState, Notice } from "../ui";

type Case = {
  family: "sqlite" | "html" | "path";
  label: string;
  status: "preview" | "manual_review";
  rationale: string;
  source_sha256: string;
  strategy: string | null;
  site: { path: string; function: string; start_line: number; end_line: number } | null;
  diff: string | null;
};

type Bundle = { version: 1; bundle_id: string; generated_at: string; cases: Case[] };

function validCase(item: Case | null, family: string): boolean {
  if (item?.family !== family || typeof item.label !== "string" || typeof item.rationale !== "string" ||
      typeof item.source_sha256 !== "string" || !/^[0-9a-f]{64}$/.test(item.source_sha256)) return false;
  if (item.status === "manual_review") return item.strategy === null && item.site === null && item.diff === null;
  return item.status === "preview" && typeof item.strategy === "string" && typeof item.diff === "string" &&
    item.diff.startsWith("--- a/") && typeof item.site?.path === "string" &&
    typeof item.site.function === "string" && Number.isSafeInteger(item.site.start_line) &&
    Number.isSafeInteger(item.site.end_line);
}

async function readBundle(id: string | undefined, signal: AbortSignal): Promise<Bundle> {
  const suffix = id ? `/${encodeURIComponent(id)}` : "";
  const bundle = await requestJson<Bundle>(`/api/blue/offline-preview${suffix}`, { signal });
  if (bundle?.version !== 1 || !isFixtureId(bundle.bundle_id) ||
      (id && bundle.bundle_id.toLowerCase() !== id.toLowerCase()) ||
      !Number.isFinite(Date.parse(bundle.generated_at)) ||
      !Array.isArray(bundle.cases) || bundle.cases.length !== 3 ||
      !["sqlite", "html", "path"].every((family, index) => validCase(bundle.cases[index], family))) {
    throw new ApiRequestError("schema", "Offline preview returned an invalid bundle.");
  }
  return bundle;
}

export function OfflinePreviewContent({ bundle }: { bundle: Bundle }) {
  return <>
    <div className="flex flex-wrap items-center gap-3">
      <time dateTime={bundle.generated_at}>{new Date(bundle.generated_at).toLocaleString()}</time>
      <a className="underline underline-offset-2" href={offlinePreviewPath(bundle.bundle_id)}>Bundle link</a>
    </div>
    {bundle.cases.map(item => <section key={item.family} className="team-card min-w-0">
      <h2>{item.label}</h2>
      <p><strong>{item.status === "preview" ? "Patch preview" : "Manual review"}</strong> · {item.rationale}</p>
      <dl className="grid min-w-0 max-w-full gap-2 text-sm">
        {item.site && <>
          <div><dt>Location</dt><dd className="break-all">{item.site.path} · {item.site.function} · lines {item.site.start_line}–{item.site.end_line}</dd></div>
          <div><dt>Strategy</dt><dd className="break-all">{item.strategy}</dd></div>
        </>}
        <div><dt>Source SHA-256</dt><dd className="break-all font-mono">{item.source_sha256}</dd></div>
      </dl>
      {item.status === "preview" && item.diff && <details className="blue-evidence-disclosure w-full min-w-0">
        <summary>Unified diff</summary>
        <pre aria-label={`${item.label} unified diff`} tabIndex={0}
          className="max-w-full overflow-auto rounded-md border border-border p-3 text-sm">{item.diff}</pre>
      </details>}
    </section>)}
  </>;
}

export function OfflinePreview({ bundleId }: { bundleId?: string }) {
  const [bundle, setBundle] = useState<Bundle>();
  const [state, setState] = useState<"loading" | "ready" | "missing" | "unavailable">("loading");
  const [retry, setRetry] = useState(0);
  useEffect(() => {
    const controller = new AbortController();
    void readBundle(bundleId, controller.signal).then(result => {
      if (controller.signal.aborted) return;
      setBundle(result);
      setState("ready");
    }).catch(error => {
      if (!controller.signal.aborted) {
        setState(error instanceof ApiRequestError && error.status === 404 ? "missing" : "unavailable");
      }
    });
    return () => controller.abort();
  }, [bundleId, retry]);
  return <div className="mars-content grid min-w-0 gap-5">
    <a className="w-fit underline underline-offset-2" href={blueRoute.path}>Blue Team</a>
    <p>Source-only qualification results. These previews earn zero candidate-gate credit.</p>
    {state === "loading" && <LoadingState label="Loading offline preview…" />}
    {state === "missing" && <EmptyState title="Offline bundle unavailable"
      description={bundleId ? "This link may refer to a replaced bundle." : "A trusted-host qualification run can publish a bundle for this account."} />}
    {state === "missing" && bundleId && <a className="w-fit underline" href={offlinePreviewPath()}>Latest offline preview</a>}
    {state === "unavailable" && <Notice title="Offline preview could not be loaded" tone="danger">
      <Button type="button" variant="outline" onClick={() => {
        setState("loading");
        setRetry(value => value + 1);
      }}>Retry</Button>
    </Notice>}
    {state === "ready" && bundle && <OfflinePreviewContent bundle={bundle} />}
  </div>;
}
