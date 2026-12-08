/** Local-only navigation. Navigation never starts security work. */
export const BASE_PATH = "/dashboard";
export type Section = "Overview" | "Red Team" | "Blue Team";
export type Route = { path: string; title: string; section: Section | null;
  view: Section | null; notFound?: boolean; assessmentId?: string; blueSessionId?: string; blueSetup?: boolean;
  blueEvidence?: "monitoring" | "investigations" | "results"; blueGroupId?: string;
  retainedMonitoring?: boolean; captureId?: string; captureGroupId?: string;
  offlinePreview?: boolean; offlineBundleId?: string;
  importAssessmentId?: string; importedInvestigationId?: string };

export const assessmentPath = (id: string) => `${BASE_PATH}/red-team/assessments/${encodeURIComponent(id)}`;
export const blueRoute: Route = {
  path: `${BASE_PATH}/blue-team`, title: "Blue Team", section: "Blue Team", view: "Blue Team",
};
export const blueSessionPath = (id: string) => `${blueRoute.path}/sessions/${encodeURIComponent(id)}`;
export const blueSetupPath = `${blueRoute.path}/setup`;
export const blueMonitoringPath = (id: string) => `${blueSessionPath(id)}/monitoring`;
export const blueResultsPath = (id: string) => `${blueSessionPath(id)}/results`;
export const isFixtureReviewAnchor = (hash: string) =>
  /^#blue-(?:verification-report|fixture-diff|gate-outcomes|attempt-history|patch-line-\d+)$/.test(hash);
export const blueInvestigationsPath = (id: string, groupId?: string) =>
  `${blueSessionPath(id)}/investigations${groupId ? `/${encodeURIComponent(groupId)}` : ""}`;
const monitoringPath = `${blueRoute.path}/monitoring`;
export const retainedMonitoringPath = (captureId?: string, groupId?: string) =>
  `${monitoringPath}${captureId ? `/${encodeURIComponent(captureId)}` : ""}${groupId ? `/investigations/${encodeURIComponent(groupId)}` : ""}`;
const UUID = "[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}";
export const importFindingPath = (assessmentId: string) =>
  `${blueRoute.path}/import/${encodeURIComponent(assessmentId)}`;
export const importedInvestigationPath = (investigationId: string) =>
  `${blueRoute.path}/investigations/${encodeURIComponent(investigationId)}`;
const importRoute = new RegExp(`^${blueRoute.path}/import/([A-Za-z0-9][A-Za-z0-9_-]{0,99})$`);
const importedRoute = new RegExp(`^${blueRoute.path}/investigations/(${UUID})$`, "i");
export const offlinePreviewPath = (id?: string) =>
  `${blueRoute.path}/offline-preview${id ? `/${encodeURIComponent(id)}` : ""}`;
const offlineRoute = new RegExp(`^${offlinePreviewPath()}(?:/(${UUID}))?$`, "i");
const fixtureIdPattern = new RegExp(`^${UUID}$`, "i");
export const isFixtureId = (value: unknown): value is string =>
  typeof value === "string" && fixtureIdPattern.test(value);
const blueSessionRoute = new RegExp(`^${blueRoute.path}/sessions/(${UUID})(?:/(monitoring|results)|/(investigations)(?:/(${UUID}))?)?$`, "i");

const retainedRoute = new RegExp(`^${monitoringPath}(?:/(${UUID})(?:/investigations/(${UUID}))?)?$`, "i");

export const primaryRoutes: Route[] = [
  { path: `${BASE_PATH}/`, title: "Overview", section: "Overview", view: "Overview" },
  { path: `${BASE_PATH}/red-team`, title: "Red Team", section: "Red Team", view: "Red Team" },
  blueRoute,
];

export function resolveRoute(pathname: string): Route {
  // Remove trailing slashes except on the mount root; keep unknown paths unknown.
  const path = pathname.replace(/\/+$/, "") || "/";
  const canonical = path === BASE_PATH ? `${BASE_PATH}/` : path;
  const workspace = canonical.match(/^\/dashboard\/red-team\/assessments\/([A-Za-z0-9_-]{1,200})$/);
  if (workspace) return { path: canonical, title: "Assessment workspace",
    section: "Red Team", view: "Red Team", assessmentId: workspace[1] };
  const selected = canonical.match(importRoute);
  if (selected) return { ...blueRoute, path: canonical, title: "Import Red finding",
    importAssessmentId: selected[1] };
  const imported = canonical.match(importedRoute);
  if (imported) return { ...blueRoute, path: canonical, title: "Imported investigation",
    importedInvestigationId: imported[1] };
  const offline = canonical.match(offlineRoute);
  if (offline) return { ...blueRoute, path: canonical, title: "Offline preview",
    offlinePreview: true, offlineBundleId: offline[1] };
  const retained = canonical.match(retainedRoute);
  if (retained) {
    const [, captureId, captureGroupId] = retained;
    return { ...blueRoute, path: canonical, retainedMonitoring: true, captureId, captureGroupId,
      title: captureGroupId ? "Investigation" : captureId ? "Passive capture" : "Passive monitoring" };
  }
  const blue = canonical.match(blueSessionRoute);
  if (blue) {
    const [, blueSessionId, surface, investigations, blueGroupId] = blue;
    const page = surface?.toLowerCase();
    const blueEvidence = page === "monitoring" || page === "results" ? page : investigations ? "investigations" : undefined;
    const title = page === "monitoring" ? "Fixture monitoring" : page === "results" ? "Fixture results" : blueGroupId ? "Fixture investigation"
      : investigations ? "Fixture investigations" : "Blue fixture session";
    return { ...blueRoute, path: canonical, title, blueSessionId, blueEvidence, blueGroupId };
  }
  if (canonical === blueSetupPath) return { ...blueRoute, path: canonical, title: "Fixture setup preview", blueSetup: true };
  return primaryRoutes.find((route) => route.path === canonical) ?? {
    path: canonical, title: "Page not found", section: null, view: null, notFound: true,
  };
}
