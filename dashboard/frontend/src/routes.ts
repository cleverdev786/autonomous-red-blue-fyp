/** Local-only navigation. Navigation never starts security work. */
export const BASE_PATH = "/dashboard";
export type Section = "Overview" | "Red Team" | "Blue Team";
export type Route = { path: string; title: string; section: Section | null;
  view: Section | null; notFound?: boolean; assessmentId?: string; blueSessionId?: string };

export const assessmentPath = (id: string) => `${BASE_PATH}/red-team/assessments/${encodeURIComponent(id)}`;
export const blueRoute: Route = {
  path: `${BASE_PATH}/blue-team`, title: "Blue Team", section: "Blue Team", view: "Blue Team",
};
export const blueSessionPath = (id: string) => `${blueRoute.path}/sessions/${encodeURIComponent(id)}`;

export const primaryRoutes: Route[] = [
  { path: `${BASE_PATH}/`, title: "Overview", section: "Overview", view: "Overview" },
  { path: `${BASE_PATH}/red-team`, title: "Red Team", section: "Red Team", view: "Red Team" },
];

export function resolveRoute(pathname: string): Route {
  // Remove trailing slashes except on the mount root; keep unknown paths unknown.
  const path = pathname.replace(/\/+$/, "") || "/";
  const canonical = path === BASE_PATH ? `${BASE_PATH}/` : path;
  const workspace = canonical.match(/^\/dashboard\/red-team\/assessments\/([A-Za-z0-9_-]{1,200})$/);
  if (workspace) return { path: canonical, title: "Assessment workspace",
    section: "Red Team", view: "Red Team", assessmentId: workspace[1] };
  const blue = canonical.match(/^\/dashboard\/blue-team\/sessions\/([a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12})$/i);
  if (blue) return { ...blueRoute, path: canonical, title: "Blue fixture session", blueSessionId: blue[1] };
  if (canonical === blueRoute.path) return blueRoute;
  return primaryRoutes.find((route) => route.path === canonical) ?? {
    path: canonical, title: "Page not found", section: null, view: null, notFound: true,
  };
}
