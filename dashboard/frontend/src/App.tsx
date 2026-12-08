import { useEffect, useRef, useState } from "react";
import { BASE_PATH, blueRoute, primaryRoutes, resolveRoute } from "./routes";
import { BlueWorkspace } from "./blue/BlueWorkspace";
import { BlueEvidenceWorkspace } from "./blue/BlueEvidenceWorkspace";
import { BlueSetupPreview } from "./blue/BlueSessionViews";
import { RetainedMonitoring } from "./blue/RetainedMonitoring";
import { OfflinePreview } from "./blue/OfflinePreview";
import { RedAssessmentHistory } from "./blue/RedAssessmentHistory";
import { ImportRedFinding, ImportedInvestigation } from "./blue/InvestigationImports";
import { OverviewPanel } from "./overview/OverviewPanel";
import { Notice } from "./ui";
import { MarsMark } from "./brand";
import { Sidebar, SidebarLink } from "./components/ui/sidebar";
import { RedDashboard } from "./red/RedDashboard";
import { LogOut, Moon, Sun, ChevronLeft, ChevronRight, X } from "lucide-react";

export default function App({ blueFixture = false }: { blueFixture?: boolean }) {
  const [route, setRoute] = useState(() => resolveRoute(window.location.pathname));
  const [menuOpen, setMenuOpen] = useState(false);
  const [railCollapsed, setRailCollapsed] = useState(false);
  const [signingOut, setSigningOut] = useState(false);
  const [theme, setTheme] = useState<"light" | "dark">(() => {
    try {
      const saved = window.localStorage.getItem("mars-theme");
      if (saved === "light" || saved === "dark") return saved;
    } catch { /* Private-browsing storage may be restricted. */ }
    return window.matchMedia?.("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  });
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    document.documentElement.style.colorScheme = theme;
    try { window.localStorage.setItem("mars-theme", theme); } catch { /* Storage is optional. */ }
  }, [theme]);
  const menuToggle = useRef<HTMLButtonElement>(null);
  const navigation = useRef<HTMLElement>(null);
  const initialRoute = useRef(true);
  const view = route.view;

  function navigate(path: string) {
    if (path !== window.location.pathname) window.history.pushState(null, "", path);
    setRoute(resolveRoute(window.location.pathname));
    setMenuOpen(false);
  }

  function followLink(event: React.MouseEvent<HTMLAnchorElement>, path: string) {
    if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    navigate(path);
  }

  useEffect(() => {
    const onPopState = () => { setRoute(resolveRoute(window.location.pathname)); setMenuOpen(false); };
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, []);

  useEffect(() => {
    document.title = `${route.title} · MARS`;
    // Initial keyboard navigation must begin at the skip link, not at main.
    if (initialRoute.current) { initialRoute.current = false; return; }
    document.getElementById("main-content")?.focus();
    window.scrollTo({ top: 0, behavior: "instant" });
  }, [route.path]);

  useEffect(() => {
    if (!menuOpen) return;
    document.querySelector<HTMLButtonElement>(".sidebar-close")?.focus();
    const main = document.getElementById("main-content");
    main?.setAttribute("inert", "");
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        setMenuOpen(false);
        menuToggle.current?.focus();
      } else if (event.key === "Tab") {
        const items = Array.from(document.querySelectorAll<HTMLElement>(
          "#mars-navigation a[href], #mars-navigation summary, #mars-navigation select:not(:disabled), #mars-navigation button:not(:disabled)",
        )).filter(element => element.getClientRects().length > 0);
        if (!items.length) return;
        const first = items[0], last = items[items.length - 1];
        const inside = navigation.current?.parentElement?.contains(document.activeElement);
        if (event.shiftKey && (document.activeElement === first || !inside)) {
          event.preventDefault(); last.focus();
        } else if (!event.shiftKey && (document.activeElement === last || !inside)) {
          event.preventDefault(); first.focus();
        }
      }
    };
    window.addEventListener("keydown", onKeyDown);
    const onResize = () => { if (window.innerWidth > 850) setMenuOpen(false); };
    window.addEventListener("resize", onResize);
    return () => {
      window.removeEventListener("keydown", onKeyDown);
      window.removeEventListener("resize", onResize);
      main?.removeAttribute("inert");
      document.body.style.overflow = previousOverflow;
    };
  }, [menuOpen]);
  const [error, setError] = useState("");

  const accountActions = <>
            <button type="button" className="account-icon" aria-label={signingOut ? "Signing out" : "Sign out"}
              title="Sign out" disabled={signingOut} onClick={() => {
              setSigningOut(true);
              void fetch("/api/auth/logout", { method: "POST", credentials: "include" })
                .then(response => {
                  if (!response.ok) throw new Error("Logout rejected");
                  window.location.reload();
                }).catch(() => { setError("Sign out failed. Your session may still be active."); setSigningOut(false); });
            }}><LogOut size={18} aria-hidden="true" /></button>
            <button type="button" className="theme-toggle"
              aria-label={theme === "light" ? "Switch to dark mode" : "Switch to light mode"}
              aria-pressed={theme === "dark"} onClick={() => setTheme(current => current === "light" ? "dark" : "light")}>
              {theme === "light" ? <Moon size={18} aria-hidden="true" /> : <Sun size={18} aria-hidden="true" />}
            </button>
  </>;

  return (
    <>
      <a className="skip-to-content" href="#main-content">Skip to main content</a>
      <div className="mobile-bar">
        <span className="mobile-brand"><MarsMark className="mobile-mark" /> <span>MARS <small>SECURITY PLATFORM</small></span></span>
        <button ref={menuToggle} className="menu-button" type="button" aria-controls="mars-navigation"
          aria-expanded={menuOpen} onClick={() => setMenuOpen((open) => !open)}>
          {menuOpen ? "Close menu" : "Menu"}
        </button>
      </div>
      {menuOpen && <button type="button" className="menu-backdrop" aria-label="Close navigation menu"
        onClick={() => { setMenuOpen(false); menuToggle.current?.focus(); }} />}
      <div className={railCollapsed ? "shell rail-collapsed" : "shell"} data-blue-fixture={blueFixture || undefined}>
        <Sidebar open={menuOpen}>
          <button type="button" className="sidebar-close" aria-label="Close navigation"
            onClick={() => { setMenuOpen(false); menuToggle.current?.focus(); }}>
            <X size={21} aria-hidden="true" />
          </button>
          <div className="sidebar-header">
            <div className="sidebar-brand">
            <MarsMark className="brand-mark" />
            <div className="brand-type"><strong>MARS</strong><p>Security workspace</p></div>
            </div>
            <button type="button" className="rail-toggle" aria-controls="mars-navigation"
            aria-expanded={!railCollapsed} aria-label={railCollapsed ? "Expand navigation" : "Collapse navigation"}
            onClick={() => setRailCollapsed(value => !value)}>{railCollapsed ? <ChevronRight size={18} /> : <ChevronLeft size={18} />}</button>
          </div>
          <div className="sidebar-workspace-label">WORKSPACE</div>
          <nav aria-label="Primary navigation" ref={navigation}>
            {primaryRoutes.map(item => (
              <SidebarLink key={item.path} item={item}
                active={route.section === item.section} onNavigate={followLink} />
            ))}
          </nav>
          <div className="sidebar-footer">
            <div className="mobile-account-actions" aria-label="Account controls">{accountActions}</div>
          </div>
        </Sidebar>
        <main id="main-content" tabIndex={-1} aria-hidden={menuOpen ? true : undefined}>
          <header className="utility-bar">
            <span className="utility-path">Workspace <span className="utility-separator">/</span> {route.section ?? "Page"}</span>
            {accountActions}
          </header>
          <header className="page-header page-header--operator">
            <h1>{route.title === "Overview" ? "Workspace overview" : route.title}</h1>
          </header>
          {error && <Notice title="Action could not complete" tone="danger">{error}</Notice>}
          {route.notFound && <section className="panel"><h3>Page not found</h3>
            <p className="muted">This MARS page does not exist. No operation was started.</p>
            <a href={`${BASE_PATH}/`} onClick={(event) => followLink(event, `${BASE_PATH}/`)}>Return to overview</a>
          </section>}
          {view === "Overview" && <OverviewPanel blueFixture={blueFixture} />}
          {view === "Red Team" && (blueFixture
            ? <div className="mars-content"><Notice title="Red assessment data unavailable">
              Open the Red console to review operational Red assessments.
            </Notice></div>
            : <RedDashboard assessmentId={route.assessmentId} onNavigate={navigate} />)}
          {view === "Blue Team" && (blueFixture
            ? route.importAssessmentId || route.importedInvestigationId
              ? <Notice title="Investigation imports are available in the normal console" />
              : route.offlinePreview ? <Notice title="Offline preview is available in the normal console" />
              : route.retainedMonitoring ? <Notice title="Retained monitoring unavailable in the fixture console" />
              : route.blueSetup ? <BlueSetupPreview />
              : route.blueEvidence && route.blueSessionId
              ? <BlueEvidenceWorkspace key={route.path} sessionId={route.blueSessionId}
                view={route.blueEvidence} groupId={route.blueGroupId} />
              : <BlueWorkspace key={route.path} sessionId={route.blueSessionId} onNavigate={navigate} />
            : route.importAssessmentId ? <ImportRedFinding key={route.path} assessmentId={route.importAssessmentId}
              onImported={navigate} onNavigate={followLink} />
            : route.importedInvestigationId ? <ImportedInvestigation key={route.path}
              id={route.importedInvestigationId} onNavigate={followLink} />
            : route.offlinePreview ? <OfflinePreview key={route.path} bundleId={route.offlineBundleId} />
            : route.retainedMonitoring ? <RetainedMonitoring key={route.path} captureId={route.captureId}
              groupId={route.captureGroupId} onNavigate={followLink} />
            : route.path === blueRoute.path ? <RedAssessmentHistory onNavigate={followLink} />
            : <Notice title="Blue fixture console unavailable">
              This console has no Blue fixture store enabled.
            </Notice>)}
        </main>
      </div>
    </>
  );
}
