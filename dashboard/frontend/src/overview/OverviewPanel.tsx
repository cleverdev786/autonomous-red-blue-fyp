import { RedOverview } from "./RedOverview";
import { Button } from "../components/ui/button";
import { BlueOverview } from "../blue/BlueSessionViews";
import { blueRoute } from "../routes";

export function OverviewPanel({ blueFixture = false }: { blueFixture?: boolean }) {
  return <div className="workspace-overview">
    {blueFixture ? <BlueOverview /> : <>
      <section className="workspace-hero">
        <h2>Controlled assessments. Traceable evidence.</h2>
        <p>Review authorized Red Team assessments in the isolated lab, follow agent progress and inspect verified findings.</p>
        <Button asChild><a href="/dashboard/red-team">Review Red assessments</a></Button>
      </section>
      <div className="grid gap-6 lg:grid-cols-2">
        <RedOverview />
        <article className="team-card" aria-labelledby="blue-entry-title">
          <h2 id="blue-entry-title">Blue Team</h2>
          <p>Browse completed Red assessments and review their evidence.</p>
          <Button asChild variant="outline"><a href={blueRoute.path}>Open Blue Team</a></Button>
        </article>
      </div>
    </>}
  </div>;
}
