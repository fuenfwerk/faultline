import type { Project } from "../lib/api";
import { useOrg } from "../lib/org";
import { cn } from "../lib/format";

/** The project's logo, or its initials when none was uploaded. */
export default function ProjectAvatar({ project, className }: { project: Pick<Project, "slug" | "name" | "logoVersion">; className?: string }) {
  const { org } = useOrg();
  const box = cn("flex shrink-0 items-center justify-center overflow-hidden rounded-lg", className ?? "size-8 text-xs");
  if (project.logoVersion) {
    // Uploaded logos are shown as they are; only the initials get a frame.
    return (
      <span className={box}>
        <img src={`/ui-api/orgs/${org.slug}/projects/${project.slug}/logo?v=${project.logoVersion}`} alt="" className="size-full object-contain" />
      </span>
    );
  }
  return <span className={cn(box, "border border-line bg-surface font-semibold text-muted")}>{project.name.slice(0, 2).toUpperCase()}</span>;
}
