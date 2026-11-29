import { FolderKanban } from "lucide-react";
import { useProjects } from "../lib/hooks";
import Dropdown from "./Dropdown";
import ProjectAvatar from "./ProjectAvatar";

export default function ProjectSelect({ value, onChange, allowAll = true }: { value: string; onChange: (v: string) => void; allowAll?: boolean }) {
  const projects = useProjects();
  return (
    <Dropdown
      value={value}
      onChange={onChange}
      icon={<FolderKanban className="size-4" />}
      searchable={projects.length > 6}
      options={[
        ...(allowAll ? [{ value: "", label: "All projects" }] : []),
        ...projects.map((p) => ({ value: p.slug, label: p.name, icon: <ProjectAvatar project={p} className="size-5 text-[9px] rounded" />, description: p.teams.map((t) => `#${t.slug}`).join(" ") || undefined })),
      ]}
    />
  );
}
