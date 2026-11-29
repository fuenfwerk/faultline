import { useEffect, useState } from "react";
import { Layers } from "lucide-react";
import { api } from "../lib/api";
import { useOrg } from "../lib/org";
import Dropdown from "./Dropdown";

export default function EnvironmentSelect({ value, onChange, project }: { value: string; onChange: (v: string) => void; project?: string }) {
  const { api: orgApi } = useOrg();
  const [envs, setEnvs] = useState<string[]>([]);
  useEffect(() => {
    api<string[]>(orgApi(`/environments${project ? `?project=${encodeURIComponent(project)}` : ""}`))
      .then(setEnvs)
      .catch(() => setEnvs([]));
  }, [orgApi, project]);
  return (
    <Dropdown
      value={value}
      onChange={onChange}
      icon={<Layers className="size-4" />}
      options={[{ value: "", label: "All environments" }, ...envs.map((e) => ({ value: e, label: e }))]}
    />
  );
}
