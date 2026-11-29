import { createContext, useContext } from "react";
import type { Org } from "./api";

export type OrgCtx = {
  org: Org;
  orgs: Org[];
  /** Frontend route inside the org, e.g. to("/issues") -> /o/acme/issues */
  to: (path: string) => string;
  /** API path inside the org, e.g. api("/issues") -> /orgs/acme/issues */
  api: (path: string) => string;
  reloadOrgs: () => Promise<void>;
};

export const OrgContext = createContext<OrgCtx | null>(null);

export function useOrg(): OrgCtx {
  const o = useContext(OrgContext);
  if (!o) throw new Error("useOrg outside of organization");
  return o;
}
