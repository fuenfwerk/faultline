import { Link } from "react-router-dom";
import { MessageSquareText } from "lucide-react";
import { useApi, useQueryState } from "../lib/hooks";
import { timeAgo } from "../lib/format";
import ProjectSelect from "../components/ProjectSelect";
import { Card, Empty, ErrorBox, Loading, PageHeader } from "../components/ui";
import { useOrg } from "../lib/org";

type FB = {
  id: number;
  projectSlug: string;
  projectName: string;
  eventId: string | null;
  issueId: number | null;
  name: string;
  email: string;
  comments: string;
  url: string;
  createdAt: string;
};

export default function Feedback() {
  const [project, setProject] = useQueryState("project");
  const { to, api: orgApi } = useOrg();
  const { data, error, loading } = useApi<FB[]>(orgApi(`/feedback${project ? `?project=${project}` : ""}`));
  return (
    <div>
      <PageHeader title="User Feedback" subtitle="Reports submitted by your users through the SDK feedback APIs." actions={<ProjectSelect value={project} onChange={setProject} />} />
      <ErrorBox error={error} />
      <Card>
        {loading && !data ? (
          <Loading />
        ) : !data || data.length === 0 ? (
          <Empty icon={<MessageSquareText className="size-5" />} title="No feedback yet">
            Use <code className="font-mono">Sentry.captureFeedback()</code> or the feedback widget to collect feedback.
          </Empty>
        ) : (
          <ul className="divide-y divide-line">
            {data.map((f) => (
              <li key={f.id} className="px-5 py-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="text-sm">
                    <span className="font-medium">{f.name || "Anonymous"}</span>
                    {f.email && <span className="text-muted"> &lt;{f.email}&gt;</span>}
                    <span className="text-muted"> · {f.projectName}</span>
                  </div>
                  <span className="text-xs text-muted">{timeAgo(f.createdAt)}</span>
                </div>
                <p className="mt-1.5 whitespace-pre-wrap text-sm">{f.comments}</p>
                <div className="mt-1.5 flex flex-wrap gap-3 text-xs">
                  {f.url && <span className="truncate text-muted">{f.url}</span>}
                  {f.issueId && f.eventId && (
                    <Link to={to(`/issues/${f.issueId}/events/${f.eventId}`)} className="font-medium text-primary hover:underline">
                      View related event →
                    </Link>
                  )}
                </div>
              </li>
            ))}
          </ul>
        )}
      </Card>
    </div>
  );
}
