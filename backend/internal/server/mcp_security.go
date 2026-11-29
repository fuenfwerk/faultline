package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"

	"faultline/internal/vuln"
)

// MCP tools for vulnerabilities and licenses found in uploaded SBOMs. The
// fix plan is meant for coding agents working in the project's repository.

func securityMCPTools() []mcpTool {
	vulnArg := str("Project vulnerability id (number from list_vulnerabilities) or a CVE/GHSA id together with project.")
	return []mcpTool{
		{
			Name: "list_vulnerabilities", Title: "List vulnerabilities", Annotations: readOnly,
			Description: "Lists vulnerabilities found in the latest SBOMs of the organization's projects, most urgent first " +
				"(known exploited / malicious, then likely exploited (EPSS), then by severity). Shows installed and fixed versions.",
			InputSchema: schema(map[string]any{
				"org":         orgArg,
				"project":     str("Project slug to restrict the list to."),
				"status":      map[string]any{"type": "string", "enum": []string{"open", "suppressed", "fixed", "all"}, "description": "Default: open (not fixed, not analyzed as not affected / false positive)."},
				"minSeverity": map[string]any{"type": "string", "enum": []string{"low", "medium", "high", "critical"}},
				"kevOnly":     map[string]any{"type": "boolean", "description": "Only known exploited vulnerabilities and malicious packages."},
				"query":       str("Filter by id, alias, package or summary."),
				"limit":       map[string]any{"type": "integer", "minimum": 1, "maximum": 200, "description": "Default: 30."},
			}),
			run: (*Server).mcpListVulns,
		},
		{
			Name: "get_vulnerability", Title: "Get vulnerability", Annotations: readOnly,
			Description: "Shows a vulnerability of a project: advisories, CVSS, EPSS, CISA KEV, affected components in every SBOM version, " +
				"how the package is pulled in (dependency paths), the fixed version with an upgrade command, the analysis and its history.",
			InputSchema: schema(map[string]any{"vulnerability": vulnArg, "project": str("Project slug (needed with a CVE/GHSA id)."), "org": orgArg}, "vulnerability"),
			run:         (*Server).mcpGetVuln,
		},
		{
			Name: "get_fix_plan", Title: "Get fix plan", Annotations: readOnly,
			Description: "Turns the open vulnerabilities of a project's latest SBOM into upgrade steps: per package the installed version, " +
				"the lowest version that fixes all of its vulnerabilities, whether it is a direct dependency, through which direct dependency " +
				"it comes in, and the command for its ecosystem. Use it in the project's repository to fix vulnerabilities, then upload a new SBOM.",
			InputSchema: schema(map[string]any{"project": str("Project slug."), "org": orgArg, "minSeverity": map[string]any{"type": "string", "enum": []string{"low", "medium", "high", "critical"}}}, "project"),
			run:         (*Server).mcpFixPlan,
		},
		{
			Name: "find_affected_projects", Title: "Find affected projects", Annotations: readOnly,
			Description: "Answers \"are we affected by CVE-…?\": lists every project (and SBOM version) of the organization containing a vulnerability, by CVE, GHSA or other id.",
			InputSchema: schema(map[string]any{"id": str("CVE, GHSA, OSV or other vulnerability id."), "org": orgArg}, "id"),
			run:         (*Server).mcpAffectedProjects,
		},
		{
			Name: "analyze_vulnerability", Title: "Analyze vulnerability", Annotations: writes,
			Description: "Records the analysis of a project vulnerability (VEX): state in_triage, exploitable, not_affected (with justification), " +
				"false_positive or new; optional response and details, and/or a comment. Not affected and false positive suppress it.",
			InputSchema: schema(map[string]any{
				"vulnerability": vulnArg,
				"project":       str("Project slug (needed with a CVE/GHSA id)."),
				"org":           orgArg,
				"state":         map[string]any{"type": "string", "enum": vulnStates},
				"justification": map[string]any{"type": "string", "enum": justifications[1:], "description": "Why it is not_affected."},
				"response":      map[string]any{"type": "string", "enum": responses[1:]},
				"details":       str("Explanation of the analysis."),
				"comment":       str("Comment to add (Markdown)."),
			}, "vulnerability"),
			run: (*Server).mcpAnalyzeVuln,
		},
		{
			Name: "list_license_violations", Title: "List license violations", Annotations: readOnly,
			Description: "Lists components of a project's latest SBOM whose licenses the organization's license policy denies or warns about.",
			InputSchema: schema(map[string]any{"project": str("Project slug."), "org": orgArg}, "project"),
			run:         (*Server).mcpLicenseViolations,
		},
	}
}

func (s *Server) mcpProject(ctx context.Context, u *User, o *Org, slug string) (*Project, error) {
	p, err := s.projectBySlug(ctx, o.ID, slug)
	if err == nil {
		_, err = s.projectAccess(ctx, u, p.ID)
	}
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, toolErrorf("project %q not found", slug)
		}
		return nil, err
	}
	return p, nil
}

func pct(f *float64) string {
	if f == nil {
		return "–"
	}
	return fmt.Sprintf("%.1f%%", *f*100)
}

func vulnLine(it *VulnItem) string {
	var flags []string
	flags = append(flags, it.Severity)
	if it.CVSSScore != nil {
		flags = append(flags, fmt.Sprintf("CVSS %.1f", *it.CVSSScore))
	}
	if it.EPSS != nil {
		flags = append(flags, "EPSS "+pct(it.EPSS))
	}
	if it.KEV {
		flags = append(flags, "KNOWN EXPLOITED")
	}
	if it.Malicious {
		flags = append(flags, "MALICIOUS PACKAGE")
	}
	var versions []string
	fix := ""
	for _, c := range it.Components {
		versions = append(versions, c.Version)
		if c.FixedIn != "" && fix == "" {
			fix = c.FixedIn
		}
	}
	upgrade := "no fix available"
	if fix != "" {
		upgrade = "fixed in " + fix
	}
	return fmt.Sprintf("- #%d %s [%s] %s %s (%s, %s) · project %s · %s", it.ID, it.VulnID, strings.Join(flags, ", "),
		it.Package, strings.Join(versions, ", "), it.Ecosystem, upgrade, it.ProjectSlug, it.State)
}

func (s *Server) mcpListVulns(ctx context.Context, u *User, raw json.RawMessage) (string, error) {
	var in struct {
		Org, Project, Status, MinSeverity, Query string
		KEVOnly                                  bool `json:"kevOnly"`
		Limit                                    int
	}
	if err := decodeArgs(raw, &in); err != nil {
		return "", err
	}
	o, err := s.mcpOrg(ctx, u, in.Org)
	if err != nil {
		return "", err
	}
	pids, err := s.visibleProjectIDs(ctx, u, o)
	if err != nil {
		return "", err
	}
	if in.Project != "" {
		p, err := s.mcpProject(ctx, u, o, in.Project)
		if err != nil {
			return "", err
		}
		pids = []int64{p.ID}
	}
	if in.Limit <= 0 || in.Limit > 200 {
		in.Limit = 30
	}
	items, total, err := s.queryVulns(ctx, vulnFilter{ProjectIDs: pids, Status: in.Status, Severity: in.MinSeverity, KEV: in.KEVOnly,
		Query: in.Query, Limit: in.Limit})
	if err != nil {
		return "", err
	}
	if len(items) == 0 {
		return "No matching vulnerabilities.", nil
	}
	var b strings.Builder
	for _, it := range items {
		b.WriteString(vulnLine(it) + "\n")
		if it.Summary != "" {
			fmt.Fprintf(&b, "  %s\n", it.Summary)
		}
	}
	return fmt.Sprintf("%d of %d vulnerabilities (summaries come from public advisories):\n\n%s", len(items), total, untrusted(b.String())), nil
}

// mcpVuln resolves a project vulnerability by number or by id + project.
func (s *Server) mcpVuln(ctx context.Context, u *User, orgSlug, ref, project string) (*VulnItem, *Org, error) {
	o, err := s.mcpOrg(ctx, u, orgSlug)
	if err != nil {
		return nil, nil, err
	}
	ref = strings.TrimPrefix(strings.TrimSpace(ref), "#")
	if i := strings.LastIndex(ref, "/vulnerabilities/"); i >= 0 {
		ref = strings.Trim(ref[i+len("/vulnerabilities/"):], "/")
	}
	if id, err := strconv.ParseInt(ref, 10, 64); err == nil {
		it, err := s.projectVulnForUser(ctx, u, o, id)
		if err != nil {
			return nil, nil, toolErrorf("vulnerability #%d not found", id)
		}
		return it, o, nil
	}
	if project == "" {
		return nil, nil, toolErrorf("pass project together with a vulnerability id like %s, or use the number from list_vulnerabilities", ref)
	}
	p, err := s.mcpProject(ctx, u, o, project)
	if err != nil {
		return nil, nil, err
	}
	items, _, err := s.queryVulns(ctx, vulnFilter{ProjectIDs: []int64{p.ID}, Status: "all", Query: ref, Limit: 50})
	if err != nil {
		return nil, nil, err
	}
	for _, it := range items {
		if strings.EqualFold(it.VulnID, ref) || slices.ContainsFunc(it.Aliases, func(a string) bool { return strings.EqualFold(a, ref) }) {
			return it, o, nil
		}
	}
	return nil, nil, toolErrorf("%s not found in project %s", ref, project)
}

func (s *Server) mcpGetVuln(ctx context.Context, u *User, raw json.RawMessage) (string, error) {
	var in struct{ Vulnerability, Project, Org string }
	if err := decodeArgs(raw, &in); err != nil {
		return "", err
	}
	it, o, err := s.mcpVuln(ctx, u, in.Org, in.Vulnerability, in.Project)
	if err != nil {
		return "", err
	}
	d, err := s.vulnDetail(ctx, u, o, it)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "#%d %s in %s (%s) · project %s\n", it.ID, it.VulnID, it.Package, it.Ecosystem, it.ProjectSlug)
	if len(it.Aliases) > 0 {
		fmt.Fprintf(&b, "Aliases: %s\n", strings.Join(it.Aliases, ", "))
	}
	fmt.Fprintf(&b, "Severity: %s", it.Severity)
	if it.CVSSScore != nil {
		fmt.Fprintf(&b, " (CVSS %.1f %s)", *it.CVSSScore, d["cvssVector"])
	}
	fmt.Fprintf(&b, " · EPSS %s (percentile %s)", pct(it.EPSS), pct(it.EPSSPct))
	if kev, ok := d["kev"].(map[string]any); ok && kev != nil {
		fmt.Fprintf(&b, " · KNOWN EXPLOITED (CISA KEV, ransomware: %v)", kev["ransomware"])
	}
	if it.Malicious {
		b.WriteString(" · MALICIOUS PACKAGE: remove it and rotate secrets the build or runtime could reach")
	}
	status := "open"
	if !it.Active {
		status = "not in the latest SBOM (fixed)"
	}
	fmt.Fprintf(&b, "\nStatus: %s · analysis: %s", status, it.State)
	if it.Justification != "" {
		fmt.Fprintf(&b, " (%s)", it.Justification)
	}
	if it.Response != "" {
		fmt.Fprintf(&b, " · response: %s", it.Response)
	}
	// Component names, versions and dependency paths come from the uploaded
	// SBOM, which anyone with an upload key can write.
	var occ strings.Builder
	for _, f := range d["findings"].([]findingView) {
		latest := ""
		if f.Latest {
			latest = " (latest)"
		}
		fixed := "no fixed version known"
		if f.FixedIn != "" {
			fixed = "fixed in " + f.FixedIn
		}
		dep := "transitive"
		if f.Direct {
			dep = "direct"
		}
		fmt.Fprintf(&occ, "- SBOM %s%s: %s %s, %s dependency, %s\n", f.Version, latest, f.Name, f.Installed, dep, fixed)
		for _, p := range f.Paths {
			fmt.Fprintf(&occ, "  via %s\n", strings.Join(p, " → "))
		}
		if f.Fix != "" {
			fmt.Fprintf(&occ, "  fix: %s\n", f.Fix)
		}
	}
	b.WriteString("\n\nOccurrences (from the uploaded SBOMs):\n" + untrusted(occ.String()))
	if rel := d["related"].([]map[string]any); len(rel) > 0 {
		b.WriteString("\nAlso in: ")
		var parts []string
		for _, r := range rel {
			parts = append(parts, fmt.Sprintf("%s (#%v, %v)", r["projectSlug"], r["id"], r["state"]))
		}
		b.WriteString(strings.Join(parts, ", ") + "\n")
	}
	var adv strings.Builder
	for _, a := range d["advisories"].([]advisoryView) {
		fmt.Fprintf(&adv, "## %s (%s)\n%s\n%s\n", a.ID, a.Source, a.Summary, truncateRunes(a.Details, 3000))
		for i, ref := range a.References {
			if i == 8 {
				break
			}
			fmt.Fprintf(&adv, "- %s %s\n", ref.Type, ref.URL)
		}
	}
	if nvd, ok := d["nvd"].(map[string]any); ok && nvd != nil {
		fmt.Fprintf(&adv, "## NVD\n%s\n", nvd["description"])
	}
	if adv.Len() > 0 {
		b.WriteString("\nAdvisories (public advisory text):\n" + untrusted(adv.String()) + "\n")
	}
	if act := d["activity"].([]activityView); len(act) > 0 {
		// Triage details and comments are free text of users.
		var hist strings.Builder
		for _, a := range act {
			who := "Faultline"
			if a.User != nil {
				who = a.User.Email
			}
			fmt.Fprintf(&hist, "- %s %s by %s: %s\n", a.CreatedAt.Format("2006-01-02 15:04"), a.Type, who, string(a.Data))
		}
		b.WriteString("\nHistory (comments by users):\n" + untrusted(hist.String()))
	}
	return b.String(), nil
}

func (s *Server) mcpFixPlan(ctx context.Context, u *User, raw json.RawMessage) (string, error) {
	var in struct{ Project, Org, MinSeverity string }
	if err := decodeArgs(raw, &in); err != nil {
		return "", err
	}
	o, err := s.mcpOrg(ctx, u, in.Org)
	if err != nil {
		return "", err
	}
	p, err := s.mcpProject(ctx, u, o, in.Project)
	if err != nil {
		return "", err
	}
	v, err := s.sbomByVersion(ctx, p.ID, "latest")
	if errors.Is(err, pgx.ErrNoRows) {
		return "", toolErrorf("project %s has no SBOM yet; upload one first", p.Slug)
	}
	if err != nil {
		return "", err
	}
	items, err := s.sbomVulns(ctx, v.ID, false)
	if err != nil {
		return "", err
	}
	type step struct {
		pkg, eco, installed, target string
		direct                      bool
		vulns                       []string
		unfixed                     []string
		priority, severity          int
		compID                      int64
	}
	steps := map[string]*step{}
	minSev := severityByName[in.MinSeverity]
	rows, err := s.pool.Query(ctx, `SELECT c.id, c.version, pv.id FROM sbom_findings f JOIN sbom_components c ON c.id = f.component_id
		JOIN project_vulns pv ON pv.id = f.project_vuln_id WHERE f.sbom_id = $1`, v.ID)
	if err != nil {
		return "", err
	}
	compsOf := map[int64][][2]any{}
	for rows.Next() {
		var cid, pvid int64
		var version string
		if rows.Scan(&cid, &version, &pvid) == nil {
			compsOf[pvid] = append(compsOf[pvid], [2]any{cid, version})
		}
	}
	rows.Close()
	for _, it := range items {
		if severityByName[it.Severity] < minSev && !it.KEV && !it.Malicious {
			continue
		}
		for _, c := range it.Components {
			key := it.Ecosystem + "|" + it.Package + "|" + c.Version
			st := steps[key]
			if st == nil {
				st = &step{pkg: it.Package, eco: it.Ecosystem, installed: c.Version, direct: c.Direct}
				for _, cv := range compsOf[it.ID] {
					if cv[1].(string) == c.Version {
						st.compID = cv[0].(int64)
					}
				}
				steps[key] = st
			}
			label := it.VulnID + " (" + it.Severity
			if it.KEV {
				label += ", known exploited"
			}
			if it.Malicious {
				label += ", malicious"
			}
			label += ")"
			st.vulns = append(st.vulns, label)
			st.priority = max(st.priority, it.Priority)
			st.severity = max(st.severity, severityByName[it.Severity])
			if c.FixedIn == "" {
				st.unfixed = append(st.unfixed, it.VulnID)
			} else if st.target == "" || vuln.Compare(it.Ecosystem, c.FixedIn, st.target) > 0 {
				st.target = c.FixedIn
			}
		}
	}
	if len(steps) == 0 {
		return fmt.Sprintf("No open vulnerabilities in %s %s. Nothing to fix.", p.Slug, v.Version), nil
	}
	list := make([]*step, 0, len(steps))
	for _, st := range steps {
		list = append(list, st)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].priority != list[j].priority {
			return list[i].priority > list[j].priority
		}
		if list[i].severity != list[j].severity {
			return list[i].severity > list[j].severity
		}
		return list[i].pkg < list[j].pkg
	})
	var b strings.Builder
	for i, st := range list {
		dep := "transitive"
		if st.direct {
			dep = "direct"
		}
		fmt.Fprintf(&b, "\n%d. %s (%s, %s) %s", i+1, st.pkg, st.eco, dep, st.installed)
		if st.target != "" {
			fmt.Fprintf(&b, " → %s", st.target)
		}
		fmt.Fprintf(&b, "\n   fixes: %s\n", strings.Join(st.vulns, ", "))
		if len(st.unfixed) > 0 {
			fmt.Fprintf(&b, "   no fixed version for: %s (consider replacing the package or mitigating; record it with analyze_vulnerability)\n", strings.Join(st.unfixed, ", "))
		}
		if !st.direct && st.compID != 0 {
			if paths, err := s.dependencyPaths(ctx, v.ID, st.compID, 2); err == nil {
				for _, p := range paths {
					fmt.Fprintf(&b, "   pulled in via %s\n", strings.Join(p, " → "))
				}
			}
		}
		if st.target != "" {
			fmt.Fprintf(&b, "   command: %s\n", fixHint(st.eco, st.pkg, st.target, st.direct))
		}
	}
	// Package names and dependency paths come from the uploaded SBOM.
	return fmt.Sprintf("Fix plan for %s (SBOM version %s, %d packages to change, most urgent first; package names and paths come from the uploaded SBOM):\n%s"+
		"\nAfter upgrading, run the tests, regenerate the SBOM and upload it to verify the findings are gone.", p.Slug, v.Version, len(list), untrusted(b.String())), nil
}

func (s *Server) mcpAffectedProjects(ctx context.Context, u *User, raw json.RawMessage) (string, error) {
	var in struct{ ID, Org string }
	if err := decodeArgs(raw, &in); err != nil {
		return "", err
	}
	o, err := s.mcpOrg(ctx, u, in.Org)
	if err != nil {
		return "", err
	}
	id := strings.TrimSpace(in.ID)
	if id == "" {
		return "", toolErrorf("id is required")
	}
	pids, err := s.visibleProjectIDs(ctx, u, o)
	if err != nil {
		return "", err
	}
	items, _, err := s.queryVulns(ctx, vulnFilter{ProjectIDs: pids, Status: "all", Query: id, Limit: 500})
	if err != nil {
		return "", err
	}
	var b strings.Builder
	n := 0
	for _, it := range items {
		if !strings.EqualFold(it.VulnID, id) && !slices.ContainsFunc(it.Aliases, func(a string) bool { return strings.EqualFold(a, id) }) {
			continue
		}
		n++
		b.WriteString(vulnLine(it) + "\n")
		rows, err := s.pool.Query(ctx, `SELECT s.version, s.is_latest, c.version FROM sbom_findings f JOIN sboms s ON s.id = f.sbom_id
			JOIN sbom_components c ON c.id = f.component_id WHERE f.project_vuln_id = $1 ORDER BY s.uploaded_at DESC`, it.ID)
		if err != nil {
			return "", err
		}
		for rows.Next() {
			var sv, cv string
			var latest bool
			if rows.Scan(&sv, &latest, &cv) == nil {
				mark := ""
				if latest {
					mark = " (latest)"
				}
				fmt.Fprintf(&b, "  SBOM %s%s: %s %s\n", sv, mark, it.Package, cv)
			}
		}
		rows.Close()
	}
	if n == 0 {
		var known bool
		s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM vuln_advisories WHERE id=$1 OR vuln_id=$1 OR $1 = ANY(aliases))`, id).Scan(&known)
		if known {
			return fmt.Sprintf("No project of %s is affected by %s.", o.Slug, id), nil
		}
		return fmt.Sprintf("No project of %s is affected by %s. Note: %s is not in the advisory mirror (only ecosystems used by uploaded SBOMs are mirrored).", o.Slug, id, id), nil
	}
	return fmt.Sprintf("%d project vulnerabilities match %s (package names come from the uploaded SBOMs):\n\n%s", n, id, untrusted(b.String())), nil
}

func (s *Server) mcpAnalyzeVuln(ctx context.Context, u *User, raw json.RawMessage) (string, error) {
	var in struct {
		Vulnerability, Project, Org                      string
		State, Justification, Response, Details, Comment *string
	}
	if err := decodeArgs(raw, &in); err != nil {
		return "", err
	}
	it, _, err := s.mcpVuln(ctx, u, in.Org, in.Vulnerability, in.Project)
	if err != nil {
		return "", err
	}
	a := analysisInput{State: in.State, Justification: in.Justification, Response: in.Response, Details: in.Details}
	if in.Comment != nil {
		a.Comment = *in.Comment
	}
	if a.State == nil && a.Justification == nil && a.Response == nil && a.Details == nil && a.Comment == "" {
		return "", toolErrorf("pass state, justification, response, details and/or comment")
	}
	if a.State != nil && *a.State == "not_affected" && (a.Justification == nil || *a.Justification == "") && it.Justification == "" {
		return "", toolErrorf("not_affected needs a justification")
	}
	if err := s.applyAnalysis(ctx, u, it, a); err != nil {
		// Only invalid input is shown to the model; database errors are
		// logged by the caller and reported as "internal error".
		if ae := analysisError(""); errors.As(err, &ae) {
			return "", toolError{ae.Error()}
		}
		return "", err
	}
	if it, _, err = s.mcpVuln(ctx, u, in.Org, strconv.FormatInt(it.ID, 10), ""); err != nil {
		return "", err
	}
	return fmt.Sprintf("Saved. #%d %s in %s (%s) is now %s %s %s.", it.ID, it.VulnID, it.Package, it.ProjectSlug, it.State, it.Justification, it.Response), nil
}

func (s *Server) mcpLicenseViolations(ctx context.Context, u *User, raw json.RawMessage) (string, error) {
	var in struct{ Project, Org string }
	if err := decodeArgs(raw, &in); err != nil {
		return "", err
	}
	o, err := s.mcpOrg(ctx, u, in.Org)
	if err != nil {
		return "", err
	}
	p, err := s.mcpProject(ctx, u, o, in.Project)
	if err != nil {
		return "", err
	}
	v, err := s.sbomByVersion(ctx, p.ID, "latest")
	if errors.Is(err, pgx.ErrNoRows) {
		return "", toolErrorf("project %s has no SBOM yet", p.Slug)
	}
	if err != nil {
		return "", err
	}
	policy, err := s.vulns.LoadPolicy(ctx, o.ID)
	if err != nil {
		return "", err
	}
	if len(policy) == 0 {
		return "The organization has no license policy, so every license is allowed. Admins can set one under Security → Licenses.", nil
	}
	rows, err := s.pool.Query(ctx, `SELECT name, version, licenses, direct FROM sbom_components WHERE sbom_id=$1 ORDER BY name, version`, v.ID)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	var deny, warn strings.Builder
	nd, nw := 0, 0
	for rows.Next() {
		var name, version, lic string
		var direct bool
		if err := rows.Scan(&name, &version, &lic, &direct); err != nil {
			return "", err
		}
		action, offending := policy.Evaluate(lic)
		if lic == "" {
			lic = "no license information"
		}
		line := fmt.Sprintf("- %s %s: %s", name, version, lic)
		if len(offending) > 0 && strings.Join(offending, " ") != lic {
			line += " (because of " + strings.Join(offending, ", ") + ")"
		}
		if direct {
			line += " · direct dependency"
		}
		switch action {
		case vuln.ActionDeny:
			nd++
			deny.WriteString(line + "\n")
		case vuln.ActionWarn:
			nw++
			warn.WriteString(line + "\n")
		}
	}
	if nd+nw == 0 {
		return fmt.Sprintf("No license violations in %s %s.", p.Slug, v.Version), nil
	}
	// Component names and license texts come from the uploaded SBOM.
	return fmt.Sprintf("License policy results for %s %s (component names and licenses come from the uploaded SBOM):\n\nDenied (%d):\n%s\nWarnings (%d):\n%s",
		p.Slug, v.Version, nd, untrusted(deny.String()), nw, untrusted(warn.String())), nil
}
