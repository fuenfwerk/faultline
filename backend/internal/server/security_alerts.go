package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"faultline/internal/vulndb"
)

var severityLevels = map[string]string{"critical": "fatal", "high": "error", "medium": "warning", "low": "info", "unknown": "debug"}

// OnSecurityEvents implements vulndb.Hook: it evaluates the security
// conditions of alert rules. Each rule alerts once per vulnerability and
// reason.
func (s *Server) OnSecurityEvents(ctx context.Context, events []vulndb.Event) {
	for _, ev := range events {
		rules := s.rulesForProject(ctx, ev.ProjectID)
		if len(rules) == 0 {
			continue
		}
		var orgID int64
		if s.pool.QueryRow(ctx, `SELECT org_id FROM projects WHERE id=$1`, ev.ProjectID).Scan(&orgID) != nil {
			continue
		}
		it, err := scanVulnItem(s.pool.QueryRow(ctx, `SELECT `+vulnItemColumns+vulnItemFrom+` WHERE pv.id = $1`, ev.ProjectVulnID))
		if err != nil {
			continue
		}
		if it.State == "not_affected" || it.State == "false_positive" || !it.Active {
			continue
		}
		for _, r := range rules {
			reason := securityReason(r, ev, it)
			if reason == "" {
				continue
			}
			var done bool
			s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM alert_history WHERE rule_id=$1 AND project_vuln_id=$2 AND reason=$3)`,
				r.ID, it.ID, reason).Scan(&done)
			if done {
				continue
			}
			s.fireSecurityRule(ctx, r, it, reason)
		}
	}
}

func securityReason(r *AlertRule, ev vulndb.Event, it *VulnItem) string {
	c := r.Conditions
	switch ev.Kind {
	case vulndb.EventKEV:
		if c.KnownExploited {
			return "Now known exploited"
		}
	case vulndb.EventNew, vulndb.EventReopened:
		if c.KnownExploited && (it.KEV || it.Malicious) {
			if it.Malicious {
				return "Malicious package"
			}
			return "Known exploited vulnerability"
		}
		if v := c.Vulnerability; v != nil && severityByName[it.Severity] >= severityByName[v.MinSeverity] {
			if ev.Kind == vulndb.EventReopened {
				return "Vulnerability is back"
			}
			return "New vulnerability"
		}
	}
	return ""
}

func (s *Server) fireSecurityRule(ctx context.Context, r *AlertRule, it *VulnItem, reason string) {
	var histID int64
	if err := s.pool.QueryRow(ctx, `INSERT INTO alert_history (rule_id, project_id, project_vuln_id, reason) VALUES ($1, $2, $3, $4) RETURNING id`,
		r.ID, it.ProjectID, it.ID, reason).Scan(&histID); err != nil {
		slog.Error("recording alert failed", "err", err)
		return
	}
	s.pool.Exec(ctx, `UPDATE alert_rules SET last_fired_at=now() WHERE id=$1`, r.ID)
	m := s.securityMessage(ctx, r, it, reason)
	go func() {
		s.alerts.sem <- struct{}{}
		defer func() { <-s.alerts.sem }()
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		results := s.deliver(ctx, r.OrgID, r.ChannelIDs, m)
		b, _ := json.Marshal(results)
		s.pool.Exec(ctx, `UPDATE alert_history SET results=$2 WHERE id=$1`, histID, b)
	}()
}

func (s *Server) vulnURL(ctx context.Context, it *VulnItem) string {
	var org string
	s.pool.QueryRow(ctx, `SELECT o.slug FROM projects p JOIN organizations o ON o.id = p.org_id WHERE p.id=$1`, it.ProjectID).Scan(&org)
	return fmt.Sprintf("%s/o/%s/security/vulnerabilities/%d", s.cfg.BaseURL, org, it.ID)
}

func (s *Server) securityMessage(ctx context.Context, r *AlertRule, it *VulnItem, reason string) alertMessage {
	var installed, fixed []string
	for _, c := range it.Components {
		installed = append(installed, c.Version)
		if c.FixedIn != "" {
			fixed = append(fixed, c.FixedIn)
		}
	}
	culprit := it.Package + " " + strings.Join(installed, ", ")
	if len(fixed) > 0 {
		culprit += " → fixed in " + fixed[0]
	} else {
		culprit += " · no fix available"
	}
	title := it.VulnID
	if it.Summary != "" {
		title += ": " + it.Summary
	}
	facts := [][2]string{{"Project", it.ProjectName}, {"Severity", it.Severity}}
	if it.CVSSScore != nil {
		facts = append(facts, [2]string{"CVSS", fmt.Sprintf("%.1f", *it.CVSSScore)})
	}
	if it.EPSS != nil {
		facts = append(facts, [2]string{"EPSS", fmt.Sprintf("%.1f%%", *it.EPSS*100)})
	}
	if it.KEV {
		facts = append(facts, [2]string{"Exploited", "listed in CISA KEV"})
	}
	if it.Malicious {
		facts = append(facts, [2]string{"Malicious", "package contains malware"})
	}
	url := s.vulnURL(ctx, it)
	return alertMessage{
		RuleName: r.Name, Reason: reason, Title: title, Culprit: culprit, ShortID: it.VulnID, Level: severityLevels[it.Severity],
		Project: it.ProjectName, URL: url, OrgID: r.OrgID, ProjectID: it.ProjectID, Facts: facts,
		Vulnerability: map[string]any{
			"id": it.VulnID, "aliases": it.Aliases, "summary": it.Summary, "severity": it.Severity, "cvssScore": it.CVSSScore,
			"epss": it.EPSS, "kev": it.KEV, "malicious": it.Malicious, "package": it.Package, "ecosystem": it.Ecosystem,
			"installed": installed, "fixedIn": fixed, "project": it.ProjectSlug, "url": url,
		},
	}
}
