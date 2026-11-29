package output

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/fecailabs/crater/internal/nvd"
	"github.com/fecailabs/crater/internal/scan"
)

const (
	reset  = "\x1b[0m"
	bold   = "\x1b[1m"
	dim    = "\x1b[90m"
	red    = "\x1b[31m"
	orange = "\x1b[33m"
	yellow = "\x1b[93m"
	cyan   = "\x1b[36m"
	green  = "\x1b[32m"
)

func WriteJSON(writer io.Writer, findings []scan.Finding) error {
	encoder := json.NewEncoder(writer)
	encoder.SetIndent("", "  ")
	return encoder.Encode(findings)
}

func PrintNormal(writer io.Writer, findings []scan.Finding, color bool) {
	for _, finding := range findings {
		label := finding.Component.Name
		if finding.Component.Version != "" {
			label += " " + finding.Component.Version
		}
		header(writer, label, finding, color)
		if finding.Error != "" {
			continue
		}
		if len(finding.CVEs) == 0 {
			line(writer, "  no known CVEs", dim, color)
			continue
		}
		for _, cve := range finding.CVEs {
			printCVE(writer, cve, color)
		}
	}
}

func header(writer io.Writer, label string, finding scan.Finding, color bool) {
	count := len(finding.CVEs)
	suffix := fmt.Sprintf("%d CVE(s)", count)
	if finding.Error != "" {
		suffix = finding.Error
	}
	if color {
		fmt.Fprintf(writer, "\n%s%s%s  %s%s%s\n", bold, label, reset, dim, suffix, reset)
	} else {
		fmt.Fprintf(writer, "\n%s  (%s)\n", label, suffix)
	}
}

func printCVE(writer io.Writer, cve nvd.CVE, color bool) {
	score := fmt.Sprintf("%.1f", cve.Score)
	sev := strings.ToUpper(cve.Severity)
	summary := cve.Summary
	if len(summary) > 90 {
		summary = summary[:90] + "..."
	}
	tags := tagsOf(cve, color)
	if color {
		fmt.Fprintf(writer, "  %s%-16s%s %s%-4s %-8s%s %s %s%s%s\n",
			bold, cve.ID, reset, severityColor(cve.Severity), score, sev, reset, tags, dim, summary, reset)
	} else {
		fmt.Fprintf(writer, "  %-16s %-4s %-8s %s %s\n", cve.ID, score, sev, plainTags(cve), summary)
	}
}

func tagsOf(cve nvd.CVE, color bool) string {
	var parts []string
	if cve.KnownExploited {
		parts = append(parts, red+bold+"KEV"+reset)
	}
	if len(cve.Exploits) > 0 {
		parts = append(parts, orange+fmt.Sprintf("exploit:%d", len(cve.Exploits))+reset)
	}
	if cve.EPSS > 0 {
		parts = append(parts, "\x1b[35m"+fmt.Sprintf("epss:%.0f%%", cve.EPSS*100)+reset)
	}
	return strings.Join(parts, " ")
}

func plainTags(cve nvd.CVE) string {
	var parts []string
	if cve.KnownExploited {
		parts = append(parts, "KEV")
	}
	if len(cve.Exploits) > 0 {
		parts = append(parts, fmt.Sprintf("exploit:%d", len(cve.Exploits)))
	}
	if cve.EPSS > 0 {
		parts = append(parts, fmt.Sprintf("epss:%.0f%%", cve.EPSS*100))
	}
	return strings.Join(parts, " ")
}

func line(writer io.Writer, text, colorCode string, color bool) {
	if color {
		fmt.Fprintf(writer, "%s%s%s\n", colorCode, text, reset)
	} else {
		fmt.Fprintln(writer, text)
	}
}

func severityColor(severity string) string {
	switch strings.ToUpper(severity) {
	case "CRITICAL":
		return red
	case "HIGH":
		return orange
	case "MEDIUM":
		return yellow
	case "LOW":
		return cyan
	default:
		return green
	}
}
