package output

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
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

func WriteCSV(writer io.Writer, findings []scan.Finding) error {
	out := csv.NewWriter(writer)
	header := []string{"component", "version", "cve", "score", "severity", "epss", "kev", "exploits", "cwe", "published", "summary"}
	if err := out.Write(header); err != nil {
		return err
	}
	for _, finding := range findings {
		for _, cve := range finding.CVEs {
			kev := ""
			if cve.KnownExploited {
				kev = "true"
			}
			row := []string{
				finding.Component.Name,
				finding.Component.Version,
				cve.ID,
				strconv.FormatFloat(cve.Score, 'f', 1, 64),
				strings.ToUpper(cve.Severity),
				strconv.FormatFloat(cve.EPSS, 'f', 4, 64),
				kev,
				strconv.Itoa(len(cve.Exploits)),
				strings.Join(cve.CWE, ";"),
				cve.Published,
				cve.Summary,
			}
			if err := out.Write(row); err != nil {
				return err
			}
		}
	}
	out.Flush()
	return out.Error()
}

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string         `json:"id"`
	ShortDescription sarifText      `json:"shortDescription"`
	HelpURI          string         `json:"helpUri,omitempty"`
	Properties       sarifRuleProps `json:"properties"`
}

type sarifRuleProps struct {
	Severity string  `json:"severity,omitempty"`
	Score    float64 `json:"score"`
}

type sarifResult struct {
	RuleID  string    `json:"ruleId"`
	Level   string    `json:"level"`
	Message sarifText `json:"message"`
}

type sarifText struct {
	Text string `json:"text"`
}

func WriteSARIF(writer io.Writer, findings []scan.Finding) error {
	var rules []sarifRule
	var results []sarifResult
	seen := make(map[string]bool)
	for _, finding := range findings {
		for _, cve := range finding.CVEs {
			label := finding.Component.Name
			if finding.Component.Version != "" {
				label += " " + finding.Component.Version
			}
			if !seen[cve.ID] {
				seen[cve.ID] = true
				helpURI := ""
				if len(cve.References) > 0 {
					helpURI = cve.References[0]
				}
				rules = append(rules, sarifRule{
					ID:               cve.ID,
					ShortDescription: sarifText{Text: summarize(cve)},
					HelpURI:          helpURI,
					Properties:       sarifRuleProps{Severity: strings.ToUpper(cve.Severity), Score: cve.Score},
				})
			}
			results = append(results, sarifResult{
				RuleID:  cve.ID,
				Level:   sarifLevel(cve.Severity),
				Message: sarifText{Text: fmt.Sprintf("%s: %s", label, summarize(cve))},
			})
		}
	}
	log := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:           "crater",
				InformationURI: "https://github.com/fecailabs/crater",
				Rules:          rules,
			}},
			Results: results,
		}},
	}
	encoder := json.NewEncoder(writer)
	encoder.SetIndent("", "  ")
	return encoder.Encode(log)
}

func summarize(cve nvd.CVE) string {
	if cve.Summary != "" {
		return cve.Summary
	}
	return cve.ID
}

func sarifLevel(severity string) string {
	switch strings.ToUpper(severity) {
	case "CRITICAL", "HIGH":
		return "error"
	case "MEDIUM":
		return "warning"
	default:
		return "note"
	}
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
