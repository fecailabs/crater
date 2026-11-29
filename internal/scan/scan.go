package scan

import (
	"context"
	"sort"
	"time"

	"github.com/fecailabs/crater/internal/cpe"
	"github.com/fecailabs/crater/internal/input"
	"github.com/fecailabs/crater/internal/nvd"
)

type Finding struct {
	Component input.Component `json:"component"`
	Query     string          `json:"query"`
	CVEs      []nvd.CVE       `json:"cves"`
	Error     string          `json:"error,omitempty"`
}

type Options struct {
	Delay       time.Duration
	MinSeverity float64
}

func Run(ctx context.Context, client *nvd.Client, components []input.Component, options Options) []Finding {
	findings := make([]Finding, 0, len(components))
	for index, component := range components {
		finding := Finding{Component: component}
		item, valid := cpe.Parse(component.CPE)
		if !valid || !item.HasConcreteProduct() {
			finding.Error = "no usable cpe"
			findings = append(findings, finding)
			continue
		}
		query := item.WithVersion(component.Version).String()
		finding.Query = query
		if index > 0 && options.Delay > 0 {
			time.Sleep(options.Delay)
		}
		cves, err := client.QueryByCPE(ctx, query)
		if err != nil {
			finding.Error = err.Error()
			findings = append(findings, finding)
			continue
		}
		for _, cve := range cves {
			if cve.Score < options.MinSeverity {
				continue
			}
			finding.CVEs = append(finding.CVEs, cve)
		}
		findings = append(findings, finding)
	}
	return findings
}

func CollectIDs(findings []Finding) []string {
	seen := make(map[string]bool)
	var ids []string
	for _, finding := range findings {
		for _, cve := range finding.CVEs {
			if !seen[cve.ID] {
				seen[cve.ID] = true
				ids = append(ids, cve.ID)
			}
		}
	}
	return ids
}

func Prioritize(findings []Finding) {
	for index := range findings {
		cves := findings[index].CVEs
		sort.SliceStable(cves, func(a, b int) bool {
			if cves[a].KnownExploited != cves[b].KnownExploited {
				return cves[a].KnownExploited
			}
			hasA := len(cves[a].Exploits) > 0
			hasB := len(cves[b].Exploits) > 0
			if hasA != hasB {
				return hasA
			}
			if cves[a].EPSS != cves[b].EPSS {
				return cves[a].EPSS > cves[b].EPSS
			}
			return cves[a].Score > cves[b].Score
		})
	}
}

func FilterExploited(findings []Finding) {
	for index := range findings {
		var kept []nvd.CVE
		for _, cve := range findings[index].CVEs {
			if cve.KnownExploited || len(cve.Exploits) > 0 {
				kept = append(kept, cve)
			}
		}
		findings[index].CVEs = kept
	}
}

func HasActionable(findings []Finding) bool {
	for _, finding := range findings {
		for _, cve := range finding.CVEs {
			if cve.KnownExploited || cve.Score >= 9.0 {
				return true
			}
		}
	}
	return false
}
