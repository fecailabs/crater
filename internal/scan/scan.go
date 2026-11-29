package scan

import (
	"context"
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
