package scan

import (
	"strings"
	"time"

	"github.com/fecailabs/crater/internal/nvd"
)

type FilterOptions struct {
	MinEPSS    float64
	Severities map[string]bool
	Since      time.Time
}

func (o FilterOptions) active() bool {
	return o.MinEPSS > 0 || len(o.Severities) > 0 || !o.Since.IsZero()
}

func Filter(findings []Finding, options FilterOptions) {
	if !options.active() {
		return
	}
	for index := range findings {
		var kept []nvd.CVE
		for _, cve := range findings[index].CVEs {
			if options.MinEPSS > 0 && cve.EPSS < options.MinEPSS {
				continue
			}
			if len(options.Severities) > 0 && !options.Severities[strings.ToUpper(cve.Severity)] {
				continue
			}
			if !options.Since.IsZero() {
				published := parsePublished(cve.Published)
				if published.IsZero() || published.Before(options.Since) {
					continue
				}
			}
			kept = append(kept, cve)
		}
		findings[index].CVEs = kept
	}
}

func SeveritySet(spec string) map[string]bool {
	set := make(map[string]bool)
	for _, part := range strings.Split(spec, ",") {
		part = strings.ToUpper(strings.TrimSpace(part))
		if part != "" {
			set[part] = true
		}
	}
	return set
}

func parsePublished(value string) time.Time {
	layouts := []string{
		"2006-01-02T15:04:05.000",
		"2006-01-02T15:04:05",
		time.RFC3339,
		"2006-01-02T15:04Z",
	}
	for _, layout := range layouts {
		if parsed, err := time.Parse(layout, value); err == nil {
			return parsed
		}
	}
	return time.Time{}
}
