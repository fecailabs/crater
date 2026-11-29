package scan

import (
	"testing"
	"time"

	"github.com/fecailabs/crater/internal/nvd"
)

func TestFilter(t *testing.T) {
	findings := []Finding{{CVEs: []nvd.CVE{
		{ID: "CVE-A", Severity: "CRITICAL", EPSS: 0.9, Published: "2024-06-01T00:00:00.000"},
		{ID: "CVE-B", Severity: "LOW", EPSS: 0.1, Published: "2019-01-01T00:00:00.000"},
		{ID: "CVE-C", Severity: "CRITICAL", EPSS: 0.2, Published: "2015-01-01T00:00:00.000"},
	}}}
	Filter(findings, FilterOptions{
		MinEPSS:    0.5,
		Severities: SeveritySet("critical,high"),
		Since:      time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC),
	})
	if len(findings[0].CVEs) != 1 || findings[0].CVEs[0].ID != "CVE-A" {
		t.Fatalf("expected only CVE-A, got %+v", findings[0].CVEs)
	}
}

func TestParsePublished(t *testing.T) {
	if parsePublished("2021-10-05T19:15:00.000").IsZero() {
		t.Fatal("expected a parsed time")
	}
	if !parsePublished("not-a-date").IsZero() {
		t.Fatal("expected zero time for garbage")
	}
}
