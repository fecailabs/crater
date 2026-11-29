package output

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/fecailabs/crater/internal/input"
	"github.com/fecailabs/crater/internal/nvd"
	"github.com/fecailabs/crater/internal/scan"
)

func sample() []scan.Finding {
	return []scan.Finding{{
		Component: input.Component{Name: "nginx", Version: "1.20.0"},
		CVEs: []nvd.CVE{{
			ID: "CVE-2021-23017", Severity: "CRITICAL", Score: 9.8,
			EPSS: 0.5, Published: "2021-06-01T00:00:00.000", Summary: "resolver off-by-one",
		}},
	}}
}

func TestWriteCSV(t *testing.T) {
	var buffer bytes.Buffer
	if err := WriteCSV(&buffer, sample()); err != nil {
		t.Fatal(err)
	}
	text := buffer.String()
	if !strings.HasPrefix(text, "component,version,cve,") {
		t.Fatalf("missing header: %q", text)
	}
	if !strings.Contains(text, "CVE-2021-23017") || !strings.Contains(text, "9.8") {
		t.Fatalf("missing row data: %q", text)
	}
}

func TestWriteSARIF(t *testing.T) {
	var buffer bytes.Buffer
	if err := WriteSARIF(&buffer, sample()); err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(buffer.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if parsed["version"] != "2.1.0" {
		t.Fatalf("expected sarif 2.1.0, got %v", parsed["version"])
	}
}
