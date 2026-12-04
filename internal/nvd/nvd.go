package nvd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const endpoint = "https://services.nvd.nist.gov/rest/json/cves/2.0"

const pageSize = 200

type CVE struct {
	ID             string   `json:"id"`
	Severity       string   `json:"severity,omitempty"`
	Score          float64  `json:"score,omitempty"`
	Vector         string   `json:"vector,omitempty"`
	CWE            []string `json:"cwe,omitempty"`
	Published      string   `json:"published,omitempty"`
	Summary        string   `json:"summary,omitempty"`
	References     []string `json:"references,omitempty"`
	KnownExploited bool     `json:"knownExploited,omitempty"`
	KevDateAdded   string   `json:"kevDateAdded,omitempty"`
	EPSS           float64  `json:"epss,omitempty"`
	EPSSPercentile float64  `json:"epssPercentile,omitempty"`
	Exploits       []string `json:"exploits,omitempty"`
}

type Client struct {
	http     *http.Client
	apiKey   string
	cacheDir string
	offline  bool
}

func NewClient(timeout time.Duration, apiKey, cacheDir string, offline bool) *Client {
	return &Client{
		http:     &http.Client{Timeout: timeout},
		apiKey:   apiKey,
		cacheDir: cacheDir,
		offline:  offline,
	}
}

type apiResponse struct {
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE apiCVE `json:"cve"`
	} `json:"vulnerabilities"`
}

type apiCVE struct {
	ID           string `json:"id"`
	Published    string `json:"published"`
	Descriptions []struct {
		Lang  string `json:"lang"`
		Value string `json:"value"`
	} `json:"descriptions"`
	Metrics struct {
		V31 []apiCvss `json:"cvssMetricV31"`
		V30 []apiCvss `json:"cvssMetricV30"`
		V2  []apiCvss `json:"cvssMetricV2"`
	} `json:"metrics"`
	References []struct {
		URL string `json:"url"`
	} `json:"references"`
	Weaknesses []struct {
		Description []struct {
			Lang  string `json:"lang"`
			Value string `json:"value"`
		} `json:"description"`
	} `json:"weaknesses"`
}

type apiCvss struct {
	BaseSeverity string `json:"baseSeverity"`
	CvssData     struct {
		BaseScore    float64 `json:"baseScore"`
		BaseSeverity string  `json:"baseSeverity"`
		VectorString string  `json:"vectorString"`
	} `json:"cvssData"`
}

func (c *Client) QueryByCPE(ctx context.Context, cpeName string) ([]CVE, error) {
	params := url.Values{}
	params.Set("cpeName", cpeName)
	return c.query(ctx, params)
}

func (c *Client) QueryByVirtual(ctx context.Context, matchString string) ([]CVE, error) {
	params := url.Values{}
	params.Set("virtualMatchString", matchString)
	return c.query(ctx, params)
}

func (c *Client) QueryByKeyword(ctx context.Context, keyword string) ([]CVE, error) {
	params := url.Values{}
	params.Set("keywordSearch", keyword)
	return c.query(ctx, params)
}

func (c *Client) query(ctx context.Context, params url.Values) ([]CVE, error) {
	if c.offline {
		return c.loadCache(params)
	}
	var out []CVE
	start := 0
	for {
		page, total, err := c.fetchPage(ctx, params, start)
		if err != nil {
			return nil, err
		}
		out = append(out, page...)
		start += pageSize
		if start >= total || len(page) == 0 {
			break
		}
	}
	sort.Slice(out, func(a, b int) bool {
		if out[a].Score != out[b].Score {
			return out[a].Score > out[b].Score
		}
		return out[a].ID > out[b].ID
	})
	c.saveCache(params, out)
	return out, nil
}

func cacheKey(params url.Values) string {
	sum := sha256.Sum256([]byte(params.Encode()))
	return hex.EncodeToString(sum[:])
}

func (c *Client) loadCache(params url.Values) ([]CVE, error) {
	if c.cacheDir == "" {
		return nil, fmt.Errorf("offline mode requires a cache directory")
	}
	data, err := os.ReadFile(filepath.Join(c.cacheDir, cacheKey(params)+".json"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []CVE
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *Client) saveCache(params url.Values, cves []CVE) {
	if c.cacheDir == "" {
		return
	}
	if err := os.MkdirAll(c.cacheDir, 0o755); err != nil {
		return
	}
	data, err := json.Marshal(cves)
	if err != nil {
		return
	}
	_ = os.WriteFile(filepath.Join(c.cacheDir, cacheKey(params)+".json"), data, 0o644)
}

func (c *Client) fetchPage(ctx context.Context, params url.Values, start int) ([]CVE, int, error) {
	query := url.Values{}
	for key, values := range params {
		for _, value := range values {
			query.Add(key, value)
		}
	}
	query.Set("resultsPerPage", fmt.Sprintf("%d", pageSize))
	query.Set("startIndex", fmt.Sprintf("%d", start))
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+"?"+query.Encode(), nil)
	if err != nil {
		return nil, 0, err
	}
	request.Header.Set("Accept", "application/json")
	if c.apiKey != "" {
		request.Header.Set("apiKey", c.apiKey)
	}

	response, err := c.do(request)
	if err != nil {
		return nil, 0, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("nvd request failed: %s", response.Status)
	}
	body, err := io.ReadAll(response.Body)
	if err != nil {
		return nil, 0, err
	}
	var parsed apiResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, 0, err
	}
	out := make([]CVE, 0, len(parsed.Vulnerabilities))
	for _, item := range parsed.Vulnerabilities {
		out = append(out, convert(item.CVE))
	}
	return out, parsed.TotalResults, nil
}

func (c *Client) do(request *http.Request) (*http.Response, error) {
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		response, err := c.http.Do(request.Clone(request.Context()))
		if err != nil {
			lastErr = err
		} else if response.StatusCode == http.StatusForbidden || response.StatusCode == http.StatusTooManyRequests {
			response.Body.Close()
			lastErr = fmt.Errorf("rate limited: %s", response.Status)
		} else {
			return response, nil
		}
		time.Sleep(time.Duration(attempt+1) * 6 * time.Second)
	}
	return nil, lastErr
}

func convert(raw apiCVE) CVE {
	score, severity, vector := severity(raw)
	cve := CVE{
		ID:        raw.ID,
		Severity:  severity,
		Score:     score,
		Vector:    vector,
		CWE:       weaknesses(raw),
		Published: raw.Published,
		Summary:   description(raw),
	}
	seen := make(map[string]bool)
	for _, reference := range raw.References {
		if reference.URL != "" && !seen[reference.URL] {
			seen[reference.URL] = true
			cve.References = append(cve.References, reference.URL)
		}
	}
	return cve
}

func severity(raw apiCVE) (float64, string, string) {
	if len(raw.Metrics.V31) > 0 {
		d := raw.Metrics.V31[0].CvssData
		return d.BaseScore, d.BaseSeverity, d.VectorString
	}
	if len(raw.Metrics.V30) > 0 {
		d := raw.Metrics.V30[0].CvssData
		return d.BaseScore, d.BaseSeverity, d.VectorString
	}
	if len(raw.Metrics.V2) > 0 {
		m := raw.Metrics.V2[0]
		return m.CvssData.BaseScore, strings.ToUpper(m.BaseSeverity), m.CvssData.VectorString
	}
	return 0, "", ""
}

func weaknesses(raw apiCVE) []string {
	seen := make(map[string]bool)
	var out []string
	for _, weakness := range raw.Weaknesses {
		for _, entry := range weakness.Description {
			if entry.Lang == "en" && strings.HasPrefix(entry.Value, "CWE-") && !seen[entry.Value] {
				seen[entry.Value] = true
				out = append(out, entry.Value)
			}
		}
	}
	return out
}

func description(raw apiCVE) string {
	for _, d := range raw.Descriptions {
		if d.Lang == "en" {
			return strings.Join(strings.Fields(d.Value), " ")
		}
	}
	return ""
}
