package cli

import (
	"flag"
	"os"
	"strings"
)

type Config struct {
	CPE           string
	CPEVersion    string
	Vendor        string
	Product       string
	Keyword       string
	MinScore      float64
	MinEPSS       float64
	Severity      string
	Since         string
	Age           int
	Delay         int
	Timeout       int
	APIKey        string
	CacheDir      string
	Offline       bool
	NoEnrich      bool
	NoExploits    bool
	ExploitedOnly bool
	ExitCode      bool
	JSON          bool
	CSV           bool
	SARIF         bool
	Output        string
	NoColor       bool
	Quiet         bool
	Version       bool
}

func Parse(args []string) (*Config, error) {
	set := flag.NewFlagSet("crater", flag.ContinueOnError)
	config := &Config{}
	set.StringVar(&config.CPE, "cpe", "", "a single CPE to look up instead of imprint input")
	set.StringVar(&config.CPEVersion, "cpe-version", "", "version to inject into --cpe, --product or --vendor")
	set.StringVar(&config.Vendor, "vendor", "", "search by vendor name instead of a full CPE")
	set.StringVar(&config.Product, "product", "", "search by product name instead of a full CPE")
	set.StringVar(&config.Keyword, "keyword", "", "free-text keyword search against NVD")
	set.Float64Var(&config.MinScore, "min", 0, "minimum CVSS base score to report")
	set.Float64Var(&config.MinEPSS, "epss", 0, "minimum EPSS probability to report (0 to 1)")
	set.StringVar(&config.Severity, "severity", "", "comma-separated severity labels to keep (e.g. critical,high)")
	set.StringVar(&config.Since, "since", "", "only CVEs published on or after this date (YYYY-MM-DD)")
	set.IntVar(&config.Age, "age", 0, "only CVEs published within this many days")
	set.IntVar(&config.Delay, "delay", 6, "seconds between NVD requests")
	set.IntVar(&config.Timeout, "timeout", 30, "per-request timeout in seconds")
	set.StringVar(&config.APIKey, "api-key", os.Getenv("NVD_API_KEY"), "NVD API key")
	set.StringVar(&config.CacheDir, "cache", "", "directory for the local NVD response cache")
	set.BoolVar(&config.Offline, "offline", false, "answer only from the local cache, no network")
	set.BoolVar(&config.NoEnrich, "no-enrich", false, "skip KEV, EPSS and exploit enrichment")
	set.BoolVar(&config.NoExploits, "no-exploits", false, "skip the Exploit-DB lookup")
	set.BoolVar(&config.ExploitedOnly, "exploited", false, "only report CVEs that are known-exploited or have a public exploit")
	set.BoolVar(&config.ExitCode, "exit-code", false, "exit non-zero when a known-exploited or critical CVE is found")
	set.BoolVar(&config.JSON, "json", false, "write results as JSON")
	set.BoolVar(&config.CSV, "csv", false, "write results as CSV")
	set.BoolVar(&config.SARIF, "sarif", false, "write results as SARIF 2.1.0")
	set.StringVar(&config.Output, "o", "", "write output to a file")
	set.BoolVar(&config.NoColor, "nc", false, "disable coloured output")
	set.BoolVar(&config.Quiet, "q", false, "suppress the banner")
	set.BoolVar(&config.Version, "version", false, "print the version and exit")
	if err := set.Parse(partition(args)); err != nil {
		return nil, err
	}
	if config.APIKey != "" && config.Delay == 6 {
		config.Delay = 1
	}
	return config, nil
}

func partition(args []string) []string {
	valueFlags := map[string]bool{
		"cpe": true, "cpe-version": true, "vendor": true, "product": true,
		"keyword": true, "min": true, "epss": true, "severity": true,
		"since": true, "age": true, "delay": true,
		"timeout": true, "api-key": true, "cache": true, "o": true,
	}
	var flagArgs []string
	for index := 0; index < len(args); index++ {
		token := args[index]
		if strings.HasPrefix(token, "-") && token != "-" {
			flagArgs = append(flagArgs, token)
			name := strings.TrimLeft(token, "-")
			if !strings.Contains(name, "=") && valueFlags[name] && index+1 < len(args) {
				index++
				flagArgs = append(flagArgs, args[index])
			}
		}
	}
	return flagArgs
}
