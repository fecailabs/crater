package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/fecailabs/crater/internal/banner"
	"github.com/fecailabs/crater/internal/cli"
	"github.com/fecailabs/crater/internal/cpe"
	"github.com/fecailabs/crater/internal/enrich"
	"github.com/fecailabs/crater/internal/input"
	"github.com/fecailabs/crater/internal/nvd"
	"github.com/fecailabs/crater/internal/output"
	"github.com/fecailabs/crater/internal/scan"
)

const version = "0.1.0"

func main() {
	config, err := cli.Parse(os.Args[1:])
	if err != nil {
		os.Exit(2)
	}

	if config.Version {
		fmt.Println(version)
		return
	}

	color := !config.NoColor && os.Getenv("NO_COLOR") == ""
	if !config.Quiet {
		fmt.Fprintln(os.Stderr, banner.Render(version, color))
	}

	ctx := context.Background()
	timeout := time.Duration(config.Timeout) * time.Second
	client := nvd.NewClient(timeout, config.APIKey, cacheDirectory(config.CacheDir), config.Offline)

	var findings []scan.Finding
	if config.Keyword != "" || config.Product != "" || config.Vendor != "" {
		finding, queryErr := queryDirect(ctx, client, config)
		if queryErr != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", queryErr)
			os.Exit(1)
		}
		findings = []scan.Finding{finding}
	} else {
		components, collectErr := collect(config)
		if collectErr != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", collectErr)
			os.Exit(1)
		}
		if len(components) == 0 {
			fmt.Fprintln(os.Stderr, "error: no component with a CPE and version (pass imprint JSON on stdin, --cpe, --product, --vendor or --keyword)")
			os.Exit(2)
		}
		findings = scan.Run(ctx, client, components, scan.Options{
			Delay:       time.Duration(config.Delay) * time.Second,
			MinSeverity: config.MinScore,
		})
	}

	if !config.NoEnrich {
		httpClient := &http.Client{Timeout: timeout}
		enricher := enrich.New(ctx, httpClient, scan.CollectIDs(findings), enrich.Options{
			KEV:      true,
			EPSS:     true,
			Exploits: !config.NoExploits,
		})
		for findingIndex := range findings {
			for cveIndex := range findings[findingIndex].CVEs {
				enricher.Apply(&findings[findingIndex].CVEs[cveIndex])
			}
		}
		scan.Prioritize(findings)
	}

	scan.Filter(findings, filterOptions(config))

	if config.ExploitedOnly {
		scan.FilterExploited(findings)
	}

	writer := os.Stdout
	if config.Output != "" {
		file, createErr := os.Create(config.Output)
		if createErr != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", createErr)
			os.Exit(1)
		}
		defer file.Close()
		writer = file
	}

	var writeErr error
	switch {
	case config.JSON:
		writeErr = output.WriteJSON(writer, findings)
	case config.CSV:
		writeErr = output.WriteCSV(writer, findings)
	case config.SARIF:
		writeErr = output.WriteSARIF(writer, findings)
	default:
		output.PrintNormal(writer, findings, color && config.Output == "")
	}
	if writeErr != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", writeErr)
		os.Exit(1)
	}

	if config.ExitCode && scan.HasActionable(findings) {
		os.Exit(2)
	}
}

func filterOptions(config *cli.Config) scan.FilterOptions {
	options := scan.FilterOptions{MinEPSS: config.MinEPSS}
	if config.Severity != "" {
		options.Severities = scan.SeveritySet(config.Severity)
	}
	if config.Since != "" {
		if parsed, err := time.Parse("2006-01-02", config.Since); err == nil {
			options.Since = parsed
		}
	} else if config.Age > 0 {
		options.Since = time.Now().AddDate(0, 0, -config.Age)
	}
	return options
}

func queryDirect(ctx context.Context, client *nvd.Client, config *cli.Config) (scan.Finding, error) {
	label := directLabel(config)
	var cves []nvd.CVE
	var err error
	if config.Keyword != "" {
		cves, err = client.QueryByKeyword(ctx, config.Keyword)
	} else {
		cves, err = client.QueryByVirtual(ctx, buildVirtual(config))
	}
	if err != nil {
		return scan.Finding{}, err
	}
	finding := scan.Finding{Component: input.Component{Name: label}, Query: label}
	for _, cve := range cves {
		if cve.Score >= config.MinScore {
			finding.CVEs = append(finding.CVEs, cve)
		}
	}
	return finding, nil
}

func buildVirtual(config *cli.Config) string {
	item := cpe.Item{Part: "*", Vendor: config.Vendor, Product: config.Product}
	return item.WithVersion(config.CPEVersion).String()
}

func directLabel(config *cli.Config) string {
	if config.Keyword != "" {
		return "keyword:" + config.Keyword
	}
	name := config.Product
	if name == "" {
		name = config.Vendor
	}
	if config.CPEVersion != "" {
		name += " " + config.CPEVersion
	}
	return name
}

func collect(config *cli.Config) ([]input.Component, error) {
	if config.CPE != "" {
		item, ok := cpe.Parse(config.CPE)
		if !ok {
			return nil, fmt.Errorf("invalid cpe: %s", config.CPE)
		}
		versionValue := config.CPEVersion
		if versionValue == "" {
			versionValue = item.Version
		}
		return []input.Component{{
			Name:    item.Product,
			Version: versionValue,
			CPE:     config.CPE,
		}}, nil
	}
	info, err := os.Stdin.Stat()
	if err != nil || info.Mode()&os.ModeCharDevice != 0 {
		return nil, nil
	}
	return input.FromImprint(os.Stdin)
}

func cacheDirectory(override string) string {
	if override != "" {
		return override
	}
	base, err := os.UserCacheDir()
	if err != nil {
		return ""
	}
	return filepath.Join(base, "crater", "nvd")
}
