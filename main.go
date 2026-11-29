package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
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

	components, err := collect(config)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	if len(components) == 0 {
		fmt.Fprintln(os.Stderr, "error: no component with a CPE and version (pass imprint JSON on stdin or --cpe)")
		os.Exit(2)
	}

	ctx := context.Background()
	timeout := time.Duration(config.Timeout) * time.Second
	client := nvd.NewClient(timeout, config.APIKey)
	findings := scan.Run(ctx, client, components, scan.Options{
		Delay:       time.Duration(config.Delay) * time.Second,
		MinSeverity: config.MinScore,
	})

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

	if config.JSON {
		if writeErr := output.WriteJSON(writer, findings); writeErr != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", writeErr)
			os.Exit(1)
		}
	} else {
		output.PrintNormal(writer, findings, color && config.Output == "")
	}

	if config.ExitCode && scan.HasActionable(findings) {
		os.Exit(2)
	}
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
