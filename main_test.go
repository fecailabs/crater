package main

import (
	"testing"

	"github.com/fecailabs/crater/internal/cli"
)

func TestBuildVirtual(t *testing.T) {
	got := buildVirtual(&cli.Config{Vendor: "apache", Product: "http_server", CPEVersion: "2.4.49"})
	want := "cpe:2.3:*:apache:http_server:2.4.49:*:*:*:*:*:*:*"
	if got != want {
		t.Fatalf("buildVirtual = %q, want %q", got, want)
	}
	anyVersion := buildVirtual(&cli.Config{Product: "nginx"})
	if anyVersion != "cpe:2.3:*:*:nginx:*:*:*:*:*:*:*:*" {
		t.Fatalf("buildVirtual without version = %q", anyVersion)
	}
}

func TestDirectLabel(t *testing.T) {
	if label := directLabel(&cli.Config{Keyword: "heartbleed"}); label != "keyword:heartbleed" {
		t.Fatalf("keyword label = %q", label)
	}
	if label := directLabel(&cli.Config{Product: "nginx", CPEVersion: "1.20.0"}); label != "nginx 1.20.0" {
		t.Fatalf("product label = %q", label)
	}
}
