package cpe

import "testing"

func TestParseAndWithVersion(t *testing.T) {
	item, ok := Parse("cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*")
	if !ok {
		t.Fatal("expected parse to succeed")
	}
	if item.Vendor != "f5" || item.Product != "nginx" {
		t.Fatalf("unexpected vendor/product: %+v", item)
	}
	if !item.HasConcreteProduct() {
		t.Fatal("expected concrete product")
	}
	got := item.WithVersion("1.25.3").String()
	want := "cpe:2.3:a:f5:nginx:1.25.3:*:*:*:*:*:*:*"
	if got != want {
		t.Fatalf("WithVersion => %q want %q", got, want)
	}
}

func TestParseRejectsNonCPE(t *testing.T) {
	if _, ok := Parse("nginx 1.25"); ok {
		t.Fatal("expected rejection of non-cpe string")
	}
}
