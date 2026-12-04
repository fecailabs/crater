package nvd

import (
	"net/url"
	"testing"
)

func TestCacheRoundTrip(t *testing.T) {
	dir := t.TempDir()
	writer := &Client{cacheDir: dir}
	params := url.Values{}
	params.Set("keywordSearch", "heartbleed")
	writer.saveCache(params, []CVE{{ID: "CVE-2014-0160", Score: 7.5}})

	reader := &Client{cacheDir: dir, offline: true}
	got, err := reader.loadCache(params)
	if err != nil {
		t.Fatalf("loadCache error: %v", err)
	}
	if len(got) != 1 || got[0].ID != "CVE-2014-0160" {
		t.Fatalf("unexpected cache contents: %+v", got)
	}

	missing := url.Values{}
	missing.Set("keywordSearch", "shellshock")
	empty, err := reader.loadCache(missing)
	if err != nil || len(empty) != 0 {
		t.Fatalf("expected empty for unsynced query, got %+v err %v", empty, err)
	}
}

func TestOfflineWithoutCacheErrors(t *testing.T) {
	client := &Client{offline: true}
	if _, err := client.loadCache(url.Values{}); err == nil {
		t.Fatal("expected an error when offline without a cache directory")
	}
}
