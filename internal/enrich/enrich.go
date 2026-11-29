package enrich

import (
	"context"
	"net/http"

	"github.com/fecailabs/crater/internal/nvd"
)

type Options struct {
	KEV      bool
	EPSS     bool
	Exploits bool
}

type Enricher struct {
	kev       *Kev
	exploitdb *ExploitDB
	epss      map[string]EpssScore
}

func New(ctx context.Context, client *http.Client, ids []string, options Options) *Enricher {
	enricher := &Enricher{epss: make(map[string]EpssScore)}
	if options.KEV {
		enricher.kev = LoadKev(ctx, client)
	}
	if options.Exploits {
		enricher.exploitdb = LoadExploitDB(ctx, client)
	}
	if options.EPSS && len(ids) > 0 {
		enricher.epss = FetchEpss(ctx, client, ids)
	}
	return enricher
}

func (e *Enricher) Apply(cve *nvd.CVE) {
	if e.kev != nil {
		if entry, ok := e.kev.Lookup(cve.ID); ok {
			cve.KnownExploited = true
			cve.KevDateAdded = entry.DateAdded
		}
	}
	if score, ok := e.epss[cve.ID]; ok {
		cve.EPSS = score.Score
		cve.EPSSPercentile = score.Percentile
	}
	if e.exploitdb != nil {
		if urls := e.exploitdb.Lookup(cve.ID); len(urls) > 0 {
			cve.Exploits = urls
		}
	}
}
