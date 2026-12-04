# crater

```
                   __
  ______________ _/ /____  _____
 / ___/ ___/ __ `/ __/ _ \/ ___/
/ /__/ /  / /_/ / /_/  __/ /
\___/_/   \__,_/\__/\___/_/

                   github.com/fecailabs
```

crater turns detected technologies into known vulnerabilities. It takes a product and
version — as a CPE, or straight from [imprint](https://github.com/fecailabs/imprint)'s
output — and matches it against the National Vulnerability Database (NVD), then enriches
each CVE with the signals that tell you which ones actually matter: CISA **KEV**
(known-exploited in the wild), **EPSS** (exploitation probability), public **exploits**
from Exploit-DB, and the **CWE** weakness type. Findings are ranked by real-world risk,
not just CVSS. Written in Go, it ships as one static binary and runs keyless.

## The chain

```
imprint target.com -json  |  crater
   (technology + version + CPE)      (CVEs per technology)
```

imprint identifies what is running and its version; crater reports what is known to be
vulnerable in it.

## Installation

Requires Go 1.23 or newer.

```bash
git clone https://github.com/fecailabs/crater
cd crater
go build -o crater .
```

Or:

```bash
go install github.com/fecailabs/crater@latest
```

## Usage

From imprint, end to end:

```bash
imprint example.com -json | crater
```

A single CPE and version directly:

```bash
crater --cpe "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*" --cpe-version 1.20.0
```

By product or vendor, without building a CPE:

```bash
crater --vendor apache --product http_server --cpe-version 2.4.49
```

By free-text keyword:

```bash
crater --keyword heartbleed
```

Only high-impact findings, as JSON:

```bash
imprint example.com -json | crater --min 7.0 -json -o cves.json
```

Critical CVEs with a high EPSS, published in the last year, as SARIF for code scanning:

```bash
crater --product openssl --severity critical --epss 0.5 --age 365 --sarif -o crater.sarif
```

Only vulnerabilities with a public exploit or known to be exploited, failing the command
when one is found (useful in CI):

```bash
imprint example.com -json | crater --exploited --exit-code
```

## Offline use

Every online lookup is cached to disk (under the user cache directory, or `--cache <DIR>`).
Run the queries you need once while connected, then repeat them with `--offline` on an
air-gapped host to answer purely from that cache:

```bash
crater --product openssl --cache ./nvd
crater --product openssl --cache ./nvd --offline
```

## Rate limit and API key

crater queries the public NVD API, which is keyless but rate-limited. A free
[NVD API key](https://nvd.nist.gov/developers/request-an-api-key) raises the limit and
lets crater space requests more tightly:

```bash
export NVD_API_KEY=your-key
imprint example.com -json | crater
```

## Options

| Option | Description |
|--------|-------------|
| `--cpe <CPE>` | Look up a single CPE instead of reading imprint input |
| `--cpe-version <V>` | Version to inject into `--cpe`, `--product` or `--vendor` |
| `--vendor <NAME>` | Search by vendor name instead of a full CPE |
| `--product <NAME>` | Search by product name instead of a full CPE |
| `--keyword <TEXT>` | Free-text keyword search against NVD |
| `--min <SCORE>` | Minimum CVSS base score to report |
| `--epss <P>` | Minimum EPSS probability to report (0 to 1) |
| `--severity <LIST>` | Comma-separated severity labels to keep (e.g. `critical,high`) |
| `--since <DATE>` | Only CVEs published on or after this date (`YYYY-MM-DD`) |
| `--age <DAYS>` | Only CVEs published within this many days |
| `--exploited` | Only report CVEs that are known-exploited (KEV) or have a public exploit |
| `--no-exploits` | Skip the Exploit-DB lookup |
| `--no-enrich` | Skip KEV, EPSS and exploit enrichment (NVD only) |
| `--exit-code` | Exit non-zero when a known-exploited or critical CVE is found |
| `--delay <SECS>` | Seconds between NVD requests (default: 6, or 1 with a key) |
| `--timeout <SECS>` | Per-request timeout (default: 30) |
| `--api-key <KEY>` | NVD API key (or `NVD_API_KEY`) |
| `--cache <DIR>` | Directory for the local NVD response cache (default: user cache dir) |
| `--offline` | Answer only from the local cache, no network |
| `-json` | Write results as JSON |
| `--csv` | Write results as CSV |
| `--sarif` | Write results as SARIF 2.1.0 |
| `-o <FILE>` | Write output to a file |
| `-nc` | Disable coloured output |
| `-q` | Suppress the banner |
| `-version` | Print the version and exit |

## Output

Terminal output lists, per technology, each matching CVE with its CVSS score and severity,
a `KEV` badge when it is known to be exploited, `exploit:n` when public exploits exist,
`epss:p%` for the exploitation probability, and a short summary. Findings are ordered by
real-world risk: known-exploited first, then exploit-available, then EPSS, then CVSS. JSON
output is an array of findings, each with the component, the CPE query used and the full
enriched CVE list (including CWE identifiers and exploit URLs).

Enrichment data is cached locally (KEV and Exploit-DB for a day), so repeat runs are fast
and mostly offline.

## Data sources and accuracy

- **NVD** (CVE and CPE data) — a U.S. government work in the public domain.
- **CISA KEV** — the Known Exploited Vulnerabilities catalog.
- **FIRST EPSS** — the Exploit Prediction Scoring System.
- **Exploit-DB** — public exploit references.

Matching requires a CPE; technologies that imprint reports without one are skipped.

crater matches by product and version, so results are advisory. A detected version may
have been patched without a version bump — for example by a distribution backport — in
which case a reported CVE may already be fixed. Confirm findings against the target's
actual patch level before acting on them.

## Legal notice

crater is intended for authorised security testing, bug bounty programs and educational
use only. Do not use it against systems you do not own or do not have explicit written
permission to test.

## License

MIT. See [LICENSE](LICENSE).
