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
output — and matches it against the National Vulnerability Database (NVD), returning the
CVEs that affect that version with their CVSS score and severity. Written in Go, it ships
as one static binary and runs keyless.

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

Only high-impact findings, as JSON:

```bash
imprint example.com -json | crater --min 7.0 -json -o cves.json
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
| `--cpe-version <V>` | Version to inject into `--cpe` |
| `--min <SCORE>` | Minimum CVSS base score to report |
| `--delay <SECS>` | Seconds between NVD requests (default: 6, or 1 with a key) |
| `--timeout <SECS>` | Per-request timeout (default: 30) |
| `--api-key <KEY>` | NVD API key (or `NVD_API_KEY`) |
| `-json` | Write results as JSON |
| `-o <FILE>` | Write output to a file |
| `-nc` | Disable coloured output |
| `-q` | Suppress the banner |
| `-version` | Print the version and exit |

## Output

Terminal output lists, per technology, each matching CVE with its CVSS score, severity
and a short summary, highest score first. JSON output is an array of findings, each with
the component, the CPE query used and the full CVE list.

Matching requires a CPE; technologies that imprint reports without one are skipped. CVE
data comes from the NVD, a U.S. government work in the public domain.

## Legal notice

crater is intended for authorised security testing, bug bounty programs and educational
use only. Do not use it against systems you do not own or do not have explicit written
permission to test.

## License

MIT. See [LICENSE](LICENSE).
