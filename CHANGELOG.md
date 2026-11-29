# Changelog

All notable changes to this project are documented in this file. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- CISA KEV enrichment, flagging CVEs that are known to be exploited in the wild.
- FIRST EPSS enrichment, adding each CVE's exploitation probability.
- Exploit-DB enrichment, linking public exploits for a CVE.
- CWE weakness identifiers from the NVD record.
- Risk-based ordering (known-exploited, then exploit-available, then EPSS, then CVSS),
  an `--exploited` filter, an `--exit-code` mode and `--no-enrich` / `--no-exploits`
  switches. Enrichment feeds are cached locally for offline reuse.

## [0.1.0]

### Added
- CVE lookup for detected technologies by matching CPE and version against the National
  Vulnerability Database (NVD) API 2.0.
- Input from imprint JSON on standard input, or a single CPE via `--cpe`.
- CPE 2.3 parsing and versioned CPE construction, and an offline version-range matcher
  covering NVD `versionStart`/`versionEnd` including and excluding bounds.
- CVSS score and severity extraction (v3.1, v3.0, v2), severity filtering, coloured
  terminal output and JSON output, optional NVD API key for a higher rate limit.
