# Contributing

Contributions are welcome. Please open an issue to discuss significant changes before
sending a pull request.

## Development

```bash
go build ./...
go test ./...
go vet ./...
gofmt -l .
```

`gofmt -l .` must print nothing and `go vet ./...` must pass before a pull request.

## Structure

- `internal/cpe` parses and builds CPE 2.3 names.
- `internal/match` compares versions and evaluates NVD version ranges.
- `internal/nvd` is the NVD API 2.0 client and CVE model.
- `internal/input` reads imprint JSON into components.
- `internal/scan` orchestrates the lookups.

Add a test for any new version-comparison or CPE behaviour.

## Scope

crater is for authorised security testing and research. Do not submit features whose only
purpose is unauthorised access.
