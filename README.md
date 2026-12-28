# sectool

A security-focused static analysis tool for Go, built on the
[`go/analysis`](https://pkg.go.dev/golang.org/x/tools/go/analysis) framework.
`sectool` plugs into the standard Go toolchain: run it standalone, or use it as
a `go vet` tool.

> Status: early scaffold (v0.1). Rules are intentionally small in number and
> high in precision; see [Roadmap](#roadmap).

## Rules

| Analyzer | Finds | CWE |
| --- | --- | --- |
| `tlsconfig` | `tls.Config{InsecureSkipVerify: true}` and `MinVersion` below TLS 1.2 (literals and field assignments) | CWE-295, CWE-327 |
| `cookiedefaults` | `http.SetCookie` calls with a literal cookie missing `Secure`, `HttpOnly`, or a non-default `SameSite` | CWE-614, CWE-1004, CWE-1275 |
| `weakcrypto` | Calls to `md5`, `sha1`, `des`/3DES, and `rc4` from the standard library | CWE-327, CWE-328 |
| `httpservertimeout` | `http.Server` literals with no read timeout, and direct `http.ListenAndServe` / `ListenAndServeTLS` / `Serve` calls | CWE-400 |

All diagnostics include the relevant CWE identifier. Rules only report when the
value is statically known (constants, composite literals); non-constant values
are assumed safe to keep false positives low.

## Install and usage

```bash
go install sectool/cmd/sectool@latest   # once the module is published
# or from a checkout:
go build -o sectool ./cmd/sectool

# Standalone on the current module:
./sectool ./...

# As a go vet tool:
go vet -vettool=$(pwd)/sectool ./...
```

Example output:

```
$ ./sectool ./...
internal/server/server.go:42:2: tls.Config.InsecureSkipVerify disables certificate verification (CWE-295)
internal/http/handler.go:18:2: http.Cookie is missing the HttpOnly attribute (CWE-1004)
```

## Development

Requires Go 1.24+. (`golang.org/x/tools` is pinned to v0.42.0 so the module
builds with the installed Go toolchain; bump it when the toolchain is updated.)

```bash
go mod tidy
go test ./...
go vet ./...
go build ./cmd/sectool
```

Each analyzer lives under `analyzers/<name>/` with table-driven
`analysistest` fixtures in `testdata/src/a/`. Shared helpers live in
`internal/analysisutil/`.

## Roadmap

- [ ] SSA-based intraprocedural taint analysis for SQL injection (CWE-89),
      command injection (CWE-78), path traversal (CWE-22), and SSRF (CWE-918)
- [ ] `SuggestedFix` autofixes where semantics are preserved
- [ ] Suppression comments (e.g. `//sectool:ignore CWE-328 -- reason`)
- [ ] SARIF output for GitHub code scanning
- [ ] Evaluation against popular open-source Go repositories (precision / false
      positive rate)
- [ ] GitHub Action and pre-commit hook

## Limitations

- No interprocedural analysis yet.
- Taint sources/sinks for the planned rules are still being designed.
- Rules look at standard library APIs only; third-party framework wrappers are
  not matched unless they call through to the standard library.
