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
| `sqlinject` | `database/sql` queries built from untrusted input (SSA taint analysis) | CWE-89 |
| `cmdinject` | `os/exec` calls with an untrusted executable, or untrusted arguments to a shell interpreter | CWE-78 |

All diagnostics include the relevant CWE identifier. Rules only report when the
value is statically known (constants, composite literals); non-constant values
are assumed safe to keep false positives low.

### Taint analysis

`sqlinject` and `cmdinject` use a small intraprocedural taint analysis over Go
SSA (see `internal/taint`). Untrusted sources are function parameters,
`http.Request` data (`FormValue`, `PostFormValue`, `Header.Get`, `URL.Query`,
`Body`, ...), `flag.Arg`/`flag.Args`, and `os.Args`. Taint flows through string
operations, formatting (`fmt.Sprintf`), builders (`strings.Builder`,
`bytes.Buffer`), and common conversions. It does not follow values across
function calls, so sanitizers implemented as helper functions are not
recognized. Passing untrusted arguments to a fixed, non-shell program is not
flagged as command injection.

## Suppressing findings

Suppress a diagnostic on the same line or on the line below with a directive
and an optional reason:

```go
// sectool:ignore CWE-89 -- validated upstream by allowlist
db.Query(query)

hash := md5.New() // sectool:ignore CWE-328 -- non-security checksum
```

Listing no CWE ignores every diagnostic on the line; listing CWEs only ignores
those. Suppression comments are honored by all analyzers.

## Autofix

`tlsconfig` (`MinVersion` below TLS 1.2) and `cookiedefaults` attach
`SuggestedFix` edits that editors and `go vet`-aware tools can apply: raising
`MinVersion` to `tls.VersionTLS12`, adding or setting `Secure`/`HttpOnly`, and
replacing the default `SameSite` with `SameSiteLaxMode`. Fixes are tested with
golden files via `analysistest.RunWithSuggestedFixes`.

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
`analysistest` fixtures in `testdata/src/a/`. Analyzers that offer autofixes
also have golden-file tests in `testdata/src/fix/`. Shared helpers live in
`internal/analysisutil/` and the taint engine in `internal/taint/`.

## Roadmap

- [x] SSA-based intraprocedural taint analysis for SQL injection (CWE-89) and
      command injection (CWE-78)
- [ ] Taint rules for path traversal (CWE-22) and SSRF (CWE-918)
- [x] `SuggestedFix` autofixes where semantics are preserved (`tlsconfig`,
      `cookiedefaults`)
- [x] Suppression comments (`//sectool:ignore CWE-328 -- reason`)
- [ ] SARIF output for GitHub code scanning
- [ ] Evaluation against popular open-source Go repositories (precision / false
      positive rate)
- [ ] GitHub Action and pre-commit hook

## Limitations

- No interprocedural taint analysis yet: parameters are always treated as
  untrusted, and values do not flow through user-defined helper functions.
- Taint sources are limited to `net/http` request data, `flag`, `os.Args`, and
  function parameters; third-party frameworks are not modeled.
- Rules look at standard library APIs only; third-party framework wrappers are
  not matched unless they call through to the standard library.
- There is no sanitizer model: calls outside the propagator list (including
  functions such as `html.EscapeString`) are treated as clearing taint, which
  can cause false negatives. Conversions to non-string types (e.g.
  `strconv.Atoi`) also clear taint.
