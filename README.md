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
| `failopen` | `http.Error` calls in handlers that continue executing and using the response writer without returning | CWE-755 |
| `sqlinject` | `database/sql` queries built from untrusted input (SSA taint analysis) | CWE-89 |
| `cmdinject` | `os/exec` calls with an untrusted executable, or untrusted arguments to a shell interpreter | CWE-78 |
| `pathtraversal` | `os`/`io/ioutil` file operations, `http.ServeFile`/`ServeFileFS`, `zip.OpenReader`, and archive extraction (Zip Slip) paths built from untrusted input | CWE-22 |
| `ssrf` | `net/http` requests (`Get`, `NewRequest`, `http.Client.Get`, ...) to a URL built from untrusted input | CWE-918 |
| `openredirect` | `http.Redirect`, `Location` header writes, and Gin/Echo/Fiber redirects whose target is built from untrusted input without a fixed origin or path prefix | CWE-601 |

All diagnostics include the relevant CWE identifier. Rules only report when the
value is statically known (constants, composite literals); non-constant values
are assumed safe to keep false positives low.

### Taint analysis

`sqlinject`, `cmdinject`, `pathtraversal`, `ssrf`, and `openredirect` use a
small taint analysis over Go SSA (see `internal/taint`). Untrusted sources are
incoming `*http.Request` objects and their data (fields such as `URL`, `Header`,
`Body`, `MultipartForm`, and methods such as `FormValue`, `PostFormValue`,
`FormFile`, `PathValue`, `Cookie`, `Header.Get`, `URL.Query`, `Referer`), plus
request accessors on popular Go web frameworks:

- Gin (`*gin.Context`): `Query`, `Param`, `GetHeader`, `FormFile`, `GetRawData`, ...
- Echo (`echo.Context`): `QueryParam`, `Param`, `FormValue`, `Request`, ...
- Fiber (`*fiber.Ctx`): `Query`, `Params`, `Body`, `Get`, ...
- Chi: `chi.URLParam`, `chi.URLParamFromCtx`

Taint flows through string operations, formatting (`fmt.Sprintf`), builders
(`strings.Builder`, `bytes.Buffer`), path joining, `io.ReadAll`,
`net/url.Parse`, common conversions, and tainted receivers that produce
strings, requests, or `url.Values`. Archive readers (`archive/zip`,
`archive/tar`, `compress/gzip`) and byte/string readers propagate taint, so
entry names from an attacker-supplied archive reach filesystem sinks (Zip
Slip).

Taint propagates within a function and across static calls to functions in the
same package until a fixed point is reached: arguments flow into callee
parameters (including method receivers) and callee return values flow back to
call sites, including individual results of multi-value returns and recursive
helpers. Function parameters are therefore not untrusted by themselves: a path
library helper stays quiet unless a caller passes request-derived data.
`os.Args` and `flag` values are not treated as untrusted by default. Passing
untrusted arguments to a fixed, non-shell program is not flagged as command
injection.

Sanitization is explicit and per sink: `path/filepath.Base` clears taint for
path traversal but not for SQL or command injection; `net/url.QueryEscape` and
Echo's `sanitizeURI` normalization helpers clear taint for open redirects but
not other sinks. `path/filepath.Clean` is not a path sanitizer because `..`
segments survive it, and `html.EscapeString` is not treated as a sanitizer for
SQL, command, or redirect sinks. Calls outside the propagator and sanitizer
lists stop taint; integer conversions such as `strconv.Atoi` thus clear taint.
The fixed point runs once per package: a shared helper analyzer computes taint
bitmasks for every sink, and each rule reads the same result.

Struct-binding APIs feed taint into destination structs.
`encoding/json` and `encoding/xml` `Unmarshal` / `Decoder.Decode` (along with
`gopkg.in/yaml.v2`, `gopkg.in/yaml.v3`, and `sigs.k8s.io/yaml`) taint the
destination when the encoded input is tainted. Gin's `Bind*` / `ShouldBind*`
methods, Echo's `Bind` and `DefaultBinder` methods, and Fiber's `BodyParser` /
`QueryParser` / `ParamsParser` / `ReqHeaderParser` taint their destination
struct unconditionally because request data is attacker-controlled. Values
loaded from a bound struct's fields carry that taint into sinks. The model is
field-insensitive: binding taints every field of the destination struct.

`openredirect` treats a target as safe only when it starts with a constant
prefix that fixes the origin or a non-empty path on the same site, such as
`/items/` + id, `fmt.Sprintf("/items/%s", id)`, or
`https://example.com/search?q=` + q; same-package helper return values are
followed with arguments substituted. Raw request parameters, `https://` +
`r.Host`, and `"/"` + parameter are reported because they can produce a
protocol-relative or external redirect.

`failopen` uses SSA control flow to find direct `http.Error` calls in functions
with an `http.ResponseWriter` parameter when execution can reach another use of
that writer without first returning, panicking, or exiting.

See [`evaluation/README.md`](evaluation/README.md) for the precision
evaluation on seven popular repositories (67 findings / 6.0% precision before
the request-scoped taint model; 5 findings / 100% precision with the current
rules, including CVE-2026-160081 in the pinned Gin version).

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
go install github.com/eggnocent/sectool/cmd/sectool@latest
# or from a checkout:
go build -o sectool ./cmd/sectool

# Standalone on the current module:
./sectool ./...

# As a go vet tool:
go vet -vettool=$(pwd)/sectool ./...

# SARIF 2.1.0 for GitHub code scanning (exits 0 when only findings remain):
./sectool sarif ./... > sectool.sarif
```

Example output:

```
$ ./sectool ./...
internal/server/server.go:42:2: tls.Config.InsecureSkipVerify disables certificate verification (CWE-295)
internal/http/handler.go:18:2: http.Cookie is missing the HttpOnly attribute (CWE-1004)
internal/http/handler.go:24:12: os.ReadFile path is built from untrusted input; validate or sanitize it ... (CWE-22)
```

### SARIF and GitHub code scanning

`sectool sarif ./...` runs every analyzer in JSON mode and converts the result
to a SARIF 2.1.0 log. Each rule is identified as `<analyzer>/<cwe>` (for
example `sqlinject/CWE-89`), with CWE links and `security` tags, relative file
paths, and 1-based regions. Findings are emitted as `error` results. A typical
workflow step:

```yaml
- run: go run ./cmd/sectool sarif ./... > sectool.sarif
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: sectool.sarif
```

## GitHub Action and pre-commit

The repository root contains a composite GitHub Action. The job needs Go set
up first:

```yaml
steps:
  - uses: actions/checkout@v4
  - uses: actions/setup-go@v5
    with:
      go-version-file: go.mod
  - uses: eggnocent/sectool@main
    with:
      args: -test=false ./...   # default; the action fails if findings remain
```

For a pre-commit hook, add this repository to `.pre-commit-config.yaml`
(pin `rev` to a commit SHA or release tag for reproducibility):

```yaml
repos:
  - repo: https://github.com/eggnocent/sectool
    rev: main
    hooks:
      - id: sectool
```

The hook runs `sectool -test=false ./...` from the repository root and requires
the Go toolchain to be installed.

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
`internal/analysisutil/`, the taint engine in `internal/taint/`, and the SARIF
converter in `internal/sarif/`. CI checks formatting, runs `go test -race`,
`go vet`, and a build (see `.github/workflows/ci.yml`). The precision evaluation
lives in `evaluation/` with pinned repositories and a reproduction script.

## Roadmap

- [x] SSA-based taint analysis for SQL injection (CWE-89), command injection
      (CWE-78), path traversal (CWE-22), and SSRF (CWE-918)
- [x] `SuggestedFix` autofixes where semantics are preserved (`tlsconfig`,
      `cookiedefaults`)
- [x] Suppression comments (`//sectool:ignore CWE-328 -- reason`)
- [x] SARIF output for GitHub code scanning (`sectool sarif ./...`)
- [x] Evaluation against popular open-source Go repositories ([precision
      evaluation](evaluation/README.md): 67 findings → 4, precision 6.0% → 100%)
- [x] GitHub Action (`action.yml`) and pre-commit hook
      (`.pre-commit-hooks.yaml`)
- [x] Framework request sources (Gin, Echo, Fiber, Chi) and archive extraction
      taint for Zip Slip (CWE-22)
- [x] Open redirect (CWE-601) and fail-open error handling (CWE-755) rules
- [x] Taint propagation through same-package helper return values and explicit
      per-sink sanitizers
- [x] Struct-binding sources for JSON/XML/YAML decoders and Gin/Echo/Fiber
      request binders

## Limitations

- Interprocedural taint propagation is limited to static calls within the same
  package. Arguments flow into callee parameters and return values flow back to
  call sites, but interface dispatch, closures escaping across function
  boundaries, and writes through pointer parameters back to callers (including
  binding into a caller-owned struct inside a helper) are not modeled.
- Taint sources are limited to `net/http` request data, the Gin, Echo, Fiber,
  and Chi accessors listed above, and the struct-binding APIs listed above;
  CLI arguments, environment variables, other frameworks, other binder
  libraries (such as `go-chi/render` and Echo's `ValueBinder`), and validation
  based on struct tags are not modeled. Bound destination structs are tainted
  field-insensitively.
- Sinks are standard library APIs only; framework accessors are modeled as
  sources, but framework-specific sinks and wrappers are not matched unless
  they call through to the standard library.
- Sanitizer recognition is an explicit per-sink list (`filepath.Base` for paths;
  `url.QueryEscape` and Echo's `sanitizeURI` helpers for redirects). Custom
  validation, allowlist checks, and other library sanitizers are not
  recognized. Calls outside the propagator list still stop taint by default,
  which can cause false negatives, and conversions to non-string types (e.g.
  `strconv.Atoi`) also clear taint.
- `openredirect` recognizes constant prefixes in concatenations, `fmt.Sprintf`
  / `fmt.Sprint`, and same-package helper return values; validation or allowlist
  checks implemented in branches are not understood. Redirect sinks in
  frameworks other than Gin/Echo/Fiber are only reported when they reach
  `http.Redirect` or a `Location` header write.
- `failopen` only checks direct `http.Error` calls in functions taking an
  `http.ResponseWriter` parameter. Framework-specific error helpers, and
  missing returns where the handler continues without using the writer again,
  are not reported.
