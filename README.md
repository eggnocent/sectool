# sectool

A security-focused static analysis tool for Go, built on the
[`go/analysis`](https://pkg.go.dev/golang.org/x/tools/go/analysis) framework.
`sectool` plugs into the standard Go toolchain: run it standalone, or use it as
a `go vet` tool.

> Status: v0.1 — fifteen analyzers (twenty rules) with SSA-based taint
> analysis, cross-package summaries, validation guards, config/baseline
> support, rule metadata, SARIF output, and autofix. Rules favor precision over
> recall; see [Roadmap](#roadmap).

## Rules

| Analyzer | Finds | CWE |
| --- | --- | --- |
| `tlsconfig` | `tls.Config{InsecureSkipVerify: true}` and `MinVersion` below TLS 1.2 (literals and field assignments) | CWE-295, CWE-327 |
| `cookiedefaults` | `http.SetCookie` calls with a literal cookie missing `Secure`, `HttpOnly`, or a non-default `SameSite` | CWE-614, CWE-1004, CWE-1275 |
| `weakcrypto` | Weak hashes (`md5`, `sha1`), broken ciphers (`des`, 3DES, `rc4`), RSA PKCS #1 v1.5 encryption (`EncryptPKCS1v15`, `DecryptPKCS1v15`, `DecryptPKCS1v15SessionKey`), legacy TLS version/cipher-suite constants, and insecure legacy TLS `GODEBUG` toggles (`tlsunsafeekm`, `tlsrsakex`, `tls3des`, `tls10server` set to `1`, including `//go:debug` directives) | CWE-327, CWE-328, CWE-780 |
| `weakrand` | `math/rand` or `math/rand/v2` used for tokens, sessions, secrets, keys, or cookies (security-sensitive contexts) | CWE-338 |
| `httpservertimeout` | `http.Server` literals or zero-value servers with no read timeout, and direct `http.ListenAndServe` / `ListenAndServeTLS` / `Serve` calls | CWE-400 |
| `failopen` | `http.Error` calls in handlers that continue executing and using the response writer without returning | CWE-755 |
| `xss` | Request-derived data written unsafely to `http.ResponseWriter`, `fmt.Fprint*` response output, or `text/template`, or converted to `template.HTML` | CWE-79 |
| `loginject` | Request-derived data written to `log`, `log/slog`, or `(*log.Logger).Writer()` output without neutralizing line breaks | CWE-117 |
| `cors` | Wildcard `Access-Control-Allow-Origin: *` combined with `Access-Control-Allow-Credentials: true`, or untrusted `Origin` reflected into `Access-Control-Allow-Origin` | CWE-942 |
| `sqlinject` | `database/sql` queries built from untrusted input (SSA taint analysis) | CWE-89 |
| `cmdinject` | `os/exec` calls with an untrusted executable, or untrusted arguments to a shell interpreter | CWE-78 |
| `pathtraversal` | `os`/`io/ioutil` file operations, `http.ServeFile`/`ServeFileFS`, `zip.OpenReader`, and archive extraction (Zip Slip) paths built from untrusted input; `os.OpenRoot` paths are checked and `os.Root` methods are treated as confined | CWE-22 |
| `ssrf` | `net/http` requests (`Get`, `NewRequest`, `http.Client.Get`, ...) to a URL built from untrusted input | CWE-918 |
| `openredirect` | `http.Redirect`, `Location` header writes, and Gin/Echo/Fiber redirects whose target is built from untrusted input without a fixed origin or path prefix | CWE-601 |
| `proxydirector` | Non-nil `httputil.ReverseProxy.Director` in composite literals or assignments (deprecated in Go 1.26; use `Rewrite`) | CWE-444 |

All diagnostics include the relevant CWE identifier. Rules other than the
SSA-based taint rules use targeted AST/SSA checks and constant evaluation;
their scopes and limits are described below.

### Taint analysis

`sqlinject`, `cmdinject`, `pathtraversal`, `ssrf`, `openredirect`, `xss`,
`loginject`, and `cors` use a small taint analysis over Go SSA (see
`internal/taint`). Untrusted sources are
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

Taint propagates within a function and across function calls using per-sink
flow summaries until a fixed point is reached: arguments flow into callee
parameters (including method receivers) and callee return values flow back to
call sites, including individual results of multi-value returns and recursive
helpers. Writes through pointer, slice, map, and receiver parameters flow back
to the caller's value through mutation summaries, so helpers that fill a
caller-owned struct or `*dst = tainted` propagate taint. Captured variables
read or written by closures, returned closures, function-value parameters and
callbacks, and generic function/method instantiations are followed within the
package; deferred and goroutine call side effects (such as `strings.Builder`
writes) propagate as well. Summaries of exported functions and methods
(including mutation summaries) are exported as `go/analysis` facts, so taint
and per-sink sanitizers also flow across package boundaries (for example, an
HTTP helper in package `handler` calling a helper package that applies
`filepath.Base`). Interface calls are resolved to the concrete method when the
dynamic type can be derived statically in SSA (`MakeInterface`, `TypeAssert`,
`Phi`, parameters whose same-package callers all pass a known concrete type,
same-package helper returns, and local struct fields/allocations); unresolved
interface dispatch stops taint.
Function parameters are therefore not untrusted by themselves: a path library
helper stays quiet unless a caller passes request-derived data. `os.Args` and
`flag` values are not treated as untrusted by default. Passing untrusted
arguments to a fixed, non-shell program is not flagged as command injection.

Output sinks share the same taint result:

- `xss` checks `http.ResponseWriter.Write`, `fmt.Fprint`/`Fprintf`/`Fprintln`
  when the writer is an HTTP response writer, `text/template` `Execute`,
  `ExecuteTemplate`, and `Parse`, and explicit conversions to
  `html/template.HTML` that bypass `html/template` auto-escaping.
- `loginject` checks `log` package functions and `log.Logger` methods,
  `log/slog` package functions and `slog.Logger` methods, and
  `fmt.Fprint*` / `io.WriteString` / `io.Writer.Write` calls on a writer from
  `(*log.Logger).Writer()`. Structured `log/slog` constructors and `Any`
  values propagate taint.
- `cors` checks `Access-Control-Allow-Origin` writes through `net/http`
  `Header.Set`/`Add`, Gin `Context.Header`, and Fiber `Ctx.Set`/`Append` when
  the value is tainted, and also detects a constant wildcard origin combined
  with `Access-Control-Allow-Credentials: true` in the same function.

Sanitization is explicit and per sink: `path/filepath.Base` clears taint for
path traversal but not for SQL or command injection; `net/url.QueryEscape` and
Echo's `sanitizeURI` normalization helpers clear taint for open redirects but
not other sinks; `html.EscapeString` and `template.HTMLEscapeString`
(`html/template` and `text/template`) clear taint for XSS but not other sinks;
and `strconv.Quote`, `QuoteToASCII`, and `QuoteToGraphic` clear taint for log
injection but not other sinks. `path/filepath.Clean` is not a path sanitizer
because `..` segments survive it. Calls outside the propagator and sanitizer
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

Validation guards recognized as dominating branches before a sink clear taint
at that sink only: constant string allowlists (`if x != "safe" { return }`),
map-membership checks (`if allowed[x] { ... }` or an `ok` check that returns
on a missing key), `slices.Contains(allow, x)`, `x == filepath.Base(x)` (path sink
only), and redirect prefixes (`strings.HasPrefix(x, "/items/")`, or
`HasPrefix(x, "/")` together with rejecting `//` and `/\`). Composed values
such as `filepath.Join("/srv", x)` or string concatenation are cleared when
every tainted operand is guarded. Negative checks such as
`strings.Contains(x, "'")` are not treated as sanitizers.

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

`weakrand` reports `math/rand` and `math/rand/v2` calls when the surrounding
identifier, assignment, struct field, call argument, or `http.Cookie` name
indicates security-sensitive material (for example `token`, `session`,
`password`, `secret`, `csrf`, or `session key`), recommending `crypto/rand.Text` or
`crypto/rand`. `proxydirector` reports Go 1.26's deprecated
`httputil.ReverseProxy.Director` hook (`CWE-444`) and points to `Rewrite`.
`weakcrypto` additionally reports Go 1.26/1.27 legacy TLS settings and unsafe
PKCS #1 v1.5 RSA encryption, and `pathtraversal` messages point to
`os.OpenRoot` / `os.Root` as the confined filesystem API.

See [`evaluation/README.md`](evaluation/README.md) for the precision
evaluation on seven popular repositories (67 findings / 6.0% precision before
the request-scoped taint model; 6 findings / 100% precision with the current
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

## Configuration and baseline

`sectool` reads `.sectool.json` from the working directory when present, or a
file given with `-config path`:

```json
{
  "disable": ["weakcrypto"],
  "exclude": ["**/vendor/**", "**/testdata/**", "**/*.gen.go"],
  "baseline": ".sectool-baseline.json",
  "sanitizers": {
    "path": ["example.com/app/safe.CleanFilename"],
    "redirect": ["example.com/app/safe.SafeRedirect"]
  }
}
```

- `disable` disables analyzers by name (the names in the Rules table); unknown
  names are an error.
- `exclude` skips diagnostics in files matching the glob, relative to the
  working directory. `**` crosses directories; `*` and `?` stay within one path
  segment.
- `baseline` points to a baseline file (relative to the config file); the
  `-baseline path` flag overrides it.
- `sanitizers` registers custom per-sink sanitizers. Keys are `path`,
  `command`, `sql`, `redirect`, `ssrf`, `xss`, `log`, or `cors`; values are
  fully qualified function or method names under their package import path
  (`import/path.Func`). Registered functions clear only the listed sink's
  taint, like the built-in sanitizers.

To allow gradual adoption, record existing findings in a baseline and fail CI
only on new ones:

```bash
./sectool baseline -test=false ./...          # writes .sectool-baseline.json
./sectool baseline -o baseline.json ./...     # custom path
./sectool -baseline .sectool-baseline.json -test=false ./...
```

A baseline entry is keyed by relative file path, diagnostic message, and a
hash of the trimmed source line, so line shifts do not invalidate entries while
changing the flagged line does. Duplicate entries are consumed one diagnostic
at a time. Run from the repository root so relative paths stay stable.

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

# Query the tool version (set by release builds):
./sectool version

# List rule metadata (severity, CWE, OWASP/ASVS mappings):
./sectool rules
./sectool rules -json
./sectool rules xss
./sectool rules xss/CWE-79

# As a go vet tool:
go vet -vettool=$(pwd)/sectool ./...

# SARIF 2.1.0 for GitHub code scanning (exits 0 when only findings remain):
./sectool sarif ./... > sectool.sarif
```

Prebuilt binaries for Linux, macOS, and Windows (`amd64` and `arm64`) are
attached to tagged releases on GitHub.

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
example `sqlinject/CWE-89`) and carries a short and full description, CWE title,
OWASP Top 10 2025 mapping, OWASP ASVS 5.0 references, remediation guidance,
`helpUri` to the CWE definition, tags, and a per-rule `security-severity` and
default level (`error` or `warning`). Results use the rule's level, relative
file paths, 1-based regions, and a stable `partialFingerprints["sectool/v1"]`
hash that ignores line-number shifts. A typical workflow step:

```yaml
- run: go run ./cmd/sectool sarif ./... > sectool.sarif
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: sectool.sarif
```

## GitHub Action and pre-commit

The repository root contains a composite GitHub Action. It builds `sectool`
with Go 1.27, so no separate Go setup step is required:

```yaml
steps:
  - uses: actions/checkout@v4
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
Go 1.27+ to be installed.

## Development

Requires Go 1.27+ to build and run `sectool`; the Go 1.27 toolchain is needed
to parse modules and syntax introduced in Go 1.26/1.27 (`new(expr)`, generic
methods, `encoding/json/v2`). `golang.org/x/tools` is pinned to v0.54.0; bump
it together with the toolchain.

```bash
go mod tidy
go test ./...
go vet ./...
go build ./cmd/sectool
```

Each analyzer lives under `analyzers/<name>/` with table-driven
`analysistest` fixtures in `testdata/src/a/`. Analyzers that offer autofixes
also have golden-file tests in `testdata/src/fix/`. Shared helpers live in
`internal/analysisutil/`, the taint engine in `internal/taint/`, shared rule
metadata in `internal/rulemeta/`, the project config in `internal/config/`,
the baseline format in `internal/baseline/`, and the SARIF converter in
`internal/sarif/`. CI checks formatting, runs
`go test -race`, `go vet`, and a build (see `.github/workflows/ci.yml`); tagged
releases build versioned binaries (see `.github/workflows/release.yml`). The
precision evaluation lives in `evaluation/` with pinned repositories and a
reproduction script.

## Roadmap

- [x] SSA-based taint analysis for SQL injection (CWE-89), command injection
      (CWE-78), path traversal (CWE-22), and SSRF (CWE-918)
- [x] `SuggestedFix` autofixes where semantics are preserved (`tlsconfig`,
      `cookiedefaults`)
- [x] Suppression comments (`//sectool:ignore CWE-328 -- reason`)
- [x] SARIF output for GitHub code scanning (`sectool sarif ./...`)
- [x] Evaluation against popular open-source Go repositories ([precision
      evaluation](evaluation/README.md): 67 findings → 6, precision 6.0% → 100%)
- [x] GitHub Action (`action.yml`) and pre-commit hook
      (`.pre-commit-hooks.yaml`)
- [x] Framework request sources (Gin, Echo, Fiber, Chi) and archive extraction
      taint for Zip Slip (CWE-22)
- [x] Open redirect (CWE-601) and fail-open error handling (CWE-755) rules
- [x] Taint propagation through same-package helper return values and explicit
      per-sink sanitizers
- [x] Struct-binding sources for JSON/XML/YAML decoders and Gin/Echo/Fiber
      request binders
- [x] Project config (`.sectool.json`) with analyzer disabling, exclude globs,
      and custom per-sink sanitizers
- [x] Baseline files to suppress existing findings while reporting new ones
- [x] Versioned release binaries (`sectool version`, tag-triggered release
      workflow)
- [x] Cross-package taint summaries (analysis facts) and concrete interface
      dispatch
- [x] Validation guard recognition (allowlists, map/`slices.Contains`,
      `filepath.Base` equality, redirect prefixes)
- [x] Taint through pointer/slice/map mutations, closures, and generic
      instantiations; interface dispatch through parameters, returns, and
      local fields
- [x] XSS (CWE-79), log injection (CWE-117), and CORS (CWE-942) rules
- [x] Go 1.26/1.27 rules: `proxydirector` (CWE-444), RSA PKCS #1 v1.5 and
      legacy TLS/GODEBUG checks in `weakcrypto`, `weakrand` (CWE-338), and
      `os.Root` guidance in `pathtraversal`
- [x] Rule metadata (severity, CWE, OWASP Top 10 2025, ASVS 5.0), SARIF
      fingerprints, and `sectool rules`

## Limitations

- Interprocedural taint propagation uses summaries for same-package functions
  and exported facts from other packages, including mutation summaries for
  writes through parameter pointers, slices, maps, and receivers. Closures,
  function values, and generic instantiations are resolved within the analyzed
  package; function values stored in struct fields or globals, or crossing
  package boundaries, are not resolved. Interface dispatch resolves the
  concrete type when it can be derived statically in SSA (constructors, type
  assertions, phis, parameters whose same-package callers all pass a known
  concrete type, same-package helper returns, and local struct
  fields/allocations). Interfaces produced by imported calls, populated
  dynamically (for example JSON decoded into an interface-typed field), or
  passed from unresolvable callers are unresolved and stop taint. Value flows through
  globals, channels, and writes through aliased pointers not rooted at a
  parameter are not modeled.
- Taint sources are limited to `net/http` request data, the Gin, Echo, Fiber,
  and Chi accessors listed above, and the struct-binding APIs listed above;
  CLI arguments, environment variables, other frameworks, other binder
  libraries (such as `go-chi/render` and Echo's `ValueBinder`), and validation
  based on struct tags are not modeled. Bound destination structs are tainted
  field-insensitively.
- Sinks cover the standard library APIs listed above, plus Gin and Fiber
  header setters for CORS; other framework accessors are modeled as sources,
  but framework-specific sinks and wrappers are not matched unless they call
  through to the standard library.
- Sanitizer recognition is an explicit per-sink list (`filepath.Base` for
  paths; `url.QueryEscape` and Echo's `sanitizeURI` helpers for redirects;
  `html.EscapeString` and template `HTMLEscapeString` helpers for XSS;
  `strconv.Quote*` for logs), plus project-registered sanitizers from
  `.sectool.json`. Validation guards cover the patterns listed above; other
  custom validation and allowlist checks must still be configured explicitly
  or written with a recognized guard. Allowlist maps and slices are assumed to
  contain trusted entries. Calls outside the propagator and summary models
  stop taint by default, which can cause false negatives, and numeric/boolean
  conversions (e.g. `strconv.Atoi`) clear taint.
- `openredirect` recognizes constant prefixes in concatenations, `fmt.Sprintf`
  / `fmt.Sprint`, same-package helper return values, and recognized dominating
  prefix guards. Redirect sinks in frameworks other than Gin/Echo/Fiber are
  only reported when they reach `http.Redirect` or a `Location` header write.
- `failopen` only checks direct `http.Error` calls in functions taking an
  `http.ResponseWriter` parameter. Framework-specific error helpers, and
  missing returns where the handler continues without using the writer again,
  are not reported.
- `weakrand` is a context heuristic keyed on identifier names and call
  positions, not a full dataflow analysis; non-security uses of `math/rand`
  are intentionally left alone, and values flowing through unrelated names can
  be missed. `loginject` covers the standard library `log` and `log/slog`
  APIs (including `(*log.Logger).Writer()` writes), not third-party logging
  packages. `xss` treats `html/template` output as safe and only flags the
  explicit sinks listed above.
- `cors` does not interpret arbitrary custom validation callbacks, subdomain
  matchers, or regex allowlists; an `Origin` reflected after such validation
  can still be reported if taint reaches the header setter.
