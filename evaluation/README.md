# Precision evaluation

This directory records a small precision evaluation of `sectool` on seven
popular open-source Go repositories. It was run on 2026-12-28 with Go 1.24.4
(`GOTOOLCHAIN=local`).

The goal was to measure the false-positive rate of the rules on real code and
to drive concrete improvements to the taint engine.

## Repositories

All repositories are pinned to a release tag and a commit. The `before` column
is commit `769d932` of `sectool`; `after` is commit `a097b11`, the taint-model
revision that added this directory.

| Repository | Ref | Commit | Go |
| --- | --- | --- | --- |
| `spf13/cobra` | v1.10.2 | `88b30ab89da2d0d0abb153818746c5a2d30eccec` | 1.15 |
| `junegunn/fzf` | v0.77.0 | `d93e5f50dda634a158f4f857a8df397a3e22c4a8` | 1.23 |
| `gin-gonic/gin` | v1.10.1 | `b5af7796535d97d9c7af42539af01d787fcb3b4d` | 1.20 |
| `labstack/echo` | v4.13.4 | `98ca08e7dd64075b858e758d6693bf9799340756` | 1.23 |
| `golang-migrate/migrate` | v4.18.3 | `9023d66a0b649dbd6c99950903ebc7fd90d77ded` | 1.23 |
| `pressly/goose` | v3.26.0 | `3d1474de3049db2e1ba64a4fe724917292ae7790` | 1.23 |
| `gokcehan/lf` | r38 | `49f2a7c6c42008b02f63ffc3a39008e9628b2918` | 1.23 |

## Methodology

- Command: `sectool -test=false ./...` from each repository root, so only
  production files are analyzed. Test-file noise is reported separately below.
- Every diagnostic was triaged manually by inspecting the flagged code and its
  callers.
- **TP** means the diagnostic matches the rule's intent on that code (even if
  the project treats it as accepted design). **FP** means the code does not
  contain the weakness under the rule's definition.
- Raw diagnostics are in [before.txt](before.txt) and [after.txt](after.txt),
  with paths relative to the reproduction workspace; the current rules'
  diagnostics are in [after-rules.txt](after-rules.txt). Machine-readable
  counts are in [results.json](results.json).

## Results

| Repository | Ref | Before findings | Before TP | Before FP | After findings | After TP | After FP |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `spf13/cobra` | v1.10.2 | 8 | 0 | 8 | 0 | 0 | 0 |
| `junegunn/fzf` | v0.77.0 | 8 | 0 | 8 | 0 | 0 | 0 |
| `gin-gonic/gin` | v1.10.1 | 8 | 4 | 4 | 4 | 4 | 0 |
| `labstack/echo` | v4.13.4 | 1 | 0 | 1 | 0 | 0 | 0 |
| `golang-migrate/migrate` | v4.18.3 | 12 | 0 | 12 | 0 | 0 | 0 |
| `pressly/goose` | v3.26.0 | 7 | 0 | 7 | 0 | 0 | 0 |
| `gokcehan/lf` | r38 | 23 | 0 | 23 | 0 | 0 | 0 |
| **Total** | | **67** | **4** | **63** | **4** | **4** | **0** |

Precision on production findings improved from **4/67 = 6.0%** to **4/4 =
100.0%**. All 63 false positives had a single root cause: the old taint engine
treated every function parameter as untrusted input.

Before breakdown by CWE (production files):

- CWE-22 (path traversal): 51 FPs — library and CLI helpers that take a path or
  filename parameter (Cobra completion writers, fzf/lf file operations, Goose
  migration generator, Echo's `defaultFS.Open`, Gin's `Context.File` and
  `SaveUploadedFile`).
- CWE-89 (SQL injection): 11 FPs — migration drivers in `migrate` execute SQL
  passed as a parameter through their helper methods (`executeQuery`, `Run`,
  `ensureVersionTable`). Migration contents are developer-authored files, not
  runtime attacker input.
- CWE-78 (command injection): 1 FP — `lf` builds a command from its own
  parameter; the CLI user is the one choosing it.
- CWE-400 (missing server timeouts): 4 TPs — Gin's `Engine.Run`, `RunTLS`,
  `RunUnix`, and `RunListener` use `http.ListenAndServe`, `http.Serve`, or an
  `http.Server` literal without read timeouts. The diagnostic is valid and
  actionable even though it is a convenience API design choice.

## Changes driven by the evaluation

The taint engine (`internal/taint`) was revised as follows:

1. Removed blanket "every string parameter is tainted" seeding. Instead, a
   function parameter is tainted only if a caller in the same package passes a
   tainted value into it (fixed-point propagation over static calls in the
   package, including method receivers and variadic argument packing).
2. Seeded `*http.Request` parameters as untrusted. Request fields and methods
   (`URL`, `Header`, `Body`, `FormValue`, ...) now derive taint from the
   request object rather than from global types, so a `url.URL` parsed from a
   config file or an `http.Header` used internally no longer produces taint by
   itself.
3. Removed `os.Args` and `flag.Arg`/`flag.Args` as default sources for the same
   reason: in a CLI program the operator supplies those values, and treating
   them as attacker input made every CLI path operation a finding.
4. Added propagators for `io.ReadAll`, `net/url.Parse`, and
   `net/url.ParseRequestURI`, and let tainted receivers produce taint for
   `*http.Request`, `url.Values`, and string-like results (`Query().Get(...)`
   keeps working).
5. Added `io.ReadAll`/`io/ioutil.ReadAll` to the propagator list.

Unit-test fixtures were updated to cover both sides of the new model: a helper
called with untrusted request data is reported, while an unreferenced helper
taking a string parameter is not.

### Re-run after framework sources and archive sinks

After adding Gin/Echo/Fiber/Chi request sources and archive extraction
tracking (`archive/zip`, `archive/tar`), the same pinned repositories were
scanned again with `-test=false ./...`. The result was unchanged: 4 findings,
all 4 TP for the Gin timeout rule, with no new findings in the other six
repositories.

### Re-run after open redirect and fail-open rules

After adding the `openredirect` (CWE-601) and `failopen` (CWE-755) analyzers,
the same pinned repositories were scanned again with `-test=false ./...`.
There were 5 findings, all 5 TP (precision 100%):

| Repository | Ref | Findings | TP | FP |
| --- | --- | ---: | ---: | ---: |
| `gin-gonic/gin` | v1.10.1 | 5 | 5 | 0 |
| all other six repositories | pinned above | 0 | 0 | 0 |
| **Total** | | **5** | **5** | **0** |

The added finding is `gin/gin.go:741` (`http.Redirect` in
`redirectRequest`), which matches [CVE-2026-160081][cve-2026-160081]: in Gin
1.9.0 through 1.12.0, a crafted `X-Forwarded-Prefix` header can leave the
trailing-slash redirect target starting with `//`, producing a
protocol-relative `Location` header and an open redirect. The pinned v1.10.1
is vulnerable; the finding is a true positive. `failopen` produced no findings
on the seven repositories. Raw diagnostics are in
[after-rules.txt](after-rules.txt).

[cve-2026-160081]: https://www.cve.org/CVERecord?id=CVE-2026-160081

### Re-run after return-value propagation and sanitizers

The taint engine now propagates taint through same-package helper return
values (including multi-value results and recursive helpers) and applies an
explicit per-sink sanitizer model (`path/filepath.Base` for paths;
`net/url.QueryEscape` and Echo's `sanitizeURI` normalization helpers for
redirects). The same pinned repositories were scanned again with
`-test=false ./...`. The result was unchanged: 5 findings, all 5 TP (precision
100%), with no new findings.

Return-value propagation initially made Echo's three directory redirects in
`StaticDirectoryHandler` and the slash middleware look tainted even though they
pass through `sanitizeURI`, which removes protocol-relative leading slashes.
Modeling that framework normalization helper as a redirect sanitizer keeps
those paths clean without weakening the general redirect rule.

### Re-run after struct-binding sources

The taint engine now taints destination structs populated by JSON/XML/YAML
unmarshalers and decoders (when the encoded input is tainted) and by Gin,
Echo, and Fiber request binders. The same pinned repositories were scanned
again with `-test=false ./...`. The result was unchanged: 5 findings, all 5 TP
(precision 100%), with no new findings.

### Re-run after cross-package summaries, interface dispatch, and guards

Function summaries are now exported as `go/analysis` facts so taint and
per-sink sanitizers flow across package boundaries, concrete interface
dispatch is resolved when the dynamic type is visible in SSA, and dominating
validation guards (constant allowlists, map/`slices.Contains`, `filepath.Base`
equality, and redirect prefixes) can clear taint at guarded sinks. The same
pinned repositories were scanned again with `-test=false ./...`. The result was
unchanged: 5 findings, all 5 TP (precision 100%), with no new findings.

## Test files (default `-test=true`)

By default the driver also analyzes `_test.go` files. Including tests, the
before run had 95 findings (67 production + 28 test-only) and the after run has
15 findings (4 production + 11 test-only). The remaining test-only findings are
expected test fixtures:

- 8× `tls.Config.InsecureSkipVerify` in TLS/proxy tests (Gin, Echo),
- 3× missing timeouts on test `http.Server`/`http.Serve` calls (Gin, Echo).

Use `-test=false` in CI or suppression comments for intentional test fixtures.

## Caveats

- This is a small sample (seven repositories) and measures precision of the
  findings that were produced, not recall. Apart from CVE-2026-160081 in the
  pinned Gin version, none of these repositories contains a known exploitable
  request-to-sink vulnerability in production code, so the 100% after-precision
  mainly demonstrates that the false-positive source was removed without
  breaking the analyzer rules; positive detection is covered by the
  `analysistest` fixtures.
- Interprocedural propagation covers same-package summaries and exported
  cross-package facts. Interface dispatch is resolved only when the concrete
  type is visible in SSA; interfaces returned from functions, stored in
  struct fields, or passed as interface parameters are not resolved. Closures
  across function boundaries and writes through pointer parameters back to
  callers are still not modeled, so some real flows are missed.
- Sanitizer recognition is an explicit per-sink list (`filepath.Base` for
  paths; `url.QueryEscape` and Echo's `sanitizeURI` helpers for redirects), plus
  the recognized dominating validation guards (constant allowlists,
  map/`slices.Contains` membership, `filepath.Base` equality, and redirect
  prefixes). Other custom validation helpers and library sanitizers are not
  recognized. Calls outside the propagator and summary models stop taint by
  default, and `-test=false` is the user's responsibility.

## Reproduce

```bash
# Rebuild the current tool, clone the pinned repositories, and run the scan.
evaluation/run.sh /tmp/sectool-eval

# Each repository's diagnostics are written to
# /tmp/sectool-eval/results/<repo>.log and summarized on stdout.
```

To reproduce the `before` baseline, check out commit `769d932` of this
repository, build it, and run the same command against the same repositories
with `-test=false ./...`.
