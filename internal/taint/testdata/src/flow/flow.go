package flow

import (
	"net/http"
	"net/url"
	"path/filepath"
)

func sinkPath(s string)     {}
func sinkSQL(s string)      {}
func sinkRedirect(s string) {}

func helper(s string) string { return s }

func identity(s string) string { return s }

func split(r *http.Request) (string, string) {
	return r.FormValue("q"), "safe"
}

func splitReversed(r *http.Request) (string, string) {
	return "safe", r.FormValue("q")
}

func sanitizedPath(s string) string {
	return filepath.Base(s)
}

func escapedRedirect(s string) string {
	return url.QueryEscape(s)
}

func recursive(r *http.Request, n int) string {
	if n > 0 {
		return recursive(r, n-1)
	}
	return r.FormValue("x")
}

func flows(r *http.Request) {
	sinkPath(r.FormValue("p"))            // want `tainted sinkPath`
	sinkSQL("SELECT " + r.FormValue("q")) // want `tainted sinkSQL`
	sinkRedirect(r.FormValue("next"))     // want `tainted sinkRedirect`

	// Sanitizers apply to their own sink only.
	sinkPath(filepath.Base(r.FormValue("p")))
	sinkSQL(filepath.Base(r.FormValue("q"))) // want `tainted sinkSQL`
	sinkRedirect(url.QueryEscape(r.FormValue("next")))
	sinkSQL(url.QueryEscape(r.FormValue("q"))) // want `tainted sinkSQL`

	// Helper return values propagate taint; safe constants do not.
	sinkPath(helper(r.FormValue("p"))) // want `tainted sinkPath`
	sinkSQL(identity("safe"))

	// Multi-result calls taint only the affected result.
	q, safe := split(r)
	sinkSQL(q) // want `tainted sinkSQL`
	sinkSQL(safe)

	safe2, q2 := splitReversed(r)
	sinkSQL(safe2)
	sinkSQL(q2) // want `tainted sinkSQL`

	// Sanitizers keep their per-sink behavior through helpers.
	sinkPath(sanitizedPath(r.FormValue("p")))
	sinkSQL(sanitizedPath(r.FormValue("q"))) // want `tainted sinkSQL`
	sinkRedirect(escapedRedirect(r.FormValue("next")))
	sinkPath(escapedRedirect(r.FormValue("p"))) // want `tainted sinkPath`

	// Recursive helpers reach a fixed point.
	sinkPath(recursive(r, 2)) // want `tainted sinkPath`
}
