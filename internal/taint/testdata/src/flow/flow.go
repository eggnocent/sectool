package flow

import (
	"encoding/json"
	"encoding/xml"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"

	"github.com/gin-gonic/gin"
	"gopkg.in/yaml.v3"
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

type payload struct {
	Name string
	Tag  string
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

func boundJSON(r *http.Request) {
	var p payload
	json.Unmarshal([]byte(r.FormValue("body")), &p)
	sinkSQL(p.Name) // want `tainted sinkSQL`
}

func boundDecoder(r *http.Request) {
	var p payload
	if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
		return
	}
	sinkPath(p.Name) // want `tainted sinkPath`
}

func boundXML(r *http.Request) {
	var p payload
	xml.Unmarshal([]byte(r.FormValue("body")), &p)
	sinkRedirect(p.Name) // want `tainted sinkRedirect`
}

func boundTrusted() {
	var p payload
	json.Unmarshal([]byte(`{"Name":"safe"}`), &p)
	sinkSQL(p.Name)
}

func boundSanitized(r *http.Request) {
	var p payload
	json.Unmarshal([]byte(filepath.Base(r.FormValue("body"))), &p)
	sinkPath(p.Name)
	sinkSQL(p.Name) // want `tainted sinkSQL`
}

func boundGin(c *gin.Context) {
	var p payload
	_ = c.ShouldBindJSON(&p)
	sinkSQL(p.Name) // want `tainted sinkSQL`
}

func boundYAML(r *http.Request) {
	var p payload
	_ = yaml.Unmarshal([]byte(r.FormValue("body")), &p)
	sinkSQL(p.Name) // want `tainted sinkSQL`

	var q payload
	_ = yaml.NewDecoder(r.Body).Decode(&q)
	sinkPath(q.Name) // want `tainted sinkPath`
}

type cleaner interface {
	Clean(string) string
}

type baseCleaner struct{}

func (baseCleaner) Clean(s string) string { return filepath.Base(s) }

type identityCleaner struct{}

func (identityCleaner) Clean(s string) string { return s }

func interfaces(r *http.Request) {
	var c cleaner = baseCleaner{}
	sinkPath(c.Clean(r.FormValue("p")))
	sinkSQL(c.Clean(r.FormValue("q"))) // want `tainted sinkSQL`

	var i cleaner = identityCleaner{}
	sinkPath(i.Clean(r.FormValue("p"))) // want `tainted sinkPath`
}

func deferredPropagation(r *http.Request) {
	var b strings.Builder
	defer b.WriteString(r.FormValue("q"))
	sinkPath(b.String()) // want `tainted sinkPath`
}

func goroutinePropagation(r *http.Request) {
	var b strings.Builder
	go b.WriteString(r.FormValue("q"))
	sinkPath(b.String()) // want `tainted sinkPath`
}
