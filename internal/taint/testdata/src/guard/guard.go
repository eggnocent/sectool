package guard

import (
	"net/http"
	"path/filepath"
	"slices"
	"strings"
)

func sinkPath(s string)     {}
func sinkSQL(s string)      {}
func sinkRedirect(s string) {}

func allowlist(r *http.Request) {
	q := r.FormValue("q")
	if q != "safe" {
		return
	}
	sinkSQL(q)
	sinkPath(q)
}

func allowlistMap(r *http.Request) {
	allowed := map[string]bool{"a": true, "b": true}
	q := r.FormValue("q")
	if allowed[q] {
		sinkSQL(q)
	}
	if _, ok := allowed[q]; !ok {
		return
	}
	sinkSQL(q)
}

func allowlistSlices(r *http.Request) {
	q := r.FormValue("q")
	if slices.Contains([]string{"a", "b"}, q) {
		sinkSQL(q)
	}
}

func pathBaseGuard(r *http.Request) {
	name := r.FormValue("name")
	if name == filepath.Base(name) {
		sinkPath(name)
		sinkSQL(name) // want `tainted sinkSQL`
	}
}

func pathBaseReject(r *http.Request) {
	name := r.FormValue("name")
	if name != filepath.Base(name) {
		return
	}
	sinkPath(name)
}

func redirectPrefix(r *http.Request) {
	next := r.FormValue("next")
	if strings.HasPrefix(next, "/items/") {
		sinkRedirect(next)
	} else {
		sinkRedirect(next) // want `tainted sinkRedirect`
	}
}

func redirectSlashGuard(r *http.Request) {
	next := r.FormValue("next")
	if strings.HasPrefix(next, "/") && !strings.HasPrefix(next, "//") && !strings.HasPrefix(next, `/\`) {
		sinkRedirect(next)
	}
}

func redirectPrefixNotEnough(r *http.Request) {
	next := r.FormValue("next")
	if strings.HasPrefix(next, "/") {
		sinkRedirect(next) // want `tainted sinkRedirect`
	}
}

func composed(r *http.Request) {
	name := r.FormValue("name")
	if name != "safe.txt" {
		return
	}
	sinkPath(filepath.Join("/srv", name))
	sinkSQL("SELECT * FROM t WHERE name = '" + name + "'")
}

func composedUnguarded(r *http.Request) {
	name := r.FormValue("name")
	sinkPath(filepath.Join("/srv", name)) // want `tainted sinkPath`
}

func ignoredGuard(r *http.Request) {
	q := r.FormValue("q")
	if strings.Contains(q, "'") {
		return
	}
	sinkSQL(q) // want `tainted sinkSQL`
}
