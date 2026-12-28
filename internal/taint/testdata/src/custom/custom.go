package custom

import "net/http"

func sinkPath(s string)     {}
func sinkSQL(s string)      {}
func sinkRedirect(s string) {}

func safeName(s string) string     { return s }
func safeRedirect(s string) string { return s }

func flows(r *http.Request) {
	sinkPath(safeName(r.FormValue("p")))
	sinkSQL(safeName(r.FormValue("q"))) // want `tainted sinkSQL`
	sinkRedirect(safeRedirect(r.FormValue("next")))
	sinkRedirect(safeName(r.FormValue("next"))) // want `tainted sinkRedirect`
}
