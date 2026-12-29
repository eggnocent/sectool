package custom

import "net/http"

func sinkPath(s string)     {}
func sinkSQL(s string)      {}
func sinkRedirect(s string) {}
func sinkXSS(s string)      {}
func sinkLog(s string)      {}
func sinkCORS(s string)     {}

func safeName(s string) string     { return s }
func safeRedirect(s string) string { return s }
func safeHTML(s string) string     { return s }
func safeLog(s string) string      { return s }
func safeCORS(s string) string     { return s }

func flows(r *http.Request) {
	sinkPath(safeName(r.FormValue("p")))
	sinkSQL(safeName(r.FormValue("q"))) // want `tainted sinkSQL`
	sinkRedirect(safeRedirect(r.FormValue("next")))
	sinkRedirect(safeName(r.FormValue("next"))) // want `tainted sinkRedirect`
	sinkXSS(safeHTML(r.FormValue("q")))
	sinkXSS(safeName(r.FormValue("q"))) // want `tainted sinkXSS`
	sinkLog(safeLog(r.FormValue("u")))
	sinkLog(safeName(r.FormValue("u"))) // want `tainted sinkLog`
	sinkCORS(safeCORS(r.Header.Get("Origin")))
	sinkCORS(safeName(r.Header.Get("Origin"))) // want `tainted sinkCORS`
}
