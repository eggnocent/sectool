package sinks

import (
	"html"
	htmltemplate "html/template"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	texttemplate "text/template"
)

func sinkPath(s string)  {}
func sinkSQL(s string)   {}
func sinkXSS(s any)      {}
func sinkLog(s any)      {}
func sinkCORS(s string)  {}
func sinkRedirect(s any) {}

func xss(r *http.Request) {
	sinkXSS(r.FormValue("q")) // want `tainted sinkXSS`
	sinkXSS(html.EscapeString(r.FormValue("q")))
	sinkXSS(htmltemplate.HTMLEscapeString(r.FormValue("q")))
	sinkXSS(texttemplate.HTMLEscapeString(r.FormValue("q")))
}

func sanitizerIsPerSink(r *http.Request) {
	// HTML escaping only clears the XSS sink; SQL taint survives.
	sinkSQL(html.EscapeString(r.FormValue("q"))) // want `tainted sinkSQL`
	sinkXSS(strconv.Quote(r.FormValue("q")))     // want `tainted sinkXSS`
}

func logs(r *http.Request) {
	sinkLog(r.FormValue("user"))                      // want `tainted sinkLog`
	sinkLog(slog.String("user", r.FormValue("user"))) // want `tainted sinkLog`
	sinkLog(strconv.Quote(r.FormValue("user")))
}

func corsReflection(r *http.Request) {
	origin := r.Header.Get("Origin")
	sinkCORS(origin) // want `tainted sinkCORS`
}

func corsAllowlist(r *http.Request) {
	origin := r.Header.Get("Origin")
	allowed := map[string]bool{"https://example.com": true}
	if allowed[origin] {
		sinkCORS(origin)
	}
}

func builtRequest() *http.Request {
	return &http.Request{
		URL:    &url.URL{Path: "/safe"},
		Header: make(http.Header),
	}
}

type redirectWrapper struct {
	Request  *http.Request
	Location string
}

func constructedRequestIsNotTainted() {
	h := redirectWrapper{Request: builtRequest(), Location: "/safe"}
	sinkRedirect(h.Location)
}
