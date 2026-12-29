package a

import (
	"bytes"
	"fmt"
	"html"
	htmltemplate "html/template"
	"net/http"
	texttemplate "text/template"
)

func writeResponse(w http.ResponseWriter, r *http.Request) {
	w.Write([]byte(r.FormValue("q")))                  // want `http.ResponseWriter.Write output is built from untrusted input`
	w.Write([]byte(r.URL.Query().Get("q")))            // want `http.ResponseWriter.Write output is built from untrusted input`
	w.Write([]byte("<p>" + r.FormValue("q") + "</p>")) // want `http.ResponseWriter.Write output is built from untrusted input`
	w.Write([]byte(html.EscapeString(r.FormValue("q"))))
	w.Write([]byte(htmltemplate.HTMLEscapeString(r.FormValue("q"))))
	w.Write([]byte(texttemplate.HTMLEscapeString(r.FormValue("q"))))
	w.Write([]byte("static"))
}

func fmtWriters(w http.ResponseWriter, r *http.Request) {
	fmt.Fprint(w, r.FormValue("q"))               // want `fmt.Fprint writes untrusted input to an HTTP response`
	fmt.Fprintf(w, "<p>%s</p>", r.FormValue("q")) // want `fmt.Fprintf writes untrusted input to an HTTP response`
	fmt.Fprintln(w, r.FormValue("q"))             // want `fmt.Fprintln writes untrusted input to an HTTP response`
	fmt.Fprintf(w, "<p>%s</p>", html.EscapeString(r.FormValue("q")))
	fmt.Fprint(w, "static")

	// Non-response writers are not XSS sinks.
	var buf bytes.Buffer
	fmt.Fprint(&buf, r.FormValue("q"))
	fmt.Fprintf(&buf, "%s", r.FormValue("q"))
}

func textTemplates(w http.ResponseWriter, r *http.Request) {
	tmpl := texttemplate.Must(texttemplate.New("t").Parse("{{.}}"))
	_ = tmpl.Execute(w, r.FormValue("q"))              // want `text/template.Execute renders untrusted input without HTML escaping`
	_ = tmpl.ExecuteTemplate(w, "t", r.FormValue("q")) // want `text/template.ExecuteTemplate renders untrusted input without HTML escaping`
	_, _ = tmpl.Parse(r.FormValue("tpl"))              // want `text/template.Parse renders untrusted input without HTML escaping`
	_ = tmpl.ExecuteTemplate(w, "t", html.EscapeString(r.FormValue("q")))
	_ = tmpl.Execute(w, "static")
}

func htmlTemplates(w http.ResponseWriter, r *http.Request) {
	tmpl := htmltemplate.Must(htmltemplate.New("t").Parse("{{.}}"))
	// html/template escapes untrusted data automatically.
	_ = tmpl.Execute(w, r.FormValue("q"))
	_ = tmpl.ExecuteTemplate(w, "t", r.FormValue("q"))
}

func templateHTMLBypass(r *http.Request) {
	_ = htmltemplate.HTML(r.FormValue("q")) // want `converting untrusted input to template.HTML bypasses html/template auto-escaping`
	_ = htmltemplate.HTML(html.EscapeString(r.FormValue("q")))
	_ = htmltemplate.HTML("<b>static</b>")
}

type htmlWriter struct {
	http.ResponseWriter
}

func wrappedResponseWriter(w *htmlWriter, r *http.Request) {
	fmt.Fprint(w, r.FormValue("q")) // want `fmt.Fprint writes untrusted input to an HTTP response`
}

func helper(r *http.Request) string {
	return r.FormValue("q")
}

func throughHelper(w http.ResponseWriter, r *http.Request) {
	w.Write([]byte(helper(r))) // want `http.ResponseWriter.Write output is built from untrusted input`
	fmt.Fprint(w, helper(r))   // want `fmt.Fprint writes untrusted input to an HTTP response`
}

func suppressed(w http.ResponseWriter, r *http.Request) {
	// sectool:ignore CWE-79 -- reviewed: rendered as plain text endpoint
	w.Write([]byte(r.FormValue("q")))
	w.Write([]byte(r.FormValue("q"))) // sectool:ignore CWE-79 -- reviewed
}
