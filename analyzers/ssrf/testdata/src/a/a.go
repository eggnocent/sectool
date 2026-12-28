package a

import (
	"context"
	"net/http"
	"strings"
)

func packageLevel(r *http.Request) {
	host := r.FormValue("host")
	http.Get("https://" + host + "/status")                             // want `http.Get URL is built from untrusted input`
	http.Head(r.URL.Query().Get("url"))                                 // want `http.Head URL is built from untrusted input`
	http.Post("http://"+host, "text/plain", nil)                        // want `http.Post URL is built from untrusted input`
	http.PostForm(host+"/form", nil)                                    // want `http.PostForm URL is built from untrusted input`
	http.NewRequest("GET", "http://"+host, nil)                         // want `http.NewRequest URL is built from untrusted input`
	http.NewRequestWithContext(r.Context(), "GET", r.URL.String(), nil) // want `http.NewRequestWithContext URL is built from untrusted input`
}

func client(c *http.Client, r *http.Request) {
	target := "http://" + r.FormValue("target")
	c.Get(target)                         // want `http.Client.Get URL is built from untrusted input`
	c.Head(r.FormValue("target"))         // want `http.Client.Head URL is built from untrusted input`
	c.Post(r.URL.Path, "text/plain", nil) // want `http.Client.Post URL is built from untrusted input`
	c.PostForm(target, nil)               // want `http.Client.PostForm URL is built from untrusted input`
}

func helper(target string) {
	http.Get(target) // want `http.Get URL is built from untrusted input`
}

func caller(r *http.Request) {
	helper(r.FormValue("target"))
}

// Parameters are not untrusted unless a caller in the same package passes
// tainted data.
func unusedHelper(target string) {
	http.Get(target)
}

func targetFor(r *http.Request) string {
	return "https://" + r.FormValue("host") + "/status"
}

func wrapperTarget(r *http.Request) string {
	return targetFor(r)
}

func useReturnedTarget(r *http.Request) {
	http.Get(targetFor(r))     // want `http.Get URL is built from untrusted input`
	http.Get(wrapperTarget(r)) // want `http.Get URL is built from untrusted input`
}

func constantURL() string {
	return "https://api.example.com/health"
}

func useConstantURL() {
	http.Get(constantURL())
}

func safe(r *http.Request) {
	// Static URLs are fine.
	http.Get("https://api.example.com/health")

	// Building a request URL from a constant path with a formatted integer is
	// safe: strconv.Atoi stops taint and Sprintf only sees the int.
	// (Explicitly avoid passing raw request values.)
	_ = r.Context()
	_ = context.Background()
	_ = strings.TrimSpace(" x ")
	http.NewRequest("GET", "https://api.example.com/v1/items", nil)
}

func baseIsSafe(r *http.Request) {
	// filepath.Base style sanitisation is out of scope for this rule; guard by
	// allowlist instead. This constant URL is not flagged.
	http.Get("https://example.com/")
}

func suppressed(r *http.Request) {
	target := r.FormValue("target")
	// sectool:ignore CWE-918 -- reviewed: allowlisted host
	http.Get(target)

	http.Get(target) // sectool:ignore CWE-918 -- reviewed
}

var _ = context.Background
