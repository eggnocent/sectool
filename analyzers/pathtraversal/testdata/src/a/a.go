package a

import (
	"net/http"
	"os"
	"path/filepath"
)

func direct(r *http.Request) {
	name := r.FormValue("file")
	os.Open(name)                                             // want `os.Open path is built from untrusted input`
	os.ReadFile("data/" + name)                               // want `os.ReadFile path is built from untrusted input`
	os.WriteFile(filepath.Join("/tmp/app", name), nil, 0o600) // want `os.WriteFile path is built from untrusted input`
	os.Remove(r.URL.Path)                                     // want `os.Remove path is built from untrusted input`
	os.MkdirAll(r.URL.Query().Get("dir"), 0o755)              // want `os.MkdirAll path is built from untrusted input`
}

func param(path string) {
	os.Open(path) // want `os.Open path is built from untrusted input`
}

func paramCaller(r *http.Request) {
	param(r.FormValue("path"))
}

// Parameters are not untrusted unless a caller in the same package passes
// tainted data.
func unusedPath(path string) {
	os.Open(path)
}

func serveFile(w http.ResponseWriter, r *http.Request) {
	http.ServeFile(w, r, r.URL.Path) // want `ServeFile path is built from untrusted input`
}

func safe(r *http.Request) {
	name := r.FormValue("file")
	// filepath.Base is not a taint propagator, so the taint stops here.
	os.Open(filepath.Join("/var/www", filepath.Base(name)))

	// Static path.
	os.Open("/etc/hosts")

	// Integer index is not path data.
	id := r.FormValue("id")
	_ = id
	os.Open("/tmp/" + "static")
}

func suppressed(r *http.Request) {
	name := r.FormValue("file")
	// sectool:ignore CWE-22 -- reviewed: name is checked against an allowlist
	os.Open(name)

	os.Open(name) // sectool:ignore CWE-22 -- reviewed
}
