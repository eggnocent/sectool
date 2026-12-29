package a

import (
	"net/http"
	"time"
)

var bad = &http.Server{ // want `no ReadHeaderTimeout or ReadTimeout`
	Addr: ":8080",
}

var zero = &http.Server{ // want `no ReadHeaderTimeout or ReadTimeout`
	ReadHeaderTimeout: 0,
}

var okHeader = &http.Server{
	ReadHeaderTimeout: 5 * time.Second,
}

var okRead = &http.Server{
	ReadTimeout: 10 * time.Second,
}

func dynamic(d time.Duration) *http.Server {
	return &http.Server{ReadHeaderTimeout: d}
}

func serve() {
	http.ListenAndServe(":8080", nil)                  // want `http.ListenAndServe`
	http.ListenAndServeTLS(":443", "cert", "key", nil) // want `http.ListenAndServeTLS`
	http.Serve(nil, nil)                               // want `http.Serve`
}

func methodOnServer(s *http.Server) {
	_ = s.ListenAndServe()
}

func lateTimeout() *http.Server {
	srv := &http.Server{Addr: ":8080"}
	srv.ReadHeaderTimeout = 5 * time.Second
	return srv
}

func lateTimeoutVarSpec() *http.Server {
	var srv = &http.Server{Addr: ":8080"}
	srv.ReadTimeout = 10 * time.Second
	return srv
}

var pkgServer = &http.Server{Addr: ":8080"} // want `no ReadHeaderTimeout or ReadTimeout`

func zeroServed() {
	var srv http.Server
	_ = srv.ListenAndServe() // want `no ReadHeaderTimeout or ReadTimeout`
}

func zeroServedWithTimeout() {
	var srv http.Server
	srv.ReadHeaderTimeout = 5 * time.Second
	_ = srv.ListenAndServe()
}

func newServed() {
	srv := new(http.Server)
	_ = srv.ListenAndServeTLS("cert", "key") // want `no ReadHeaderTimeout or ReadTimeout`
}

func newWithTimeout() {
	srv := new(http.Server)
	srv.ReadHeaderTimeout = 5 * time.Second
	_ = srv.ListenAndServe()
}
