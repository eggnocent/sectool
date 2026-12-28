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
