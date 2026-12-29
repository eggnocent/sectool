package a

import (
	"net/http"
	"net/http/httputil"
	"net/url"
)

func badLiteral(target *url.URL) *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
		Director: func(req *http.Request) { // want `httputil.ReverseProxy.Director is deprecated`
			req.URL.Scheme = target.Scheme
			req.URL.Host = target.Host
		},
	}
}

func badValueLiteral() httputil.ReverseProxy {
	return httputil.ReverseProxy{
		Director: func(*http.Request) {}, // want `httputil.ReverseProxy.Director is deprecated`
	}
}

func badAssignment() {
	p := &httputil.ReverseProxy{}
	p.Director = func(*http.Request) {} // want `httputil.ReverseProxy.Director is deprecated`
}

func goodRewrite(target *url.URL) *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.SetXForwarded()
		},
	}
}

func goodNilDirector() *httputil.ReverseProxy {
	return &httputil.ReverseProxy{Director: nil}
}

type localProxy struct {
	Director func(*http.Request)
}

func unrelated() localProxy {
	return localProxy{Director: func(*http.Request) {}}
}

func suppressed() {
	p := &httputil.ReverseProxy{}
	// sectool:ignore CWE-444 -- reviewed: interceptor intentionally strips hop-by-hop headers
	p.Director = func(*http.Request) {}
}
