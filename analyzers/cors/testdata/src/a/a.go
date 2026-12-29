package a

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

func wildcardWithCredentials(w http.ResponseWriter) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Credentials", "true") // want `Access-Control-Allow-Origin: \* combined with Access-Control-Allow-Credentials: true`
}

func wildcardWithCredentialsAdd(w http.ResponseWriter) {
	h := w.Header()
	h.Add("access-control-allow-origin", "*")
	h.Add("Access-Control-Allow-Credentials", "TRUE") // want `Access-Control-Allow-Origin: \* combined with Access-Control-Allow-Credentials: true`
}

func wildcardOnly(w http.ResponseWriter) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
}

func credentialsOnly(w http.ResponseWriter) {
	w.Header().Set("Access-Control-Allow-Credentials", "true")
}

func credentialsFalse(w http.ResponseWriter) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Credentials", "false")
}

func reflectedOrigin(w http.ResponseWriter, r *http.Request) {
	origin := r.Header.Get("Origin")
	w.Header().Set("Access-Control-Allow-Origin", origin)                 // want `Access-Control-Allow-Origin reflects untrusted input`
	w.Header().Add("Access-Control-Allow-Origin", r.Header.Get("Origin")) // want `Access-Control-Allow-Origin reflects untrusted input`
}

func reflectedViaHelper(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", originOf(r)) // want `Access-Control-Allow-Origin reflects untrusted input`
}

func originOf(r *http.Request) string {
	return r.Header.Get("Origin")
}

func allowlistedOrigin(w http.ResponseWriter, r *http.Request) {
	origin := r.Header.Get("Origin")
	allowed := map[string]bool{"https://example.com": true}
	if allowed[origin] {
		w.Header().Set("Access-Control-Allow-Origin", origin)
	}
	w.Header().Set("Access-Control-Allow-Origin", "https://example.com")
	w.Header().Set("X-Origin", origin)
	w.Header().Set(r.FormValue("header"), origin)
}

func middleware() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Credentials", "true") // want `Access-Control-Allow-Origin: \* combined with Access-Control-Allow-Credentials: true`
	})
}

func ginHeaders(c *gin.Context) {
	c.Header("Access-Control-Allow-Origin", "*")
	c.Header("Access-Control-Allow-Credentials", "true") // want `Access-Control-Allow-Origin: \* combined with Access-Control-Allow-Credentials: true`
}

func ginReflectedOrigin(c *gin.Context) {
	c.Header("Access-Control-Allow-Origin", c.GetHeader("Origin")) // want `Access-Control-Allow-Origin reflects untrusted input`
}

func suppressed(w http.ResponseWriter, r *http.Request) {
	origin := r.Header.Get("Origin")
	// sectool:ignore CWE-942 -- reviewed: origin is validated by middleware
	w.Header().Set("Access-Control-Allow-Origin", origin)
	w.Header().Set("Access-Control-Allow-Origin", "*")
	// sectool:ignore CWE-942 -- reviewed
	w.Header().Set("Access-Control-Allow-Credentials", "true")
}
