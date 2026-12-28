package a

import (
	"fmt"
	"html"
	"net/http"
	"net/url"

	"github.com/gin-gonic/gin"
	"github.com/gofiber/fiber/v2"
	"github.com/labstack/echo/v4"
)

func httpRedirect(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, r.FormValue("next"), http.StatusFound)                          // want `http.Redirect redirect target is built from untrusted input`
	http.Redirect(w, r, r.URL.Query().Get("next"), http.StatusFound)                    // want `http.Redirect redirect target is built from untrusted input`
	http.Redirect(w, r, "https://"+r.Host+"/login", http.StatusFound)                   // want `http.Redirect redirect target is built from untrusted input`
	http.Redirect(w, r, r.Referer(), http.StatusFound)                                  // want `http.Redirect redirect target is built from untrusted input`
	http.Redirect(w, r, fmt.Sprint(r.FormValue("next"), "/items/"), http.StatusFound)   // want `http.Redirect redirect target is built from untrusted input`
	http.Redirect(w, r, fmt.Sprintf("%s/items", r.FormValue("next")), http.StatusFound) // want `http.Redirect redirect target is built from untrusted input`
	http.Redirect(w, r, html.EscapeString(r.FormValue("next")), http.StatusFound)       // want `http.Redirect redirect target is built from untrusted input`
}

func locationHeader(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Location", r.FormValue("next")) // want `Location header redirect target is built from untrusted input`
	w.Header().Add("location", r.URL.Path)          // want `Location header redirect target is built from untrusted input`
	w.Header().Set("X-Next", r.FormValue("next"))
	w.Header().Set(r.FormValue("header"), r.FormValue("next"))
}

func ginHandler(c *gin.Context) {
	c.Redirect(http.StatusFound, c.Query("next")) // want `gin.Context.Redirect redirect target is built from untrusted input`
}

type redirectInput struct {
	Next string
}

func ginBindHandler(c *gin.Context) {
	var in redirectInput
	if err := c.ShouldBindQuery(&in); err != nil {
		return
	}
	c.Redirect(http.StatusFound, in.Next) // want `gin.Context.Redirect redirect target is built from untrusted input`
}

func echoHandler(c echo.Context) {
	_ = c.Redirect(http.StatusFound, c.QueryParam("next")) // want `echo.Context.Redirect redirect target is built from untrusted input`
}

func fiberHandler(c *fiber.Ctx) {
	_ = c.Redirect(c.Query("next"), fiber.StatusFound) // want `fiber.Ctx.Redirect redirect target is built from untrusted input`
}

func safe(w http.ResponseWriter, r *http.Request) {
	// Constants are safe.
	http.Redirect(w, r, "/dashboard", http.StatusFound)
	http.Redirect(w, r, "https://example.com/login", http.StatusFound)

	// Fixed path or origin prefixes keep the redirect on the same site.
	http.Redirect(w, r, "/items/"+r.FormValue("id"), http.StatusFound)
	http.Redirect(w, r, fmt.Sprintf("/items/%s", r.FormValue("id")), http.StatusFound)
	http.Redirect(w, r, fmt.Sprint("/items/", r.FormValue("id")), http.StatusFound)
	http.Redirect(w, r, "https://example.com/search?q="+r.FormValue("q"), http.StatusFound)

	// A fixed path before the tainted suffix keeps the redirect same-origin.
	http.Redirect(w, r, "/login?next="+r.FormValue("next"), http.StatusFound)
	http.Redirect(w, r, "/"+"static", http.StatusFound)

	// QueryEscape escapes slashes and colons, preventing an external redirect.
	http.Redirect(w, r, url.QueryEscape(r.FormValue("next")), http.StatusFound)
}

func variables(w http.ResponseWriter, r *http.Request) {
	items := "/items/" + r.FormValue("id")
	http.Redirect(w, r, items, http.StatusFound)

	next := r.FormValue("next")
	http.Redirect(w, r, next, http.StatusFound) // want `http.Redirect redirect target is built from untrusted input`
}

func nextURL(r *http.Request) string {
	return r.FormValue("next")
}

func redirectViaHelper(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, nextURL(r), http.StatusFound) // want `http.Redirect redirect target is built from untrusted input`
}

func safeNextURL() string {
	return "/dashboard"
}

func redirectToConstantHelper(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, safeNextURL(), http.StatusFound)
}

func safePrefixedURL(id string) string {
	return "/items/" + id
}

func redirectViaSafePrefixHelper(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, safePrefixedURL(r.FormValue("id")), http.StatusFound)
}

func suppressed(w http.ResponseWriter, r *http.Request) {
	// sectool:ignore CWE-601 -- reviewed: next is validated by middleware
	http.Redirect(w, r, r.FormValue("next"), http.StatusFound)

	http.Redirect(w, r, r.FormValue("next"), http.StatusFound) // sectool:ignore CWE-601 -- reviewed
}
