package query

import "net/http"

func Value(r *http.Request) string { return r.FormValue("q") }
