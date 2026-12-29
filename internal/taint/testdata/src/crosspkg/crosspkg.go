package crosspkg

import (
	"net/http"

	"example.com/helper"
)

func sinkPath(s string)     {}
func sinkSQL(s string)      {}
func sinkRedirect(s string) {}

func flows(r *http.Request) {
	sinkPath(helper.Identity(r.FormValue("p"))) // want `tainted sinkPath`
	sinkSQL(helper.Identity(r.FormValue("q")))  // want `tainted sinkSQL`

	// Per-sink sanitizer behavior survives the package boundary.
	sinkPath(helper.Clean(r.FormValue("p")))
	sinkSQL(helper.Clean(r.FormValue("q"))) // want `tainted sinkSQL`

	// Request sources inside exported helpers are intrinsic summaries.
	sinkPath(helper.FromRequest(r)) // want `tainted sinkPath`

	// Symbolic parameter contributions flow from the tainted argument only.
	sinkRedirect(helper.Join("/items", r.FormValue("next"))) // want `tainted sinkRedirect`
	sinkRedirect(helper.Join("/items", "42"))

	// Exported method summaries account for the receiver slot.
	sinkPath(helper.Cleaner{}.Base(r.FormValue("p")))
	sinkSQL(helper.Cleaner{}.Base(r.FormValue("q"))) // want `tainted sinkSQL`

	// Exported pointer writes flow back into caller-owned values.
	var payload helper.Payload
	helper.FillFromRequest(r, &payload)
	sinkSQL(payload.Name) // want `tainted sinkSQL`

	var name string
	helper.MutateName(&name, r.FormValue("q"))
	sinkPath(name) // want `tainted sinkPath`
}
