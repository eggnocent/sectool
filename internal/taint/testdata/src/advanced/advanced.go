package advanced

import (
	"encoding/json"
	"net/http"

	"github.com/gin-gonic/gin"
)

func sinkPath(s string)     {}
func sinkSQL(s string)      {}
func sinkRedirect(s string) {}

type payload struct {
	Name string
	Tag  string
}

func setField(r *http.Request, p *payload) {
	p.Name = r.FormValue("name")
}

func setViaString(p *payload, s string) {
	p.Name = s
}

func setWhole(r *http.Request, p *payload) {
	*p = payload{Name: r.FormValue("name")}
}

func outerSet(r *http.Request, p *payload) {
	setField(r, p)
}

func bindJSON(r *http.Request, p *payload) {
	json.Unmarshal([]byte(r.FormValue("body")), p)
}

func bindGin(c *gin.Context, p *payload) {
	_ = c.ShouldBindJSON(p)
}

type holder struct {
	name string
}

func (h *holder) Set(r *http.Request) {
	h.name = r.FormValue("name")
}

func setItem(items []string, r *http.Request) {
	items[0] = r.FormValue("q")
}

func setMap(m map[string]string, r *http.Request) {
	m["k"] = r.FormValue("q")
}

func pointerWrites(r *http.Request) {
	var p payload
	setField(r, &p)
	sinkSQL(p.Name) // want `tainted sinkSQL`

	var q payload
	setViaString(&q, r.FormValue("q"))
	sinkPath(q.Name) // want `tainted sinkPath`

	var safe payload
	setViaString(&safe, "safe")
	sinkSQL(safe.Name)

	var w payload
	setWhole(r, &w)
	sinkSQL(w.Name) // want `tainted sinkSQL`

	var chained payload
	outerSet(r, &chained)
	sinkSQL(chained.Name) // want `tainted sinkSQL`
}

func pointerBinders(r *http.Request, c *gin.Context) {
	var p payload
	bindJSON(r, &p)
	sinkSQL(p.Name) // want `tainted sinkSQL`

	var q payload
	bindGin(c, &q)
	sinkPath(q.Name) // want `tainted sinkPath`
}

func pointerMutationOther(r *http.Request) {
	h := &holder{}
	h.Set(r)
	sinkSQL(h.name) // want `tainted sinkSQL`

	items := []string{""}
	setItem(items, r)
	sinkSQL(items[0]) // want `tainted sinkSQL`

	m := map[string]string{}
	setMap(m, r)
	sinkSQL(m["k"]) // want `tainted sinkSQL`
}

func closureCapture(r *http.Request) {
	q := r.FormValue("q")
	f := func() { sinkSQL(q) } // want `tainted sinkSQL`
	f()
}

func closureWrite(r *http.Request) {
	q := "safe"
	f := func() { q = r.FormValue("q") }
	f()
	sinkSQL(q) // want `tainted sinkSQL`
}

func closureParamWrite(r *http.Request) {
	q := "safe"
	f := func(s string) { q = s }
	f(r.FormValue("q"))
	sinkSQL(q) // want `tainted sinkSQL`
}

func closureReturn(r *http.Request) func() string {
	q := r.FormValue("q")
	return func() string { return q }
}

func closureReturned(r *http.Request) {
	f := closureReturn(r)
	sinkSQL(f()) // want `tainted sinkSQL`
}

func runCallback(f func() string) {
	sinkPath(f()) // want `tainted sinkPath`
}

func callbackUse(r *http.Request) {
	runCallback(func() string { return r.FormValue("q") })
}

func helperClosure(s string) {
	f := func() { sinkSQL(s) } // want `tainted sinkSQL`
	f()
}

func callHelperClosure(r *http.Request) {
	helperClosure(r.FormValue("q"))
}

func gid[T ~string](v T) T { return v }

func gidAny[T any](v T) T { return v }

func gset[T any](dst *T, v T) { *dst = v }

type box[T any] struct{ V T }

func (b *box[T]) Set(v T) { b.V = v }

func genericFlows(r *http.Request) {
	sinkSQL(string(gid(r.FormValue("q"))))     // want `tainted sinkSQL`
	sinkPath(string(gidAny(r.FormValue("q")))) // want `tainted sinkPath`

	var s string
	gset(&s, r.FormValue("q"))
	sinkSQL(s) // want `tainted sinkSQL`

	var safe string
	gset(&safe, "safe")
	sinkSQL(safe)

	var t string
	gset(&t, gid(r.FormValue("q")))
	sinkSQL(t) // want `tainted sinkSQL`

	var b box[string]
	b.Set(r.FormValue("q"))
	sinkSQL(b.V) // want `tainted sinkSQL`
}

type cleaner interface{ Clean(string) string }

type passthrough struct{}

func (passthrough) Clean(s string) string { return s }

type cleanerWrap struct{ c cleaner }
type cleanerWrapPtr struct{ c cleaner }

func getCleaner() cleaner { return passthrough{} }

func getCleanerCond(flag bool) cleaner {
	if flag {
		return passthrough{}
	}
	return nil
}

func callCleaner(c cleaner, s string) string { return c.Clean(s) }
func callCleanerField(w cleanerWrap, s string) string {
	return w.c.Clean(s)
}
func callCleanerFieldPtr(w *cleanerWrapPtr, s string) string { return w.c.Clean(s) }

func interfaceFlowsFromHelpers(r *http.Request) {
	sinkSQL(getCleaner().Clean(r.FormValue("q")))          // want `tainted sinkSQL`
	sinkPath(getCleanerCond(true).Clean(r.FormValue("q"))) // want `tainted sinkPath`

	c := cleaner(passthrough{})
	sinkSQL(callCleaner(c, r.FormValue("q"))) // want `tainted sinkSQL`

	w := cleanerWrap{c: passthrough{}}
	sinkPath(callCleanerField(w, r.FormValue("q"))) // want `tainted sinkPath`

	wp := &cleanerWrapPtr{c: passthrough{}}
	sinkSQL(callCleanerFieldPtr(wp, r.FormValue("q"))) // want `tainted sinkSQL`
}

func interfaceFieldLoad(r *http.Request) {
	var p struct{ C cleaner }
	p.C = passthrough{}
	sinkPath(p.C.Clean(r.FormValue("q"))) // want `tainted sinkPath`
}

func dispatchCleaner(c cleaner, s string) { sinkSQL(c.Clean(s)) }

func knownCleanerCaller() { dispatchCleaner(passthrough{}, "safe") }

// Mixed concrete and unresolved call sites must not be merged: the concrete
// type from the known call site cannot be paired with taint from the caller
// whose interface argument is unresolved.
func unknownCleanerCaller(c cleaner, r *http.Request) {
	dispatchCleaner(c, r.FormValue("safe"))
}
