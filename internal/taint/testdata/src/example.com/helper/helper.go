package helper

import (
	"net/http"
	"path/filepath"
)

func Identity(s string) string { return s }

func Clean(s string) string { return filepath.Base(s) }

func FromRequest(r *http.Request) string { return r.FormValue("x") }

func Join(prefix, s string) string { return prefix + "/" + s }

type Cleaner struct{}

func (Cleaner) Base(s string) string { return filepath.Base(s) }

type Payload struct {
	Name string
}

func FillFromRequest(r *http.Request, dst *Payload) {
	dst.Name = r.FormValue("name")
}

func MutateName(dst *string, v string) {
	*dst = v
}
