package echo

import (
	"mime/multipart"
	"net/http"
	"net/url"
)

type Context interface {
	Request() *http.Request
	QueryParam(name string) string
	QueryParams() url.Values
	Param(name string) string
	FormValue(name string) string
	FormFile(name string) (*multipart.FileHeader, error)
	Cookie(name string) (*http.Cookie, error)
	Bind(i interface{}) error
}

type DefaultBinder struct{}

func (b *DefaultBinder) BindQueryParams(c Context, i interface{}) error { return nil }
