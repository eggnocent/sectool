package echo

type Context interface {
	QueryParam(name string) string
	Redirect(code int, location string) error
}
