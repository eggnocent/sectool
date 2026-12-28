package gin

import (
	"mime/multipart"
	"net/http"
)

type Context struct {
	Request *http.Request
}

func (c *Context) Query(key string) string                             { return "" }
func (c *Context) DefaultQuery(key, defaultValue string) string        { return "" }
func (c *Context) Param(key string) string                             { return "" }
func (c *Context) GetHeader(key string) string                         { return "" }
func (c *Context) GetRawData() ([]byte, error)                         { return nil, nil }
func (c *Context) FormFile(name string) (*multipart.FileHeader, error) { return nil, nil }
func (c *Context) Cookie(name string) (string, error)                  { return "", nil }
func (c *Context) ShouldBind(obj any) error                            { return nil }
