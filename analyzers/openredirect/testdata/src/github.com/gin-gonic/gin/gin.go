package gin

type Context struct{}

func (c *Context) Query(key string) string { return "" }

func (c *Context) Redirect(code int, location string) {}
func (c *Context) ShouldBindQuery(obj any) error      { return nil }
