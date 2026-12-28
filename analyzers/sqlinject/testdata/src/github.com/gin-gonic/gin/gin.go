package gin

type Context struct{}

func (c *Context) Query(key string) string      { return "" }
func (c *Context) Param(key string) string      { return "" }
func (c *Context) ShouldBindJSON(obj any) error { return nil }
