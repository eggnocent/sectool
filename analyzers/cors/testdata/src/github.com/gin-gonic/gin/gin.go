package gin

type Context struct{}

func (c *Context) Header(key, value string)               {}
func (c *Context) GetHeader(key string) string            { return "" }
func (c *Context) Query(key string, def ...string) string { return "" }
