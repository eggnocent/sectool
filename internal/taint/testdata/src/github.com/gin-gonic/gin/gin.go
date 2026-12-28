package gin

type Context struct{}

func (c *Context) ShouldBindJSON(obj any) error { return nil }
