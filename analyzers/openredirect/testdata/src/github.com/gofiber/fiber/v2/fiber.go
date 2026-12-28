package fiber

const StatusFound = 302

type Ctx struct{}

func (c *Ctx) Query(key string, defaultValue ...string) string { return "" }

func (c *Ctx) Redirect(location string, status ...int) error { return nil }
