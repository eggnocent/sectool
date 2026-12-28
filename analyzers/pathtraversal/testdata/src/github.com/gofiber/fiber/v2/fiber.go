package fiber

type Ctx struct{}

func (c *Ctx) Query(key string, defaultValue ...string) string     { return "" }
func (c *Ctx) Params(key string, defaultValue ...string) string    { return "" }
func (c *Ctx) Body() []byte                                        { return nil }
func (c *Ctx) Get(key string, defaultValue ...string) string       { return "" }
func (c *Ctx) FormValue(key string, defaultValue ...string) string { return "" }
