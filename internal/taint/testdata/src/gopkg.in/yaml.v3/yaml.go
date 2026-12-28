package yaml

import "io"

type Decoder struct{}

func Unmarshal(in []byte, out any) error { return nil }
func NewDecoder(r io.Reader) *Decoder    { return &Decoder{} }
func (d *Decoder) Decode(v any) error    { return nil }
