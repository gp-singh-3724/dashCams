package refdec

import "encoding/binary"

// bodyCursor reads a message body left to right. Every read is bounds-checked
// and total: running off the end records one finding, marks the cursor short,
// and makes every later read fail, so a truncated body degrades into a partial
// decode rather than a panic or an error.
type bodyCursor struct {
	frame *OracleFrame
	body  []byte
	// base is the offset of body[0] within the unescaped payload, so that
	// emitted fields carry payload-relative offsets.
	base int
	pos  int
	// short records that some read ran past the end of the body.
	short bool
}

// newBodyCursor starts a cursor over frame.Body.
func newBodyCursor(frame *OracleFrame, base int) *bodyCursor {
	return &bodyCursor{frame: frame, body: frame.Body, base: base}
}

// remaining reports how many unread bytes are left.
func (c *bodyCursor) remaining() int {
	return len(c.body) - c.pos
}

// fail records the first truncation and stops the cursor.
func (c *bodyCursor) fail(name string, want int) {
	if !c.short {
		c.short = true
		c.frame.addFinding(name + ": body truncated, wanted " + itoa(want) +
			" byte(s) at body offset " + itoa(c.pos) + " with " + itoa(c.remaining()) + " left")
	}
}

// take advances over n bytes and returns them, or reports failure.
func (c *bodyCursor) take(name string, n int) ([]byte, bool) {
	if c.short || n < 0 || c.remaining() < n {
		c.fail(name, n)
		return nil, false
	}
	out := c.body[c.pos : c.pos+n]
	c.pos += n
	return out, true
}

// u8 reads one byte and emits it as a field.
func (c *bodyCursor) u8(name string) (uint8, bool) {
	raw, ok := c.take(name, 1)
	if !ok {
		return 0, false
	}
	v := raw[0]
	c.frame.addField(name, c.base+c.pos-1, 1, raw, v)
	return v, true
}

// u16 reads a big-endian two-byte value and emits it as a field.
func (c *bodyCursor) u16(name string) (uint16, bool) {
	raw, ok := c.take(name, 2)
	if !ok {
		return 0, false
	}
	v := binary.BigEndian.Uint16(raw)
	c.frame.addField(name, c.base+c.pos-2, 2, raw, v)
	return v, true
}

// u32 reads a big-endian four-byte value and emits it as a field.
func (c *bodyCursor) u32(name string) (uint32, bool) {
	raw, ok := c.take(name, 4)
	if !ok {
		return 0, false
	}
	v := binary.BigEndian.Uint32(raw)
	c.frame.addField(name, c.base+c.pos-4, 4, raw, v)
	return v, true
}

// blob reads exactly n bytes and emits them as a field whose value is the
// bytes themselves. Text fields use this, because JT/T 808 specifies GBK and
// this decoder deliberately makes no character set assumption.
func (c *bodyCursor) blob(name string, n int) ([]byte, bool) {
	raw, ok := c.take(name, n)
	if !ok {
		return nil, false
	}
	out := copyBytes(raw)
	c.frame.addField(name, c.base+c.pos-n, n, raw, out)
	return out, true
}

// rest consumes everything left and emits it as a field. It emits nothing when
// the cursor is short or already exhausted.
func (c *bodyCursor) rest(name string) {
	if c.short || c.remaining() == 0 {
		return
	}
	n := c.remaining()
	raw := c.body[c.pos:]
	c.pos = len(c.body)
	c.frame.addField(name, c.base+c.pos-n, n, raw, copyBytes(raw))
}
