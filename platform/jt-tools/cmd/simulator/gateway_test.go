package main

import (
	"bufio"
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-protocol/jt808/codec"
	"github.com/dashcams/platform/jt-protocol/jt808/frame"
	"github.com/dashcams/platform/jt-protocol/jt808/header"
	"github.com/dashcams/platform/jt-protocol/jt808/message"
	"github.com/dashcams/platform/jt-protocol/profile"
)

// waitTimeout bounds every wait here. The tests synchronise on channels, never
// on elapsed time, so a generous value only decides how long a genuinely hung
// test takes to fail.
const waitTimeout = 20 * time.Second

// gateway is an in-process JT/T 808 server on 127.0.0.1:0. The command under
// test is a network client, so it is exercised against a real socket rather
// than a mocked one — but never against a real gateway.
type gateway struct {
	ln net.Listener

	mu     sync.Mutex
	frames []capturedFrame
	serial uint16

	got       chan struct{}
	closeOnce sync.Once
}

// capturedFrame is one uplink frame and the identity it arrived under, which
// is what lets a test tell one simulated device's traffic from another's.
type capturedFrame struct {
	terminalID string
	msgID      uint16
	badFrame   bool
}

func newGateway(t *testing.T) *gateway {
	t.Helper()

	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	g := &gateway{ln: ln, got: make(chan struct{}, 1)}
	t.Cleanup(g.close)
	go g.accept()
	return g
}

func (g *gateway) addr() string { return g.ln.Addr().String() }

func (g *gateway) close() {
	g.closeOnce.Do(func() { _ = g.ln.Close() })
}

func (g *gateway) accept() {
	for {
		conn, err := g.ln.Accept()
		if err != nil {
			return
		}
		go g.handle(conn)
	}
}

func (g *gateway) handle(conn net.Conn) {
	defer func() { _ = conn.Close() }()

	sc := bufio.NewScanner(conn)
	sc.Buffer(make([]byte, 0, 4096), 1<<16)
	sc.Split(frame.SplitFrames(4096))

	for sc.Scan() {
		g.consume(conn, sc.Bytes())
	}
}

func (g *gateway) consume(conn net.Conn, wire []byte) {
	payload, err := frame.Decode(wire)
	if err != nil {
		g.record(capturedFrame{badFrame: true})
		return
	}
	h, _, err := header.Parse(payload, profile.DialectAuto)
	if err != nil {
		g.record(capturedFrame{badFrame: true})
		return
	}
	g.record(capturedFrame{terminalID: h.TerminalID, msgID: h.MsgID})

	switch h.MsgID {
	case 0x0100:
		w := codec.NewWriter(nil, nil)
		w.Field("replySerialNo").U16(h.SerialNo)
		w.Field("result").U8(0)
		w.Field("authCode").Text("SIMAUTH", -1)
		g.send(conn, h.TerminalID, 0x8100, w.Bytes())
	default:
		w := codec.NewWriter(nil, nil)
		w.Field("replySerialNo").U16(h.SerialNo)
		w.Field("replyMsgID").U16(h.MsgID)
		w.Field("result").U8(0)
		g.send(conn, h.TerminalID, 0x8001, w.Bytes())
	}
}

func (g *gateway) send(conn net.Conn, terminalID string, msgID uint16, body []byte) {
	g.mu.Lock()
	serial := g.serial
	g.serial++
	g.mu.Unlock()

	h := header.Header{
		MsgID:           msgID,
		Props:           header.Properties{BodyLen: uint16(len(body)), VersionFlag: true},
		Version:         message.V2019,
		ProtocolVersion: 1,
		TerminalID:      terminalID,
		SerialNo:        serial,
	}
	payload, err := h.Write(nil, profile.Dialect2019)
	if err != nil {
		return
	}
	if _, err := conn.Write(frame.Encode(nil, append(payload, body...))); err != nil {
		return // the device went away; a stub gateway has nothing to do about it
	}
}

func (g *gateway) record(f capturedFrame) {
	g.mu.Lock()
	g.frames = append(g.frames, f)
	g.mu.Unlock()
	select {
	case g.got <- struct{}{}:
	default:
	}
}

func (g *gateway) snapshot() []capturedFrame {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]capturedFrame(nil), g.frames...)
}

// waitFor blocks until pred accepts the capture, failing rather than hanging.
func (g *gateway) waitFor(t *testing.T, what string, pred func([]capturedFrame) bool) []capturedFrame {
	t.Helper()

	deadline := time.NewTimer(waitTimeout)
	defer deadline.Stop()

	for {
		if got := g.snapshot(); pred(got) {
			return got
		}
		select {
		case <-g.got:
		case <-deadline.C:
			t.Fatalf("timed out waiting for %s after %d frames", what, len(g.snapshot()))
			return nil
		}
	}
}

// terminals lists the distinct identities seen, which is how a test checks
// that every device in the fleet actually connected.
func terminals(frames []capturedFrame) map[string]int {
	out := make(map[string]int)
	for _, f := range frames {
		if !f.badFrame {
			out[f.terminalID]++
		}
	}
	return out
}
