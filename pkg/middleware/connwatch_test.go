package middleware

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cloudwego/hertz/pkg/app"
	"github.com/cloudwego/hertz/pkg/app/server"
	hertzconfig "github.com/cloudwego/hertz/pkg/common/config"
	"github.com/cloudwego/hertz/pkg/network"
	"github.com/cloudwego/hertz/pkg/network/netpoll"
	"github.com/pigeonbox/core/pkg/logger"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

// observeLogs 以 observer core 替换全局 logger（用例结束还原），捕获 Debug 及以上。
func observeLogs(t *testing.T) *observer.ObservedLogs {
	t.Helper()
	old := logger.Logger
	core, logs := observer.New(zapcore.DebugLevel)
	logger.Logger = zap.New(core)
	t.Cleanup(func() {
		if old != nil {
			logger.Logger = old
			return
		}
		// logger.get() 的惰性兜底 once 可能已在用例期间被消费；还原成 nil 会让
		// 后续用例拿到 nil logger（SIGSEGV）。还原为 no-op，保持「未初始化」语义。
		logger.Logger = zap.NewNop()
	})
	return logs
}

// interruptEntries 只取「连接中断」那一类日志（与 http request 区分）。
func interruptEntries(logs *observer.ObservedLogs) []observer.LoggedEntry {
	var out []observer.LoggedEntry
	for _, e := range logs.All() {
		if e.Message == "http conn interrupted" {
			out = append(out, e)
		}
	}
	return out
}

// fakeConn 是 network.Conn 的内存实现（只覆盖计数/上报路径用到的方法）。
type fakeConn struct {
	data     []byte
	off      int
	readErr  error
	writeErr error
	written  bytes.Buffer
	remote   net.Addr
}

func (f *fakeConn) Read(p []byte) (int, error) {
	if f.readErr != nil {
		return 0, f.readErr
	}
	if f.off >= len(f.data) {
		return 0, io.EOF
	}
	n := copy(p, f.data[f.off:])
	f.off += n
	return n, nil
}

func (f *fakeConn) Write(p []byte) (int, error) {
	if f.writeErr != nil {
		return 0, f.writeErr
	}
	return f.written.Write(p)
}

func (f *fakeConn) Peek(n int) ([]byte, error) {
	if f.readErr != nil {
		return nil, f.readErr
	}
	if f.off >= len(f.data) {
		return nil, io.EOF
	}
	end := f.off + n
	if end > len(f.data) {
		end = len(f.data)
	}
	return f.data[f.off:end], nil
}

func (f *fakeConn) Skip(n int) error {
	if f.readErr != nil {
		return f.readErr
	}
	if f.off+n > len(f.data) {
		return io.ErrUnexpectedEOF
	}
	f.off += n
	return nil
}

func (f *fakeConn) Release() error { return nil }

func (f *fakeConn) Len() int { return len(f.data) - f.off }

func (f *fakeConn) ReadByte() (byte, error) {
	if f.readErr != nil {
		return 0, f.readErr
	}
	if f.off >= len(f.data) {
		return 0, io.EOF
	}
	b := f.data[f.off]
	f.off++
	return b, nil
}

func (f *fakeConn) ReadBinary(n int) ([]byte, error) {
	if f.readErr != nil {
		return nil, f.readErr
	}
	if f.off+n > len(f.data) {
		return nil, io.ErrUnexpectedEOF
	}
	p := append([]byte(nil), f.data[f.off:f.off+n]...)
	f.off += n
	return p, nil
}

func (f *fakeConn) Malloc(n int) ([]byte, error) { return make([]byte, n), nil }

func (f *fakeConn) WriteBinary(b []byte) (int, error) {
	if f.writeErr != nil {
		return 0, f.writeErr
	}
	return f.written.Write(b)
}

func (f *fakeConn) Flush() error { return f.writeErr }

func (f *fakeConn) SetReadTimeout(time.Duration) error  { return nil }
func (f *fakeConn) SetWriteTimeout(time.Duration) error { return nil }

func (f *fakeConn) Close() error { return nil }

func (f *fakeConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}
}

func (f *fakeConn) RemoteAddr() net.Addr {
	if f.remote != nil {
		return f.remote
	}
	return &net.TCPAddr{IP: net.IPv4(10, 1, 2, 3), Port: 4567}
}

func (f *fakeConn) SetDeadline(time.Time) error      { return nil }
func (f *fakeConn) SetReadDeadline(time.Time) error  { return nil }
func (f *fakeConn) SetWriteDeadline(time.Time) error { return nil }

// 请求体传到一半对端关闭（本连接从没写过响应）⇒ Info + err_class=eof。
// 这正是 core#247 的主场景：nginx 掐断大 POST 时后端零日志。
func TestWatchConn_MidRequestBodyEOFLogsInfo(t *testing.T) {
	logs := observeLogs(t)
	fc := &fakeConn{data: []byte("0123456789")}
	wc := &watchConn{Conn: fc}

	if _, err := wc.ReadBinary(10); err != nil {
		t.Fatalf("读取请求前缀失败: %v", err)
	}
	fc.readErr = io.EOF
	if _, err := wc.ReadBinary(1); !errors.Is(err, io.EOF) {
		t.Fatalf("期望 EOF, 实际 %v", err)
	}

	entries := interruptEntries(logs)
	if len(entries) != 1 {
		t.Fatalf("未完成请求必须落一行, got %d 条", len(entries))
	}
	e := entries[0]
	if e.Level != zapcore.InfoLevel {
		t.Fatalf("未回包的中断应按 Info 记录, got %v", e.Level)
	}
	fields := e.ContextMap()
	if fields["err_class"] != "eof" || fields["phase"] != "read" {
		t.Fatalf("字段不符: %v", fields)
	}
	if got, _ := fields["bytes_read"].(int64); got != 10 {
		t.Fatalf("bytes_read=%v, 期望 10", fields["bytes_read"])
	}
	if got, _ := fields["bytes_written"].(int64); got != 0 {
		t.Fatalf("bytes_written=%v, 期望 0", fields["bytes_written"])
	}
}

// 已回包连接的自然关闭（keep-alive 空闲/请求之间）只记 Debug，不刷 Info。
func TestWatchConn_EOFAfterResponseIsDebug(t *testing.T) {
	logs := observeLogs(t)
	fc := &fakeConn{}
	wc := &watchConn{Conn: fc}

	if _, err := wc.WriteBinary([]byte("HTTP/1.1 204 No Content\r\n\r\n")); err != nil {
		t.Fatalf("写响应失败: %v", err)
	}
	fc.readErr = io.EOF
	if _, err := wc.ReadBinary(1); !errors.Is(err, io.EOF) {
		t.Fatalf("期望 EOF, 实际 %v", err)
	}

	entries := interruptEntries(logs)
	if len(entries) != 1 {
		t.Fatalf("应恰有一条中断日志, got %d", len(entries))
	}
	if entries[0].Level != zapcore.DebugLevel {
		t.Fatalf("回包后的关闭应按 Debug 记录, got %v", entries[0].Level)
	}
}

// 一个字节都没动过的连接（空闲复位）不记录。
func TestWatchConn_IdleCloseNotLogged(t *testing.T) {
	logs := observeLogs(t)
	fc := &fakeConn{readErr: io.EOF}
	wc := &watchConn{Conn: fc}
	_, _ = wc.ReadBinary(1)
	if n := len(interruptEntries(logs)); n != 0 {
		t.Fatalf("空闲连接关闭不应记录, got %d 条", n)
	}
}

// 对端 RST ⇒ err_class=peer_reset（Info）。
func TestWatchConn_PeerResetClassified(t *testing.T) {
	logs := observeLogs(t)
	fc := &fakeConn{data: []byte("body")}
	wc := &watchConn{Conn: fc}
	if _, err := wc.ReadBinary(4); err != nil {
		t.Fatalf("读前缀: %v", err)
	}
	fc.readErr = syscall.ECONNRESET
	_, _ = wc.ReadBinary(1)

	entries := interruptEntries(logs)
	if len(entries) != 1 {
		t.Fatalf("RST 应落一行, got %d", len(entries))
	}
	if got := entries[0].ContextMap()["err_class"]; got != "peer_reset" {
		t.Fatalf("err_class=%v", got)
	}
	if entries[0].Level != zapcore.InfoLevel {
		t.Fatalf("RST 应按 Info 记录, got %v", entries[0].Level)
	}
}

func TestClassifyConnErr(t *testing.T) {
	cases := []struct {
		err  error
		want string
	}{
		{io.EOF, "eof"},
		{io.ErrUnexpectedEOF, "unexpected_eof"},
		{syscall.ECONNRESET, "peer_reset"},
		{syscall.EPIPE, "peer_broken_pipe"},
		{net.ErrClosed, "local_closed"},
		{&net.DNSError{IsTimeout: true}, "timeout"},
		{errors.New("boom"), "other"},
	}
	for _, c := range cases {
		if got := classifyConnErr(c.err); got != c.want {
			t.Fatalf("classify(%v)=%s, want %s", c.err, got, c.want)
		}
	}
}

// metrics 未初始化时计数是 no-op（nil 接收者不得 panic）。
func TestObserveConnInterruptNilMetrics(t *testing.T) {
	var m *Metrics
	m.ObserveConnInterrupt("read", "eof")
}

// 集成用例：真实 hertz netpoll 服务端 + transporter 装饰器。
// 断言 ① 正常请求可穿透；② 请求体传一半断开能在连接层落一行——catch
// 「包装监听器导致 netpoll panic」这类只在运行时暴露的问题。
func TestWatchTransport_NetpollPassThroughAndInterrupt(t *testing.T) {
	logs := observeLogs(t)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("取空闲端口失败: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	h := server.New(
		server.WithHostPorts(fmt.Sprintf("127.0.0.1:%d", port)),
		server.WithTransport(func(o *hertzconfig.Options) network.Transporter {
			return WatchTransport(netpoll.NewTransporter(o))
		}),
	)
	h.GET("/ping", func(_ context.Context, c *app.RequestContext) { c.String(200, "pong") })
	go func() { h.Spin() }()
	t.Cleanup(func() { _ = h.Close() })

	addr := fmt.Sprintf("127.0.0.1:%d", port)

	// ① 正常请求穿透（等就绪，最多 3s）
	var resp []byte
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		conn, derr := net.DialTimeout("tcp", addr, 300*time.Millisecond)
		if derr == nil {
			_, _ = conn.Write([]byte("GET /ping HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n"))
			buf := make([]byte, 512)
			n, _ := conn.Read(buf)
			_ = conn.Close()
			if n > 0 {
				resp = append([]byte(nil), buf[:n]...)
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !strings.Contains(string(resp), "200") || !strings.Contains(string(resp), "pong") {
		t.Fatalf("正常请求未穿透（resp=%q）", string(resp))
	}
	logs.TakeAll() // 丢弃正常请求阶段可能产生的降噪日志（Debug 级）

	// ② 请求体传一半就断开
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	_, _ = conn.Write([]byte("POST /ping HTTP/1.1\r\nHost: t\r\nContent-Length: 100\r\n\r\n0123456789"))
	_ = conn.Close()

	var entries []observer.LoggedEntry
	for i := 0; i < 150; i++ {
		entries = interruptEntries(logs)
		if len(entries) > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if len(entries) == 0 {
		t.Fatalf("请求体半途断开未落中断日志")
	}
	e := entries[0]
	if e.Level != zapcore.InfoLevel {
		t.Fatalf("未回包的中断应按 Info 记录, got %v", e.Level)
	}
	fields := e.ContextMap()
	if fields["phase"] != "read" {
		t.Fatalf("phase=%v", fields["phase"])
	}
	if got, _ := fields["bytes_written"].(int64); got != 0 {
		t.Fatalf("bytes_written=%v, 期望 0", fields["bytes_written"])
	}
	if got, _ := fields["bytes_read"].(int64); got < 10 {
		t.Fatalf("bytes_read=%v, 期望 ≥10（应看到已传的请求字节）", fields["bytes_read"])
	}
}
