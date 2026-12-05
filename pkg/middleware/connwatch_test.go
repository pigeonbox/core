package middleware

import (
	"errors"
	"io"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"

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

// newWatchedPipe 用内存管道模拟一对连接（RemoteAddr 为 pipe，避免依赖真实网络）。
func newWatchedPipe() (*watchedConn, net.Conn) {
	p1, p2 := net.Pipe()
	return &watchedConn{Conn: p1}, p2
}

// 请求体传到一半对端关闭（本连接从没写过响应）⇒ Info + err_class=eof。
// 这正是 core#247 的主场景：nginx 60s 掐断 120MB POST 时后端零日志。
func TestConnWatch_FreshConnMidRequestEOFLogsInfo(t *testing.T) {
	logs := observeLogs(t)
	wc, peer := newWatchedPipe()
	defer func() { _ = peer.Close() }()

	body := strings.Repeat("x", 1024)
	go func() { _, _ = peer.Write([]byte(body)) }()
	if _, err := io.ReadFull(wc, make([]byte, len(body))); err != nil {
		t.Fatalf("读取请求前缀失败: %v", err)
	}
	_ = peer.Close()
	if _, err := wc.Read(make([]byte, 8)); !errors.Is(err, io.EOF) {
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
	if got, _ := fields["bytes_read"].(int64); got != int64(len(body)) {
		t.Fatalf("bytes_read=%v, 期望 %d", fields["bytes_read"], len(body))
	}
	if got, _ := fields["bytes_written"].(int64); got != 0 {
		t.Fatalf("bytes_written=%v, 期望 0", fields["bytes_written"])
	}
}

// 已回包连接的自然关闭（keep-alive 空闲/请求之间）只记 Debug，不刷 Info。
func TestConnWatch_EofAfterResponseIsDebug(t *testing.T) {
	logs := observeLogs(t)
	wc, peer := newWatchedPipe()
	defer func() { _ = peer.Close() }()

	resp := "HTTP/1.1 204 No Content\r\n\r\n"
	go func() { _, _ = wc.Write([]byte(resp)) }()
	if _, err := io.ReadFull(peer, make([]byte, len(resp))); err != nil {
		t.Fatalf("客户端读响应失败: %v", err)
	}
	wrote := make(chan struct{})
	go func() {
		_, _ = io.ReadFull(wc, make([]byte, 18))
		close(wrote)
	}()
	if _, err := peer.Write([]byte("GET / HTTP/1.1\r\n\r\n")); err != nil {
		t.Fatalf("写入请求失败: %v", err)
	}
	<-wrote
	_ = peer.Close()
	// 有回包后的关闭：再读一次拿到 EOF，触发（Debug 级）中断记录
	if _, err := wc.Read(make([]byte, 8)); !errors.Is(err, io.EOF) {
		t.Fatalf("期望 EOF, 实际 %v", err)
	}

	entries := interruptEntries(logs)
	if len(entries) != 1 {
		t.Fatalf("应恰有一条（Debug）中断日志, got %d", len(entries))
	}
	if entries[0].Level != zapcore.DebugLevel {
		t.Fatalf("回包后的关闭应按 Debug 记录, got %v", entries[0].Level)
	}
}

// 一个字节都没动过的连接（空闲复位）不记录。
func TestConnWatch_IdleCloseNotLogged(t *testing.T) {
	logs := observeLogs(t)
	wc, peer := newWatchedPipe()
	_ = peer.Close()
	_, _ = wc.Read(make([]byte, 8))
	if n := len(interruptEntries(logs)); n != 0 {
		t.Fatalf("空闲连接关闭不应记录, got %d 条", n)
	}
}

// 真实 TCP 上的对端 RST ⇒ err_class=peer_reset（Info）。
func TestConnWatch_PeerResetClassified(t *testing.T) {
	logs := observeLogs(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()
	accepted := make(chan net.Conn, 1)
	go func() {
		if c, aerr := ln.Accept(); aerr == nil {
			accepted <- c
		}
	}()
	cli, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	var srv net.Conn
	select {
	case srv = <-accepted:
	case <-time.After(2 * time.Second):
		t.Fatalf("accept 超时")
	}
	wc := &watchedConn{Conn: srv}
	_ = srv.SetReadDeadline(time.Now().Add(2 * time.Second)) // 防 RST 未达时永久阻塞
	go func() { _, _ = cli.Write([]byte("partial-body")) }()
	if _, err := io.ReadFull(wc, make([]byte, len("partial-body"))); err != nil {
		t.Fatalf("读前缀: %v", err)
	}
	// SO_LINGER=0 ⇒ close 直接发 RST
	if tc, ok := cli.(*net.TCPConn); ok {
		_ = tc.SetLinger(0)
	}
	_ = cli.Close()
	_, rerr := wc.Read(make([]byte, 8))
	if rerr == nil {
		t.Fatalf("期望读取报错")
	}
	entries := interruptEntries(logs)
	if len(entries) != 1 {
		t.Fatalf("RST 应落一行, got %d (err=%v)", len(entries), rerr)
	}
	if got := entries[0].ContextMap()["err_class"]; got != "peer_reset" && got != "other" {
		// macOS/Linux 的 RST 错误串差异容忍 other，但绝不能静默缺失
		t.Fatalf("err_class=%v (err=%v)", got, rerr)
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
