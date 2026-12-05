package middleware

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/cloudwego/hertz/pkg/network"
	"github.com/pigeonbox/core/pkg/logger"
	"go.uber.org/zap"
)

// WatchTransport 在 hertz 的 **transporter** 层装饰连接，兜底记录「未完成请求」。
//
// 为什么不在监听器上包装（2026-12-05 实录）：hertz 的 netpoll 直接 epoll 监听 fd，
// **不支持自定义 net.Listener**（WithListener 文档明确要求配 standard transporter），
// 包一层监听器会让 `eventLoop.Serve` 返回错误并 panic「netpoll server exit」——
// 已在 hub 冒烟实测炸过一次。transporter 是 hertz 官方定制点，装饰 `network.Conn`
// 不改变 netpoll 的收包路径，只透传并计数。
//
// 记录口径与降噪（每连接最多一行）：
//   - 读 EOF 仅当本连接**从未写过响应**（bytes_written==0）时按 Info 记录——
//     这正是「请求体传到一半对端关闭」的形态；回包后的空闲关闭只记 Debug。
//   - 其他读写错误（reset / broken pipe / 超时 / unexpected EOF）传过字节即 Info。
//   - 一个字节都没动过的连接不记录。
//
// 计数：http_conn_interrupt_total{phase,class}（metrics 未启用时 no-op）。
func WatchTransport(base network.Transporter) network.Transporter {
	if base == nil {
		return nil
	}
	return &watchTransport{base: base}
}

type watchTransport struct{ base network.Transporter }

func (t *watchTransport) Close() error { return t.base.Close() }

func (t *watchTransport) Shutdown(ctx context.Context) error { return t.base.Shutdown(ctx) }

func (t *watchTransport) ListenAndServe(onData network.OnData) error {
	return t.base.ListenAndServe(func(ctx context.Context, conn interface{}) error {
		if nc, ok := conn.(network.Conn); ok {
			return onData(ctx, &watchConn{Conn: nc})
		}
		return onData(ctx, conn)
	})
}

// watchConn 包装 network.Conn（netpoll / standard 的实现在内），
// 只覆盖消费数据的读写方法做计数与错误上报；其余方法经内嵌接口透传。
type watchConn struct {
	network.Conn
	readBytes  atomic.Int64
	writeBytes atomic.Int64
	once       sync.Once
}

func (c *watchConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.readBytes.Add(int64(n))
	}
	if err != nil {
		c.report("read", err)
	}
	return n, err
}

func (c *watchConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.writeBytes.Add(int64(n))
	}
	if err != nil {
		c.report("write", err)
	}
	return n, err
}

func (c *watchConn) ReadByte() (byte, error) {
	b, err := c.Conn.ReadByte()
	if err == nil {
		c.readBytes.Add(1)
	} else {
		c.report("read", err)
	}
	return b, err
}

func (c *watchConn) ReadBinary(n int) ([]byte, error) {
	p, err := c.Conn.ReadBinary(n)
	if len(p) > 0 {
		c.readBytes.Add(int64(len(p)))
	}
	if err != nil {
		c.report("read", err)
	}
	return p, err
}

func (c *watchConn) Skip(n int) error {
	if err := c.Conn.Skip(n); err != nil {
		c.report("read", err)
		return err
	}
	c.readBytes.Add(int64(n))
	return nil
}

func (c *watchConn) Peek(n int) ([]byte, error) {
	p, err := c.Conn.Peek(n)
	if err != nil {
		c.report("read", err)
	}
	return p, err
}

func (c *watchConn) WriteBinary(b []byte) (int, error) {
	n, err := c.Conn.WriteBinary(b)
	if n > 0 {
		c.writeBytes.Add(int64(n))
	}
	if err != nil {
		c.report("write", err)
	}
	return n, err
}

func (c *watchConn) Flush() error {
	if err := c.Conn.Flush(); err != nil {
		c.report("write", err)
		return err
	}
	return nil
}

func (c *watchConn) report(phase string, err error) {
	read, written := c.readBytes.Load(), c.writeBytes.Load()
	if read == 0 && written == 0 {
		return // 一个字节都没动过：空闲连接关闭/握手失败，不归「未完成请求」
	}
	class := classifyConnErr(err)
	// 读 EOF 且曾写过响应 ⇒ 请求之间/空闲关闭，按 Debug 降噪；其余按 Info。
	infoLevel := phase != "read" || class != "eof" || written == 0
	c.once.Do(func() {
		GetMetrics().ObserveConnInterrupt(phase, class)
		fields := []zap.Field{
			zap.String("phase", phase),
			zap.String("ip", remoteHost(c.Conn.RemoteAddr())),
			zap.Int64("bytes_read", read),
			zap.Int64("bytes_written", written),
			zap.String("err_class", class),
			zap.String("err", err.Error()),
		}
		if infoLevel {
			logger.Info("http conn interrupted", fields...)
		} else {
			logger.Debug("http conn interrupted", fields...)
		}
	})
}

// classifyConnErr 把连接错误收敛成低基数枚举（指标标签值域封闭）。
func classifyConnErr(err error) string {
	var ne net.Error
	switch {
	case errors.As(err, &ne) && ne.Timeout():
		return "timeout"
	case errors.Is(err, io.ErrUnexpectedEOF):
		return "unexpected_eof"
	case errors.Is(err, io.EOF):
		return "eof"
	case errors.Is(err, syscall.ECONNRESET):
		return "peer_reset"
	case errors.Is(err, syscall.EPIPE):
		return "peer_broken_pipe"
	case errors.Is(err, net.ErrClosed):
		return "local_closed"
	}
	return "other"
}

// remoteHost 取 RemoteAddr 的 host 部分（日志里不落端口）。
func remoteHost(a net.Addr) string {
	if a == nil {
		return ""
	}
	if host, _, err := net.SplitHostPort(a.String()); err == nil {
		return host
	}
	return a.String()
}
