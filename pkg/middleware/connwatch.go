package middleware

import (
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/pigeonbox/core/pkg/logger"
	"go.uber.org/zap"
)

// WatchInterruptedConns 包装监听器，在**连接层**兜底记录「未完成请求」。
//
// 为什么在连接层（core#247）：hertz 在请求体读取阶段被对端掐断/重置时不会进入
// 中间件链 ⇒ AccessLog 零记录，排障会误判「请求根本没到后端」。连接层能看到读/写
// 错误与已传字节数，至少在中断时落一行；能进中间件的请求仍由 AccessLog 记录
// （两者用 message 区分："http conn interrupted" vs "http request"）。
//
// 降噪口径（每连接最多一行）：
//   - 读方向 EOF：仅当本连接**从未写过响应**（bytes_written==0）时按 Info 记录——
//     这正是「请求体传到一半对端关闭」的形态（未回包）；keep-alive 空闲关闭或
//     请求之间关闭（早已回过包）只记 Debug。
//   - 其他读写错误（reset / broken pipe / 超时 / unexpected EOF）：传过字节即 Info。
//   - 一个字节都没动过的连接（握手失败 / 空闲复位）不记录。
//
// 计数器：http_conn_interrupt_total{phase,class}（metrics 未启用时静默跳过）。
func WatchInterruptedConns(ln net.Listener) net.Listener {
	if ln == nil {
		return nil
	}
	return &watchListener{Listener: ln}
}

type watchListener struct{ net.Listener }

func (l *watchListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &watchedConn{Conn: c}, nil
}

// watchedConn 统计本连接的读写字节数，并在中断时（每连接一次）落日志 + 计数。
type watchedConn struct {
	net.Conn
	readBytes  atomic.Int64
	writeBytes atomic.Int64
	once       sync.Once
}

func (c *watchedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.readBytes.Add(int64(n))
	}
	if err != nil {
		c.report("read", err)
	}
	return n, err
}

func (c *watchedConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.writeBytes.Add(int64(n))
	}
	if err != nil {
		c.report("write", err)
	}
	return n, err
}

func (c *watchedConn) report(phase string, err error) {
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
			zap.String("ip", remoteHost(c.RemoteAddr())),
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
