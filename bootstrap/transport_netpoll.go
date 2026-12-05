//go:build (amd64 || arm64) && (linux || darwin)

package bootstrap

import (
	"os"
	"strconv"

	hertzconfig "github.com/cloudwego/hertz/pkg/common/config"
	"github.com/cloudwego/hertz/pkg/network"
	"github.com/cloudwego/hertz/pkg/network/netpoll"
	"github.com/cloudwego/hertz/pkg/network/standard"
)

// defaultTransport 与 hertz 的默认选择一致（见 hertz pkg/route/netpoll.go）：
// netpoll 可用且未被 HERTZ_NO_NETPOLL 关闭 ⇒ netpoll；否则标准库。
func defaultTransport(o *hertzconfig.Options) network.Transporter {
	if v, _ := strconv.ParseBool(os.Getenv("HERTZ_NO_NETPOLL")); !v {
		return netpoll.NewTransporter(o)
	}
	return standard.NewTransporter(o)
}
