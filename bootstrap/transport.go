package bootstrap

import (
	hertzconfig "github.com/cloudwego/hertz/pkg/common/config"
	"github.com/cloudwego/hertz/pkg/network"
	"github.com/pigeonbox/core/pkg/middleware"
)

// bootstrapWatchTransport 返回带连接观测的默认 transporter（core#247）。
//
// 必须与 hertz 的默认选择保持一致（netpoll 可用时用 netpoll；HERTZ_NO_NETPOLL=true
// 时退回标准库），具体平台差异见 transport_netpoll.go 的 build tag。
func bootstrapWatchTransport(o *hertzconfig.Options) network.Transporter {
	return middleware.WatchTransport(defaultTransport(o))
}
