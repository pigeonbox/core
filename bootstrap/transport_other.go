//go:build !((amd64 || arm64) && (linux || darwin))

package bootstrap

import (
	hertzconfig "github.com/cloudwego/hertz/pkg/common/config"
	"github.com/cloudwego/hertz/pkg/network"
	"github.com/cloudwego/hertz/pkg/network/standard"
)

// defaultTransport 在 netpoll 不可用的平台上与 hertz 默认一致：标准库。
func defaultTransport(o *hertzconfig.Options) network.Transporter {
	return standard.NewTransporter(o)
}
