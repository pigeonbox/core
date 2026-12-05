// ssrf_dial.go 拨号时刻 SSRF 复判（唯一的拨号守卫实现，core#250 收编）。
//
// 背景：出站客户端在保存期对目标 host 做一次解析+私网校验，但「校验时解析」
// 与「连接时解析」是两次独立 DNS 查询 ⇒ DNS rebinding/TOCTOU 窗口（TTL=0 的
// 域名第一次解析到公网过校验、拨号时解析到 127.0.0.1 / 169.254.169.254）。
//
// 本函数把判定压到**拨号时刻**：当场解析 → 逐 IP 过 BlockedIP（与保存期同一
// 判据、同一 allow_private_networks 开关）→ 直连已判定 IP（不再把 hostname
// 交给底层二次解析）。pkg/outbound（notify/oidc/federation/updatecheck）与
// storage/opendal 自建 HTTP 驱动（onedrive/hdfs/azblob/webdav）共用此实现，
// 不写第二份。
//
// 边界：HTTP_PROXY 等代理环境变量由克隆的 DefaultTransport 继承——经代理出站
// 时 DialContext 拨的是代理地址，目标主机复判由代理侧完成（本层只复判代理 IP）；
// 保存期校验与重定向逐跳复验不受影响。
package security

import (
	"context"
	"fmt"
	"net"
)

// SSRFDialContext 包装 net.Dialer 的 DialContext，加入拨号期 SSRF 复判。
//
// 某 IP 被拒不等于整体失败：继续试地址集里下一个可用 IP（A 记录含多地址、
// 混排公私网时公网仍可达）；全部不可用才回错（拒绝类错误统一前缀“出站拨号
// 被拒绝”，错误链携带 ErrEndpointURL 可供结构性判定）。
func SSRFDialContext(base *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if base == nil {
		base = &net.Dialer{}
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, err
		}
		var lastErr error
		for _, ipa := range ips {
			if err := BlockedIP(ipa.IP); err != nil {
				lastErr = fmt.Errorf("出站拨号被拒绝: %w", err)
				continue
			}
			c, err := base.DialContext(ctx, network, net.JoinHostPort(ipa.IP.String(), port))
			if err == nil {
				return c, nil
			}
			lastErr = err
		}
		if lastErr == nil {
			lastErr = fmt.Errorf("出站拨号被拒绝: 无可用安全地址 %q", addr)
		}
		return nil, lastErr
	}
}
