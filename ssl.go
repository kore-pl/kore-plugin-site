package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"

	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// TLS 协议与套件固定写死（Mozilla intermediate 基线）：不接受调用方自定义
// 原始 nginx 片段，这是 v1 的安全边界。
const (
	sslProtocols = "TLSv1.2 TLSv1.3"
	sslCiphers   = "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:" +
		"ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384"
)

// sslBindParams 是 site.bindSSL 入参；force_https 省略时默认 true（强制跳转）。
type sslBindParams struct {
	Domain     string `json:"domain"`
	CertPath   string `json:"cert_path"`
	KeyPath    string `json:"key_path"`
	ForceHTTPS *bool  `json:"force_https,omitempty"`
	// TLSPort 是 `listen <port> ssl;` 的端口，默认 443（0.10.1 行为，向后兼容）。
	// 省略时：已绑定 SSL 的站点保持原端口（编辑不重置），未绑定的站点用 443。
	// 显式传 0/负数/超界按非法端口拒绝，不静默回退——避免「以为改了、其实还是 443」。
	TLSPort *int `json:"tls_port,omitempty"`
}

// sslBindResult 是 site.bindSSL 结果。
type sslBindResult struct {
	applyResult
	SSLBound   bool   `json:"ssl_bound"`
	ForceHTTPS bool   `json:"force_https"`
	CertPath   string `json:"cert_path"`
	KeyPath    string `json:"key_path"`
	// TLSPort 是本次实际落盘的 TLS 监听端口（不是入参回显：省略时可能是保留值/默认值）。
	TLSPort int `json:"tls_port"`
}

// sslUnbindResult 是 site.unbindSSL 结果。
type sslUnbindResult struct {
	applyResult
	SSLBound bool `json:"ssl_bound"`
}

// bindSSLHandler 绑定证书：写入 TLS 监听（默认 443，可按 tls_port 自定义）+ 证书 + TLS 套件，
// 默认带 80→443 跳转。
func bindSSLHandler(svc *siteService, raw json.RawMessage) (any, *pluginapi.Error) {
	p, perr := decodeParams[sslBindParams](raw)
	if perr != nil {
		return nil, perr
	}
	if perr := validateDomain(p.Domain); perr != nil {
		return nil, perr
	}
	if perr := validateCertFile("cert_path", p.CertPath); perr != nil {
		return nil, perr
	}
	if perr := validateCertFile("key_path", p.KeyPath); perr != nil {
		return nil, perr
	}
	forceHTTPS := true
	if p.ForceHTTPS != nil {
		forceHTTPS = *p.ForceHTTPS
	}
	tlsPort := defaultTLSPort
	res, _, perr := svc.applyEdit(p.Domain, func(st *siteState) *pluginapi.Error {
		port, perr := resolveTLSPort(p.TLSPort, st)
		if perr != nil {
			return perr
		}
		tlsPort = port
		st.SSL = &sslState{CertPath: p.CertPath, KeyPath: p.KeyPath, ForceHTTPS: forceHTTPS, TLSPort: port}
		return nil
	}, withTLSPermissionHint())
	if perr != nil {
		return nil, perr
	}
	return sslBindResult{
		applyResult: res,
		SSLBound:    true,
		ForceHTTPS:  forceHTTPS,
		CertPath:    p.CertPath,
		KeyPath:     p.KeyPath,
		TLSPort:     tlsPort,
	}, nil
}

// resolveTLSPort 解析并校验 TLS 监听端口：
//   - 显式传入：必须 1..65535，且不得与站点 HTTP 监听端口相同（同一地址:端口不能既明文又 ssl）；
//   - 未传入：已绑定 SSL 的站点保持原端口（编辑不重置），否则默认 443（向后兼容）。
func resolveTLSPort(requested *int, st *siteState) (int, *pluginapi.Error) {
	port := defaultTLSPort
	if st.SSL != nil {
		port = st.SSL.tlsPort()
	}
	if requested != nil {
		if perr := validateTLSPort(*requested); perr != nil {
			return 0, perr
		}
		port = *requested
	}
	if port == st.Port {
		return 0, tlsPortConflictErr(port, st.Port)
	}
	return port, nil
}

// validateTLSPort 校验端口范围；错误文案给出合法区间与可用的自定义端口示例。
func validateTLSPort(port int) *pluginapi.Error {
	if port < 1 || port > 65535 {
		return invalidParam("tls_port 必须在 1..65535（当前 " + strconv.Itoa(port) +
			"）：443 是默认 HTTPS 端口，自定义 HTTPS 常用 8443")
	}
	return nil
}

// tlsPortConflictErr 把「TLS 端口与站点 HTTP 端口相同」翻译成可操作错误：
// 同一地址:端口不能同时以明文和 ssl 监听，nginx 会直接拒绝该配置。
func tlsPortConflictErr(port, httpPort int) *pluginapi.Error {
	alternative := "8443"
	if httpPort == 8443 {
		alternative = "9443"
	}
	return invalidParam("tls_port 不能与站点 HTTP 监听端口相同（当前都是 " + strconv.Itoa(port) +
		"）：同一地址:端口不能同时以明文和 ssl 监听。请把 tls_port 改为其他端口（例如 " + alternative +
		"），或先调整站点 port 后再绑定证书。")
}

// withTLSPermissionHint 是 bindSSL 专用的 applyEdit 选项：只在 nginx 校验/重载因
// 权限被拒、且当前 TLS 端口是特权端口（<1024）时接管错误，把「端口」这一层因果说清楚。
// 其余失败（写通道需要 root、语法错误）保持原错误码与文案，不做错误归因。
func withTLSPermissionHint() applyOption {
	return func(out commandOutcome, st siteState) *pluginapi.Error {
		if st.SSL == nil {
			return nil
		}
		port := st.SSL.tlsPort()
		if port >= 1024 || !out.needRoot() {
			return nil
		}
		detail := describeCommand(out)
		if detail == "" {
			detail = "权限被拒，无更多输出"
		}
		return needRootErr(
			"nginx 绑定 TLS 端口失败（TLS 端口 "+strconv.Itoa(port)+" 是特权端口：<1024 需要 root 或 CAP_NET_BIND_SERVICE）："+detail,
			"TLS 端口 "+strconv.Itoa(port)+" 属于特权端口（<1024）：nginx master 需以 root 或持有 "+
				"CAP_NET_BIND_SERVICE 运行；请以 root 启动 Kore（sudo systemctl restart kore）后重试，"+
				"或把 tls_port 改为 ≥1024 的端口（例如 8443）。",
		)
	}
}

// unbindSSLHandler 移除整个 ssl 块（含 TLS 监听与跳转），站点回到纯 HTTP。
func unbindSSLHandler(svc *siteService, raw json.RawMessage) (any, *pluginapi.Error) {
	p, perr := decodeParams[siteDomainParams](raw)
	if perr != nil {
		return nil, perr
	}
	if perr := validateDomain(p.Domain); perr != nil {
		return nil, perr
	}
	res, _, perr := svc.applyEdit(p.Domain, func(st *siteState) *pluginapi.Error {
		st.SSL = nil
		return nil
	})
	if perr != nil {
		return nil, perr
	}
	return sslUnbindResult{applyResult: res, SSLBound: false}, nil
}

// validateCertFile 校验证书/私钥路径：绝对、规范化、字符集安全且真实存在。
// 路径会原样进入 nginx 配置，这是防配置注入的硬闸。
func validateCertFile(field, path string) *pluginapi.Error {
	if path == "" {
		return invalidParam("缺少必填字段 " + field)
	}
	if !filepath.IsAbs(path) || path != filepath.Clean(path) {
		return invalidParam(field + " 必须是规范化的绝对路径")
	}
	if !rootPathRE.MatchString(path) {
		return invalidParam(field + " 仅允许字母数字与 ._/@+-，禁止空白、分号、花括号与换行")
	}
	st, err := os.Stat(path)
	if err != nil {
		return invalidParam(field + " 不可读: " + err.Error())
	}
	if !st.Mode().IsRegular() {
		return invalidParam(field + " 不是普通文件: " + path)
	}
	return nil
}
