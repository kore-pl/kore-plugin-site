package main

import "strings"

// nginxWAFV2IncludeDirective 是 ADR-0068 §3.2 的 WAF P1 固定 include 行（去掉缩进后的逐字形式）。
//
// 契约（每个 server 各恰好一次、位置在 listen/server_name/TLS 之后、root 与任何
// return/rewrite 之前）见 ADR-0068 §3.2，内核侧唯一实现是
// `pluginapi.ValidateNginxVHostV2Fragment` + 常量 `pluginapi.NginxWAFP1IncludeDirective`。
//
// 为什么本仓仍保留同值常量而不是直接 import：本仓钉的 pluginapi v0.3.0（以及当前
// 已发布的最高 tag v0.4.0）尚不包含 P1-K2 的导出常量——包含它的内核提交尚未发
// `pkg/pluginapi` tag（go.mod 属本卡写域之外，不能为它跨仓 replace）。字面量因此
// 在此保留一份，并由 TestWAFIncludeDirectiveMatchesKernelContract 逐字钉死；
// SDK 发版后应改为直接引用，删除本常量。
const nginxWAFV2IncludeDirective = "include /etc/nginx/conf.d/kore-waf-*.inc;"

// renderVHost 把站点状态整体重渲染成 vhost 片段。
//
// 生成的每个 server 块（含 force_https 的 80→443 跳转 server）都在固定位置带一行
// WAF P1 include；除此之外与旧渲染保持逐字节一致，保证老站点升级只多一行、可幂等重渲染。
func renderVHost(st siteState) []byte {
	var b strings.Builder
	b.WriteString("# kore-plugin-site managed vhost for " + st.Domain + "\n")
	b.WriteString("# 本片段由 site 插件生成；禁止抢占默认站点（红队 R6）。\n")
	if st.SSL != nil && st.SSL.ForceHTTPS {
		writeHTTPRedirectServer(&b, st)
	}
	b.WriteString("server {\n")
	// force_https 时 80 端口由独立的跳转 server 块接管，主块只监听 443。
	if st.SSL == nil || !st.SSL.ForceHTTPS {
		b.WriteString("    listen " + itoa(st.Port) + ";\n")
	}
	b.WriteString("    server_name " + st.Domain + ";\n")
	if st.SSL != nil {
		writeSSLBlock(&b, st.SSL)
	}
	// WAF P1 执行面：位置契约见 ADR-0068 §3.2——listen / server_name / TLS 之后、
	// root 之前，且必须早于本 server 内任何 return / rewrite（rewrite 模块按配置顺序
	// 执行，位置错了会让跳转 server 短路 WAF）。glob 零匹配时 nginx -t 仍通过。
	b.WriteString("    " + nginxWAFV2IncludeDirective + "\n")
	// 自定义伪静态受管块：紧跟固定 WAF include 之后、root 之前。
	// 位置契约与 WAF include 同向（ADR-0068 §3.2 第 2 条）：nginx 的 rewrite 模块按
	// 配置顺序执行，块内 return/rewrite 必须早于本 server 内其它 return/rewrite，
	// 同时必须晚于 WAF include，否则 WAF 会被自定义跳转短路。
	writeCustomRewriteBlock(&b, st.RewriteCustom)
	b.WriteString("    root " + st.Root + ";\n")
	if len(st.Index) > 0 {
		b.WriteString("    index " + strings.Join(st.Index, " ") + ";\n")
	}
	writeAuthBlock(&b, st)
	writeContentBlock(&b, st)
	// PHP 块**正交追加**在 content 块之后，不参与上面 content 的三路互斥：
	// WordPress 同时需要「location / 美化链接」与「location ~ \.php$ 交 FPM」，
	// 塞进互斥分支会把伪静态顶掉。nginx 里正则 location 优先于前缀 location，
	// 因此 PHP 站即使带伪静态，/index.php 也一定进 FPM。
	if st.PHP != nil {
		writePHPBlock(&b, st.PHP)
	}
	for _, rule := range st.Redirects {
		writeRedirectBlock(&b, rule)
	}
	b.WriteString("}\n")
	return []byte(b.String())
}

// writeSSLBlock 写出 TLS 监听（默认 443，可配置）、证书与 TLS1.2+ 套件；listen 也放在块内，
// 这样 unbindSSL 移除整块即彻底还原为纯 HTTP。
//
// 端口只来自 sslState.TLSPort（解析自 vhost 的 `listen <port> ssl;`）：create 覆盖、
// 各类 applyEdit 编辑与 v2 全量重渲染都会先 parse 再 render，因此自定义端口不会被
// 任何重渲染路径重置回 443。
func writeSSLBlock(b *strings.Builder, s *sslState) {
	b.WriteString("    " + beginMarker(blockKeySSL) + "\n")
	b.WriteString("    listen " + itoa(s.tlsPort()) + " ssl;\n")
	b.WriteString("    ssl_certificate \"" + s.CertPath + "\";\n")
	b.WriteString("    ssl_certificate_key \"" + s.KeyPath + "\";\n")
	b.WriteString("    ssl_protocols " + sslProtocols + ";\n")
	b.WriteString("    ssl_ciphers " + sslCiphers + ";\n")
	b.WriteString("    ssl_prefer_server_ciphers on;\n")
	b.WriteString("    ssl_session_cache shared:SSL:10m;\n")
	b.WriteString("    ssl_session_timeout 1d;\n")
	b.WriteString("    " + endMarker(blockKeySSL) + "\n")
}

// writeContentBlock 写出 location / 主处理：反代与伪静态互斥（两者都占用
// location /，同时存在会让 nginx -t 直接报 duplicate location）。
//
// 自定义伪静态自带前缀式 `location /`（或 `^~ /`）时，默认的 `location /`
// 也属同一槽位：此时不再生成默认块，由用户文本持有该槽位（set 已保证与模板互斥）。
func writeContentBlock(b *strings.Builder, st siteState) {
	switch {
	case st.Proxy != nil:
		writeProxyBlock(b, st.Proxy)
	case st.Rewrite != rewriteNone:
		writeRewriteBlock(b, st.Rewrite)
	case len(st.RewriteCustom) > 0 && hasCustomRootLocation(st.RewriteCustom):
		// 自定义块已提供 location /：不生成默认块，避免 duplicate location。
	default:
		b.WriteString("    location / {\n")
		b.WriteString("        try_files $uri $uri/ =404;\n")
		b.WriteString("    }\n")
	}
}

// writeCustomRewriteBlock 写出自定义伪静态的受管块（server 级）。
//
// 块体逐行照抄已校验的文本（保留用户缩进 + 统一 4 空格缩进），首尾用固定标记括起，
// 解析侧据此还原——与其它受管块同一套「vhost 是唯一事实来源」的机制。
// 空文本不写块：remove 之后重渲染必须逐字节回到原状（幂等）。
func writeCustomRewriteBlock(b *strings.Builder, lines []string) {
	if len(lines) == 0 {
		return
	}
	b.WriteString("    " + beginMarker(blockKeyRewriteCustom) + "\n")
	for _, line := range lines {
		b.WriteString("    " + line + "\n")
	}
	b.WriteString("    " + endMarker(blockKeyRewriteCustom) + "\n")
}

// writeProxyBlock 写入反向代理 location，ws=true 时补 WebSocket 升级头。
func writeProxyBlock(b *strings.Builder, p *proxyState) {
	b.WriteString("    " + beginMarker(blockKeyProxy) + "\n")
	if p.WS {
		b.WriteString("    # ws: 1\n")
	}
	b.WriteString("    location / {\n")
	b.WriteString("        proxy_pass " + p.Upstream + ";\n")
	b.WriteString("        proxy_set_header Host $host;\n")
	b.WriteString("        proxy_set_header X-Real-IP $remote_addr;\n")
	b.WriteString("        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n")
	b.WriteString("        proxy_set_header X-Forwarded-Proto $scheme;\n")
	if p.WS {
		b.WriteString("        proxy_http_version 1.1;\n")
		b.WriteString("        proxy_set_header Upgrade $http_upgrade;\n")
		b.WriteString("        proxy_set_header Connection \"upgrade\";\n")
	}
	b.WriteString("    }\n")
	b.WriteString("    " + endMarker(blockKeyProxy) + "\n")
}

// writeRewriteBlock 写入伪静态模板：块首注释记录模板名，getRewrite 据此解析。
func writeRewriteBlock(b *strings.Builder, template string) {
	b.WriteString("    " + beginMarker(blockKeyRewrite) + "\n")
	b.WriteString("    # template: " + template + "\n")
	for _, line := range rewriteTemplateBodies[template] {
		b.WriteString(line + "\n")
	}
	b.WriteString("    " + endMarker(blockKeyRewrite) + "\n")
}

// writePHPBlock 写出 PHP-FPM 处理块（location ~ \.php$）。
//
// 三条硬约束：
//  1. try_files $uri =404 —— 不存在的 .php 直接 404，绝不把路径拼给 FPM
//     （否则 /upload/x.jpg/evil.php 这类构造会变成任意脚本执行面）；
//  2. fastcgi_pass 只写 unix socket 绝对路径（phpState.Socket 已过字符集校验）；
//  3. 参数内联，不 include 宿主文件，片段保持自包含。
func writePHPBlock(b *strings.Builder, p *phpState) {
	b.WriteString("    " + beginMarker(blockKeyPHP) + "\n")
	if p.Version != "" {
		b.WriteString("    # version: " + p.Version + "\n")
	}
	b.WriteString("    location ~ \\.php$ {\n")
	b.WriteString("        try_files $uri =404;\n")
	b.WriteString("        fastcgi_pass unix:" + p.Socket + ";\n")
	b.WriteString("        fastcgi_index index.php;\n")
	for _, param := range fastcgiParams {
		b.WriteString("        fastcgi_param " + param + "\n")
	}
	b.WriteString("    }\n")
	b.WriteString("    " + endMarker(blockKeyPHP) + "\n")
}

// writeRedirectBlock 写出一条精确匹配重定向（location = 优先于前缀匹配）。
func writeRedirectBlock(b *strings.Builder, r redirectRule) {
	key := blockKeyRedirectPrefix + r.FromPath
	b.WriteString("    " + beginMarker(key) + "\n")
	b.WriteString("    location = " + r.FromPath + " {\n")
	b.WriteString("        return " + itoa(r.Code) + " " + r.ToURL + ";\n")
	b.WriteString("    }\n")
	b.WriteString("    " + endMarker(key) + "\n")
}

// writeHTTPRedirectServer 写出 80→TLS 跳转的独立 server 块（force_https 时）。
// 跳转目标必须落到实际 TLS 端口：默认 443 保持历史逐字形态（https://$host/...），
// 自定义端口（如 8443）必须带上 :port，否则浏览器会回到 443——端口配置与跳转脱节。
func writeHTTPRedirectServer(b *strings.Builder, st siteState) {
	b.WriteString(beginMarker(blockKeyHTTPRedirect) + "\n")
	b.WriteString("server {\n")
	b.WriteString("    listen " + itoa(st.Port) + ";\n")
	b.WriteString("    server_name " + st.Domain + ";\n")
	// 跳转 server 同样必须引入执行面，且 include 必须早于 return——
	// 否则 80→443 的 return 会先短路，WAF 对该 server 完全不执行（ADR-0068 §3.2 第 2 条）。
	b.WriteString("    " + nginxWAFV2IncludeDirective + "\n")
	target := "https://$host$request_uri"
	if st.SSL != nil && st.SSL.tlsPort() != defaultTLSPort {
		target = "https://$host:" + itoa(st.SSL.tlsPort()) + "$request_uri"
	}
	b.WriteString("    return 301 " + target + ";\n")
	b.WriteString("}\n")
	b.WriteString(endMarker(blockKeyHTTPRedirect) + "\n")
}

// beginMarker / endMarker 生成受管块的起止注释行。
func beginMarker(key string) string { return blockBeginPrefix + key + " >>>" }
func endMarker(key string) string   { return blockEndPrefix + key + " <<<" }
