package main

import (
	"strconv"
	"strings"
)

// parseSiteState 从已落盘 vhost 解析出可编辑状态。容错优先：v1 生成的
// 纯文本 vhost（无任何标记块）解析为「无 SSL/伪静态/反代/重定向」。
func parseSiteState(domain, content string) siteState {
	st := siteState{
		Domain:  domain,
		Root:    mustDefaultSiteRoot(domain),
		Port:    defaultPort,
		Index:   defaultIndexFiles(),
		Rewrite: rewriteNone,
	}
	if root := parseRootDirective(content); root != "" {
		st.Root = root
	}
	if idx := parseIndexDirective(content); len(idx) > 0 {
		st.Index = idx
	}
	if port := parseListenPort(content); port > 0 {
		st.Port = port
	}
	blocks := scanBlocks(content)
	st.SSL = parseSSLState(blocks)
	st.Rewrite = parseRewriteTemplate(blocks)
	st.RewriteCustom = parseCustomRewriteBlock(blocks)
	st.Proxy = parseProxyState(blocks)
	st.Redirects = parseRedirectRules(blocks)
	st.Auth = parseAuthState(content)
	st.PHP = parsePHPState(blocks)
	return st
}

// parsePHPState 从 php 块还原 FPM socket 与版本：socket 取自 fastcgi_pass 是唯一事实来源，
// 版本优先取 "# version: X.Y" 注释，其次从 socket 文件名解析，都拿不到就留空。
func parsePHPState(blocks []blockEntry) *phpState {
	body, ok := findBlock(blocks, blockKeyPHP)
	if !ok {
		return nil
	}
	pass := directiveValue(body, "fastcgi_pass")
	if !strings.HasPrefix(pass, "unix:") {
		return nil
	}
	socket := strings.TrimPrefix(pass, "unix:")
	if socket == "" {
		return nil
	}
	version := ""
	for _, line := range body {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "# version:") {
			continue
		}
		value := strings.TrimSpace(strings.TrimPrefix(trimmed, "# version:"))
		if phpVersionRE.MatchString(value) {
			version = value
		}
	}
	if version == "" {
		version = phpVersionFromSocket(socket)
	}
	return &phpState{Version: version, Socket: socket}
}

// parseSSLState 从 ssl 块还原证书路径与 TLS 监听端口；force_https 看是否存在 80 跳转服务块。
func parseSSLState(blocks []blockEntry) *sslState {
	body, ok := findBlock(blocks, blockKeySSL)
	if !ok {
		return nil
	}
	cert := directiveValue(body, "ssl_certificate")
	key := directiveValue(body, "ssl_certificate_key")
	if cert == "" || key == "" {
		return nil
	}
	port := parseSSLListenPort(body)
	if port == 0 {
		// 0.10.1 及更早的 vhost 固定 443，块内一定有 listen 443；走到这里说明是被
		// 手工改过的片段。按默认 443 渲染（向后兼容），不猜端口、不丢 SSL 块。
		port = defaultTLSPort
	}
	return &sslState{CertPath: cert, KeyPath: key, ForceHTTPS: hasBlock(blocks, blockKeyHTTPRedirect), TLSPort: port}
}

// parseSSLListenPort 从 ssl 块内取 `listen <port> ssl[ ...];` 的端口；找不到或非法返回 0。
// 只认带 ssl 选项的 listen：明文 listen 属于站点 HTTP 端口（parseListenPort 负责）。
func parseSSLListenPort(body []string) int {
	for _, line := range body {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "listen ") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 2 {
			continue
		}
		ssl := false
		for _, field := range fields[1:] {
			if strings.TrimSuffix(field, ";") == "ssl" {
				ssl = true
				break
			}
		}
		if !ssl {
			continue
		}
		port, err := strconv.Atoi(strings.TrimSuffix(fields[1], ";"))
		if err == nil && port >= 1 && port <= 65535 {
			return port
		}
	}
	return 0
}

// parseRewriteTemplate 从 rewrite 块的 "# template: <name>" 注释还原模板名。
func parseRewriteTemplate(blocks []blockEntry) string {
	body, ok := findBlock(blocks, blockKeyRewrite)
	if !ok {
		return rewriteNone
	}
	for _, line := range body {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "# template:") {
			continue
		}
		name := strings.TrimSpace(strings.TrimPrefix(trimmed, "# template:"))
		if isRewriteTemplate(name) {
			return name
		}
	}
	return rewriteNone
}

// parseProxyState 从 proxy 块还原上游地址与 WebSocket 开关。
func parseProxyState(blocks []blockEntry) *proxyState {
	body, ok := findBlock(blocks, blockKeyProxy)
	if !ok {
		return nil
	}
	upstream := directiveValue(body, "proxy_pass")
	if upstream == "" {
		return nil
	}
	ws := false
	for _, line := range body {
		if strings.TrimSpace(line) == "# ws: 1" {
			ws = true
			break
		}
	}
	return &proxyState{Upstream: upstream, WS: ws}
}

// parseRedirectRules 按文件顺序还原所有 redirect:<from_path> 块。
func parseRedirectRules(blocks []blockEntry) []redirectRule {
	var rules []redirectRule
	for _, b := range blocks {
		if !strings.HasPrefix(b.key, blockKeyRedirectPrefix) {
			continue
		}
		fromPath := strings.TrimPrefix(b.key, blockKeyRedirectPrefix)
		value := directiveValue(b.body, "return")
		fields := strings.Fields(value)
		if len(fields) != 2 {
			continue
		}
		code, err := strconv.Atoi(fields[0])
		if err != nil {
			continue
		}
		rules = append(rules, redirectRule{FromPath: fromPath, ToURL: fields[1], Code: code})
	}
	return rules
}

// parseListenPort 取第一条"非 ssl"的 listen 指令端口（TLS 端口可配置，由 parseSSLListenPort 处理）。
func parseListenPort(content string) int {
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "listen ") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 2 || strings.Contains(fields[1], "ssl") {
			continue
		}
		value := strings.TrimSuffix(fields[1], ";")
		port, err := strconv.Atoi(value)
		if err == nil && port > 0 && port <= 65535 {
			return port
		}
	}
	return 0
}

// parseIndexDirective 取 server 级 index 指令的文件名列表。
func parseIndexDirective(content string) []string {
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "index ") {
			continue
		}
		var files []string
		for _, field := range strings.Fields(trimmed) {
			name := strings.TrimSuffix(field, ";")
			if name != "" && name != "index" {
				files = append(files, name)
			}
		}
		if len(files) > 0 {
			return files
		}
	}
	return nil
}

// defaultIndexFiles 是未设置 index 时的标准默认文档列表。
func defaultIndexFiles() []string {
	return []string{"index.html", "index.htm", "index.php"}
}

// parseCustomRewriteBlock 从受管块还原自定义伪静态文本（行级、去渲染缩进）。
//
// 渲染侧统一加 4 空格缩进（writeCustomRewriteBlock），这里原样剥掉；其余缩进属于
// 用户文本本身，必须保留——否则 get 回读与 set 输入不一致，重渲染不再幂等。
// 空块（只有空白行）返回 nil，与「未启用」等价。
func parseCustomRewriteBlock(blocks []blockEntry) []string {
	body, ok := findBlock(blocks, blockKeyRewriteCustom)
	if !ok {
		return nil
	}
	lines := make([]string, 0, len(body))
	for _, line := range body {
		lines = append(lines, strings.TrimRight(strings.TrimPrefix(line, "    "), " \t"))
	}
	for len(lines) > 0 && strings.TrimSpace(lines[0]) == "" {
		lines = lines[1:]
	}
	for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) == 0 {
		return nil
	}
	return lines
}
