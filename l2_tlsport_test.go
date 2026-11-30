package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// 本文件是 TLS 监听端口（tls_port）的行为证据：
//
//  1. 默认 443（向后兼容）：不传 tls_port 时渲染与 0.10.1 逐字一致；
//  2. 自定义端口：bindSSL tls_port=8443 渲染 `listen 8443 ssl`；
//  3. 重渲染不覆盖：create / 各类 applyEdit / list 触发的 v2 全量重渲染都保留端口；
//  4. 校验：范围、与 HTTP 端口冲突、特权端口权限错误都可操作；
//  5. 渲染片段仍满足 nginx.vhost.v2 的等价判据（v1 + 每 server 一条固定 include）。

// bindSSLWith 绑定证书并把额外参数并入请求，返回结果载荷。
func bindSSLWith(t *testing.T, domain, cert, key string, extra map[string]any) sslBindResult {
	t.Helper()
	params := map[string]any{"domain": domain, "cert_path": cert, "key_path": key}
	for k, v := range extra {
		params[k] = v
	}
	return decodeResult[sslBindResult](t, callOK(t, "site.bindSSL", params))
}

// TestBindSSLDefaultTLSPortIs443 断言默认值仍是 443（0.10.1 向后兼容）。
func TestBindSSLDefaultTLSPortIs443(t *testing.T) {
	dir := useTempConfDir(t)
	domain := "defaultport.example.com"
	path, _ := createTestSite(t, dir, domain)
	cert := fakeCertFile(t, dir, "default.crt")
	key := fakeCertFile(t, dir, "default.key")

	result := bindSSLWith(t, domain, cert, key, nil)
	if result.TLSPort != defaultTLSPort {
		t.Fatalf("默认 TLS 端口应为 443，实际 %d", result.TLSPort)
	}
	content := readVHost(t, path)
	mustContain(t, content, "listen 443 ssl;")
	if got := strings.Count(content, "listen 443 ssl;"); got != 1 {
		t.Fatalf("listen 443 ssl 应恰好出现 1 次，实际 %d:\n%s", got, content)
	}
	mustNotContain(t, content, "listen 8443 ssl;")

	summary := decodeResult[siteGetResult](t, callOK(t, "site.get", map[string]any{"domain": domain}))
	if summary.SSL.TLSPort != 443 {
		t.Fatalf("site.get 应回读 tls_port=443，实际 %d: %+v", summary.SSL.TLSPort, summary.SSL)
	}
}

// TestBindSSLRendersCustomTLSPort8443 断言自定义端口真实进入渲染，且 HTTP 端口不被改写。
func TestBindSSLRendersCustomTLSPort8443(t *testing.T) {
	dir := useTempConfDir(t)
	domain := "customport.example.com"
	path, _ := createTestSite(t, dir, domain)
	cert := fakeCertFile(t, dir, "custom.crt")
	key := fakeCertFile(t, dir, "custom.key")

	result := bindSSLWith(t, domain, cert, key, map[string]any{"tls_port": 8443, "force_https": false})
	if result.TLSPort != 8443 || !result.SSLBound || !result.Applied {
		t.Fatalf("tls_port=8443 结果不对: %+v", result)
	}
	content := readVHost(t, path)
	mustContain(t, content, "listen 80;", "listen 8443 ssl;")
	mustNotContain(t, content, "listen 443 ssl;", "listen 8443;")
	// 解析回读：站点 HTTP 端口仍是 80，TLS 端口是 8443。
	summary := decodeResult[siteGetResult](t, callOK(t, "site.get", map[string]any{"domain": domain}))
	if summary.Port != 80 {
		t.Fatalf("站点 HTTP 端口应保持 80，实际 %d", summary.Port)
	}
	if summary.SSL.TLSPort != 8443 {
		t.Fatalf("site.get 应回读 tls_port=8443，实际 %d: %+v", summary.SSL.TLSPort, summary.SSL)
	}
}

// TestBindSSLOmittedTLSPortKeepsExisting 断言再次绑定时省略 tls_port 不会把 8443 重置回 443。
func TestBindSSLOmittedTLSPortKeepsExisting(t *testing.T) {
	dir := useTempConfDir(t)
	domain := "keep.example.com"
	path, _ := createTestSite(t, dir, domain)
	cert := fakeCertFile(t, dir, "keep.crt")
	key := fakeCertFile(t, dir, "keep.key")

	bindSSLWith(t, domain, cert, key, map[string]any{"tls_port": 8443, "force_https": false})
	// 第二次只换 force_https，省略 tls_port：端口必须保留。
	result := bindSSLWith(t, domain, cert, key, map[string]any{"force_https": true})
	if result.TLSPort != 8443 {
		t.Fatalf("省略 tls_port 时应保留既有 8443，实际 %d", result.TLSPort)
	}
	content := readVHost(t, path)
	mustContain(t, content, "listen 8443 ssl;")
	mustNotContain(t, content, "listen 443 ssl;")
}

// TestForceHTTPSRedirectTargetsCustomTLSPort 断言 80→TLS 跳转落到实际端口：
// 默认 443 保持历史逐字目标（无 :port），自定义端口必须带 :port，否则跳转到 443。
func TestForceHTTPSRedirectTargetsCustomTLSPort(t *testing.T) {
	dir := useTempConfDir(t)
	cert := fakeCertFile(t, dir, "redirect.crt")
	key := fakeCertFile(t, dir, "redirect.key")

	defaultDomain := "redirect443.example.com"
	defaultPath, _ := createTestSite(t, dir, defaultDomain)
	bindSSLWith(t, defaultDomain, cert, key, nil)
	mustContain(t, readVHost(t, defaultPath), "return 301 https://$host$request_uri;")

	customDomain := "redirect8443.example.com"
	customPath, _ := createTestSite(t, dir, customDomain)
	bindSSLWith(t, customDomain, cert, key, map[string]any{"tls_port": 8443})
	mustContain(t, readVHost(t, customPath),
		"listen 8443 ssl;",
		"return 301 https://$host:8443$request_uri;")
	mustNotContain(t, readVHost(t, customPath), "return 301 https://$host$request_uri;")
}

// TestTLSPortSurvivesAllRerenderPaths 覆盖 create / edit / list 三条重渲染路径。
func TestTLSPortSurvivesAllRerenderPaths(t *testing.T) {
	dir := useTempConfDir(t)
	domain := "rerender.example.com"
	path, _ := createTestSite(t, dir, domain)
	cert := fakeCertFile(t, dir, "rerender.crt")
	key := fakeCertFile(t, dir, "rerender.key")
	bindSSLWith(t, domain, cert, key, map[string]any{"tls_port": 8443, "force_https": false})

	assertPort := func(stage string) {
		t.Helper()
		content := readVHost(t, path)
		mustContain(t, content, "listen 8443 ssl;")
		mustNotContain(t, content, "listen 443 ssl;")
		st := parseSiteState(domain, content)
		if st.SSL == nil || st.SSL.tlsPort() != 8443 {
			t.Fatalf("%s 后解析出的 TLS 端口不是 8443: %+v", stage, st.SSL)
		}
		if again := string(renderVHost(st)); again != content {
			t.Fatalf("%s 后 render(parse(vhost)) 不幂等（端口可能被覆盖）:\n--- before ---\n%s\n--- after ---\n%s",
				stage, content, again)
		}
	}

	// 1) applyEdit：setIndex 走 read → parse → mutate → render。
	callOK(t, "site.setIndex", map[string]any{"domain": domain, "files": []string{"app.html"}})
	assertPort("site.setIndex")

	// 2) create 覆盖已托管站点：解析旧 vhost 后整体重渲染。
	callOK(t, "site.create", map[string]any{"domain": domain})
	assertPort("site.create")

	// 3) list：newSiteService → newVHostStore → 全量 v2 重渲染。
	callOK(t, "site.list", map[string]any{})
	assertPort("site.list")
}

// TestV2UpgradePreservesCustomTLSPort 断言旧形态 vhost 被 list 触发升级重渲染后端口不丢。
func TestV2UpgradePreservesCustomTLSPort(t *testing.T) {
	dir := useTempConfDir(t)
	domain := "upgradeport.example.com"
	// 用当前渲染器生成同构内容，再剥掉固定 include 行，得到合法的 v1 形态 vhost。
	v2 := string(renderVHost(siteState{
		Domain: domain, Root: "/var/www/" + domain, Port: 80,
		Index: []string{"index.html"},
		SSL:   &sslState{CertPath: "/etc/ssl/upgrade.crt", KeyPath: "/etc/ssl/upgrade.key", ForceHTTPS: false, TLSPort: 8443},
	}))
	v1 := strings.ReplaceAll(v2, wafIncludeLine+"\n", "")
	if strings.Contains(v1, nginxWAFV2IncludeDirective) {
		t.Fatalf("测试夹具仍是 v2 形态（include 未剥净）:\n%s", v1)
	}
	if err := os.WriteFile(filepath.Join(dir, vhostFileName(domain)), []byte(v1), 0o600); err != nil {
		t.Fatalf("写 v1 vhost 失败: %v", err)
	}
	seedManifest(t, dir, map[string]string{domain: vhostPath(domain)})

	callOK(t, "site.list", map[string]any{})

	content := readVHost(t, vhostPath(domain))
	if !strings.Contains(content, nginxWAFV2IncludeDirective) {
		t.Fatalf("list 未把 v1 vhost 重渲染为 v2:\n%s", content)
	}
	mustContain(t, content, "listen 8443 ssl;")
	mustNotContain(t, content, "listen 443 ssl;")
	summary := decodeResult[siteGetResult](t, callOK(t, "site.get", map[string]any{"domain": domain}))
	if summary.SSL.TLSPort != 8443 {
		t.Fatalf("升级重渲染后 site.get 的 tls_port 应为 8443，实际 %d", summary.SSL.TLSPort)
	}
}

// TestBindingRejectsInvalidTLSPort 覆盖端口范围校验（含 0 与负数，不静默回退）。
func TestBindingRejectsInvalidTLSPort(t *testing.T) {
	dir := useTempConfDir(t)
	domain := "badport.example.com"
	path, _ := createTestSite(t, dir, domain)
	before := readVHost(t, path)
	cert := fakeCertFile(t, dir, "bad.crt")
	key := fakeCertFile(t, dir, "bad.key")

	for _, port := range []int{0, -1, -443, 65536, 70000} {
		t.Run("port_"+strconv.Itoa(port), func(t *testing.T) {
			callFail(t, "site.bindSSL", map[string]any{
				"domain": domain, "cert_path": cert, "key_path": key, "tls_port": port,
			}, "E_INVALID", "tls_port 必须在 1..65535")
		})
	}
	if after := readVHost(t, path); after != before {
		t.Fatalf("非法端口被拒后 vhost 不应变化:\n--- before ---\n%s\n--- after ---\n%s", before, after)
	}
}

// TestBindingRejectsTLSPortConflictingWithHTTP 覆盖「TLS 端口 == 站点 HTTP 端口」冲突。
func TestBindingRejectsTLSPortConflictingWithHTTP(t *testing.T) {
	dir := useTempConfDir(t)
	domain := "conflict.example.com"
	root := filepath.Join(dir, "www-conflict")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	callOK(t, "site.create", map[string]any{"domain": domain, "root": root, "port": 8443})
	path := filepath.Join(dir, "kore-site-"+domain+".conf")
	before := readVHost(t, path)
	cert := fakeCertFile(t, dir, "conflict.crt")
	key := fakeCertFile(t, dir, "conflict.key")

	callFail(t, "site.bindSSL", map[string]any{
		"domain": domain, "cert_path": cert, "key_path": key, "tls_port": 8443, "force_https": false,
	}, "E_INVALID", "不能与站点 HTTP 监听端口相同")

	if after := readVHost(t, path); after != before {
		t.Fatalf("端口冲突被拒后 vhost 不应变化:\n--- before ---\n%s\n--- after ---\n%s", before, after)
	}
	summary := decodeResult[siteGetResult](t, callOK(t, "site.get", map[string]any{"domain": domain}))
	if summary.SSL.Bound {
		t.Fatalf("冲突请求不应绑定 SSL: %+v", summary.SSL)
	}
}

// TestCustomTLSPortPassesV2Policy 断言自定义端口渲染仍是合法的 nginx.vhost.v2 内容。
//
// 本仓钉住的 pluginapi v0.3.0 尚未导出 ValidateNginxVHostV2Fragment（P1-K2 未发 SDK tag），
// 因此按 roots_test 的同口径：先断言「每 server 恰好一条固定 include」，剥掉后走 v1 校验
// （v1 是其余全部规则的唯一真源），等价覆盖 v2 的两半。
func TestCustomTLSPortPassesV2Policy(t *testing.T) {
	dir := useTempConfDir(t)
	domain := "v2port.example.com"
	path, _ := createTestSite(t, dir, domain)
	cert := fakeCertFile(t, dir, "v2.crt")
	key := fakeCertFile(t, dir, "v2.key")
	bindSSLWith(t, domain, cert, key, map[string]any{"tls_port": 8443, "force_https": true})

	content := readVHost(t, path)
	mustContain(t, content, "listen 8443 ssl;")
	servers := strings.Count(content, "server {")
	includes := strings.Count(content, nginxWAFV2IncludeDirective)
	if servers == 0 || servers != includes {
		t.Fatalf("v2 契约要求每个 server 恰好一条固定 include：server=%d include=%d\n%s", servers, includes, content)
	}
	stripped := strings.ReplaceAll(content, wafIncludeLine+"\n", "")
	// 测试布局的站点根与证书都在临时目录：在默认策略上追加本用例的前缀，
	// 其余判据（指令面、站点根白名单语义、include 契约）保持内核默认。
	policy := pluginapi.DefaultNginxPolicy()
	policy.SiteRootPrefixes = append(policy.SiteRootPrefixes, dir+string(filepath.Separator))
	policy.CertPrefixes = []string{dir + string(filepath.Separator)}
	if err := pluginapi.ValidateNginxVHostFragment([]byte(stripped), policy); err != nil {
		t.Fatalf("自定义 TLS 端口渲染片段未通过 v2 策略（v1 部分）: %v\n%s", err, stripped)
	}
}

// TestPrivilegedTLSPortPermissionErrorIsActionable 覆盖「权限」文案：
// 特权端口（<1024）绑定被拒时错误必须点名端口与可执行下一步。
func TestPrivilegedTLSPortPermissionErrorIsActionable(t *testing.T) {
	dir := useTempConfDir(t)
	domain := "priv.example.com"
	path, _ := createTestSite(t, dir, domain)
	before := readVHost(t, path)
	cert := fakeCertFile(t, dir, "priv.crt")
	key := fakeCertFile(t, dir, "priv.key")

	t.Setenv(nginxTestCmdEnv, `sh -c 'echo "nginx: [emerg] bind() to 0.0.0.0:443 failed (13: Permission denied)" >&2; exit 1'`)
	response := invoke(t, "site.bindSSL", "r-priv", mustJSON(t, map[string]any{
		"domain": domain, "cert_path": cert, "key_path": key,
	}))
	if response.Error == nil {
		t.Fatalf("特权端口权限被拒应失败，实际 result=%s", response.Result)
	}
	if response.Error.Code != pluginapi.E_NEED_ROOT {
		t.Fatalf("错误码=%s，期望 E_NEED_ROOT（message=%s）", response.Error.Code, response.Error.Message)
	}
	if !strings.Contains(response.Error.Message, "特权端口") || !strings.Contains(response.Error.Message, "443") {
		t.Fatalf("错误消息未点名特权端口: %q", response.Error.Message)
	}
	var detail struct {
		Hint string `json:"hint"`
	}
	if err := json.Unmarshal(response.Error.Detail, &detail); err != nil {
		t.Fatalf("解析 detail 失败: %v", err)
	}
	if !strings.Contains(detail.Hint, "CAP_NET_BIND_SERVICE") || !strings.Contains(detail.Hint, "8443") {
		t.Fatalf("hint 未给出可执行下一步: %q", detail.Hint)
	}
	if after := readVHost(t, path); after != before {
		t.Fatalf("权限失败后 vhost 应回滚到绑定前:\n--- before ---\n%s\n--- after ---\n%s", before, after)
	}

	// 反例控制：>=1024 的端口同样权限失败时不得被误归因为「特权端口」。
	t.Run("non_privileged_not_misattributed", func(t *testing.T) {
		t.Setenv(nginxTestCmdEnv, `sh -c 'echo "nginx: [emerg] bind() to 0.0.0.0:8443 failed (13: Permission denied)" >&2; exit 1'`)
		resp := invoke(t, "site.bindSSL", "r-priv8443", mustJSON(t, map[string]any{
			"domain": domain, "cert_path": cert, "key_path": key, "tls_port": 8443,
		}))
		if resp.Error == nil || resp.Error.Code != pluginapi.E_NEED_ROOT {
			t.Fatalf("8443 权限失败应回 E_NEED_ROOT: %+v", resp.Error)
		}
		if strings.Contains(resp.Error.Message, "特权端口") {
			t.Fatalf(">=1024 端口不应被归因为特权端口: %q", resp.Error.Message)
		}
	})
}
