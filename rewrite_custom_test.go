package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// 本文件是「自定义伪静态」的行为证据（task-189 / task-190）：
//   - 白名单：危险指令 / 绝对文件系统路径 / 上下文越界一律拒，且**一个字节都不落盘**；
//   - 落点：唯一落点是 vhost 受管块（内联），位置在 WAF include 之后、root 之前；
//     `.inc` + include 方案已删除（内核 v2 只允许唯一固定 WAF include），测试同时钉死
//     「渲染结果里除固定 WAF include 外没有第二条 include」；
//   - 四道门：写 → nginx -t → nginx -T marker → reload，任一失败整体回滚（只有 vhost 一处）；
//   - 幂等：同一文本重设 changed=false 且块只有一个，remove 后逐字节回到原状。

// customRewriteSample 是一段合法的迁移向伪静态：location = 跳转 + location / 内 rewrite。
const customRewriteSample = `location = /old-path/ {
    return 301 /new-path/;
}
location /news/ {
    rewrite ^/news/(.*)$ /articles/$1 last;
}`

// TestValidateCustomRewriteRejectsDangerous 逐条钉死白名单之外的面。
func TestValidateCustomRewriteRejectsDangerous(t *testing.T) {
	cases := []struct{ name, text, want string }{
		{"include 绝对路径", "include /etc/passwd;", "拒绝 include"},
		{"js_include", "js_include /tmp/x.js;", "拒绝 js_include"},
		{"load_module", "load_module modules/x.so;", "拒绝 load_module"},
		{"root 抢槽", "location /x/ {\n    root /etc;\n}", "拒绝 root"},
		{"alias 越界读", "location /x/ {\n    alias /var/www/;\n}", "拒绝 alias"},
		{"proxy_pass 抢反代", "location /x/ {\n    proxy_pass http://127.0.0.1:8080;\n}", "拒绝 proxy_pass"},
		{"fastcgi_pass", "location /x/ {\n    fastcgi_pass unix:/run/php.sock;\n}", "拒绝 fastcgi_pass"},
		{"server 嵌套", "server {\n}", "拒绝 server"},
		{"listen 抢端口", "listen 8080;", "拒绝 listen"},
		{"lua 代码注入族", "location /x/ {\n    content_by_lua_block {\n        os.execute('id')\n    }\n}", "拒绝 content_by_lua_block"},
		{"http 级 map", "map $a $b { default 1; }", "一行只允许一条指令"},
		{"access_log 任意写", "access_log /etc/cron.d/x;", "拒绝 access_log"},
		{"绝对文件系统路径", "location /x/ {\n    try_files $uri /etc/passwd;\n}", "绝对文件系统路径"},
		{"路径穿越", "location /x/ {\n    return 301 /../../etc/passwd;\n}", "路径穿越"},
		{"rewrite 不允许在 server 级", "rewrite ^/a$ /b last;", "不允许出现在 server 内"},
		{"if 不允许在 server 级", "if (!-e $request_filename) {\n}", "不允许出现在 server 内"},
		{"return 不允许在 if 内", "location / {\n    if (!-e $request_filename) {\n        return 404;\n    }\n}", "不允许出现在 if 内"},
		{"try_files 只允许 location", "try_files $uri =404;", "不允许出现在 server 内"},
		{"白名单外指令", "add_header X-Test 1;", "不在伪静态白名单内"},
		{"未闭合块", "location /x/ {\n    return 301 /y;\n", "未闭合"},
		{"多余右花括号", "}\n", "多余的 }"},
		{"缺分号", "location /x/ {\n    return 301 /y\n}", "必须以 ; 或 { 结尾"},
		{"if 条件形态", "location / {\n    if ($x) {\n    }\n}", "if 条件只允许"},
		{"rewrite flag 非法", "location / {\n    rewrite ^/a$ /b ballet;\n}", "flag"},
		{"return 跳转码", "location / {\n    return 200 /x;\n}", "带目标的 return 只允许"},
		{"location 路径", "location x/ {\n}", "location 路径必须以 / 开头"},
		// 以下三条是 task-190 的「内核 tokenizer 同口径」：插件必须在写入前拒掉
		// 内核词法层会报错的形态，否则会出现「过插件校验、过不了内核校验/nginx -t」。
		{"token 内 #", "location /x/#frag {\n}", "# 只能出现在 token 起点"},
		{"token 内引号", "location /a\"b\"/ {\n}", "未加引号的 token 中出现引号"},
		{"复合变量 ${}", "location /x/ {\n    return 301 /a/${b};\n}", "不支持 ${}"},
		{"token 内花括号", "location /a{b}/ {\n}", "块符号"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, perr := validateCustomRewrite(tc.text)
			if perr == nil {
				t.Fatalf("应拒绝却通过：%q", tc.text)
			}
			if perr.Code != "E_INVALID" {
				t.Fatalf("错误码=%s，期望 E_INVALID", perr.Code)
			}
			if !strings.Contains(perr.Message, tc.want) {
				t.Fatalf("错误消息=%q，期望包含 %q", perr.Message, tc.want)
			}
		})
	}
}

// TestValidateCustomRewriteAcceptsMigrationShapes 钉死「过校验 ⇒ 能过 nginx -t」的正例面。
func TestValidateCustomRewriteAcceptsMigrationShapes(t *testing.T) {
	shapes := []string{
		customRewriteSample,
		// 捕获组 + 变量替换：正则里的 ( ) $ 都是合法 token 字符（与内核 nginxconf.go:564 同集）。
		"location /pdf/ {\n    rewrite ^/pdf/([0-9]+)-(.*)$ /file/$1/$2 last;\n}",
		// 注释与空行。
		"# 迁移自 BT 的伪静态\nlocation = /sitemap.xml {\n\n    return 301 /sitemap_index.xml;\n}",
		// server 级 return（整站跳转）与 if 内 rewrite（thinkphp 形态）。
		"location / {\n    if (!-e $request_filename) {\n        rewrite ^(.*)$ /index.php?s=$1 last;\n    }\n    try_files $uri $uri/ =404;\n}",
		// 整体加引号的参数（引号只能出现在 token 起点，与内核 tokenizer 同口径）。
		"location ~ \"^/has space/\" {\n    return 404;\n}",
	}
	for _, text := range shapes {
		lines, perr := validateCustomRewrite(text)
		if perr != nil {
			t.Fatalf("应通过却拒绝：%q → %s", text, perr.Message)
		}
		if got := strings.Join(lines, "\n"); got != text {
			t.Fatalf("归一化后文本变化：\n输入=%q\n输出=%q", text, got)
		}
	}
}

// TestCustomRewriteSetRendersManagedBlock 断言落点与位置契约。
func TestCustomRewriteSetRendersManagedBlock(t *testing.T) {
	dir := useTempConfDir(t)
	domain := "rw.example.com"
	path, _ := createTestSite(t, dir, domain)

	result := decodeResult[customRewriteSetResult](t, callOK(t, "site.rewrite.set", map[string]any{
		"domain": domain, "text": customRewriteSample,
	}))
	if !result.Changed || !result.Applied || !result.TestPassed || !result.Reloaded {
		t.Fatalf("set 结果不对: %+v", result)
	}
	content := readVHost(t, path)
	marker := beginMarker(blockKeyRewriteCustom)
	mustContain(t, content, marker, "location = /old-path/ {", "return 301 /new-path/;",
		"location /news/ {", "rewrite ^/news/(.*)$ /articles/$1 last;")
	// 位置契约：WAF include（早）→ 自定义块 → root。
	wafAt := strings.Index(content, nginxWAFV2IncludeDirective)
	blockAt := strings.Index(content, marker)
	rootAt := strings.Index(content, "    root ")
	if !(wafAt >= 0 && blockAt > wafAt && rootAt > blockAt) {
		t.Fatalf("位置契约不满足（waf=%d block=%d root=%d）：\n%s", wafAt, blockAt, rootAt, content)
	}
	// 默认 location / 必须保留（本样例没有自带 location /）。
	mustContain(t, content, "try_files $uri $uri/ =404;")

	// 唯一 include 只能是固定 WAF 执行面：`include` 行数 == server 块数（此处 1），
	// 且每一处都逐字等于 nginxWAFV2IncludeDirective。这条断言就是 task-190 的核心：
	// 规则必须内联生效，不能再出现 `include ...rewrite.inc` 的假生效面。
	if n := strings.Count(content, "include "); n != strings.Count(content, "server {") {
		t.Fatalf("include 行数=%d 与 server 块数=%d 不等（只允许每 server 一条固定 WAF include）：\n%s",
			n, strings.Count(content, "server {"), content)
	}
	mustNotContain(t, content, "rewrite.inc", "rewrite.d")

	// 回读必须与输入逐字一致（缩进保留）。
	got := decodeResult[customRewriteGetResult](t, callOK(t, "site.rewrite.get", map[string]any{"domain": domain}))
	if got.Text != customRewriteSample || !got.Present || !got.Enabled || got.RootLocation {
		t.Fatalf("get 回读不一致: %+v", got)
	}
	if got.VHostPath != path {
		t.Fatalf("vhost_path=%q，期望 %q", got.VHostPath, path)
	}
}

// TestCustomRewriteSetIsIdempotent 断言同文本重设短路上、块不叠加。
func TestCustomRewriteSetIsIdempotent(t *testing.T) {
	dir := useTempConfDir(t)
	domain := "rw-idem.example.com"
	path, _ := createTestSite(t, dir, domain)
	callOK(t, "site.rewrite.set", map[string]any{"domain": domain, "text": customRewriteSample})
	first := readVHost(t, path)

	again := decodeResult[customRewriteSetResult](t, callOK(t, "site.rewrite.set", map[string]any{
		"domain": domain, "text": customRewriteSample,
	}))
	if again.Changed || !again.Applied || !again.TestSkipped || !again.ReloadSkipped {
		t.Fatalf("同文本重设应短路（changed=false / 不跑 nginx）: %+v", again)
	}
	second := readVHost(t, path)
	if first != second {
		t.Fatalf("重渲染不幂等：\n第一次:\n%s\n第二次:\n%s", first, second)
	}
	if n := strings.Count(second, beginMarker(blockKeyRewriteCustom)); n != 1 {
		t.Fatalf("受管块出现 %d 次，期望 1 次（不能叠加）", n)
	}
}

// TestCustomRewriteRollbackOnTestFailure 断言 nginx -t 失败时 vhost 回到改动前。
func TestCustomRewriteRollbackOnTestFailure(t *testing.T) {
	dir := useTempConfDir(t)
	domain := "rw-rb.example.com"
	path, _ := createTestSite(t, dir, domain)
	// 先写入一版合法内容作为「改动前」基线。
	callOK(t, "site.rewrite.set", map[string]any{"domain": domain, "text": customRewriteSample})
	before := readVHost(t, path)

	// 语法门失败：写盘成功但 nginx -t 报错。
	t.Setenv(nginxTestCmdEnv, `sh -c 'echo "nginx: [emerg] unknown directive" >&2; exit 1'`)
	next := "location = /boom/ {\n    return 301 /x/;\n}"
	raw := callRaw(t, "site.rewrite.set", map[string]any{"domain": domain, "text": next})
	if raw.Error == nil || raw.Error.Code != "E_INVALID" {
		t.Fatalf("语法门应回 E_INVALID，实际 %+v", raw.Error)
	}
	if got := readVHost(t, path); got != before {
		t.Fatalf("vhost 未回滚到改动前：\n期望:\n%s\n实际:\n%s", before, got)
	}
}

// TestCustomRewriteFourthGateRollsBack 断言 nginx -T 里看不到受管块标记时回滚。
//
// 「写对了但没上」（conf.d 未被 include / 站点停用）必须在 reload 前被拦住，
// 不能把未生效说成已生效——这是四道门的第三道。
func TestCustomRewriteFourthGateRollsBack(t *testing.T) {
	dir := useTempConfDir(t)
	domain := "rw-gate.example.com"
	path, _ := createTestSite(t, dir, domain)
	before := readVHost(t, path)

	// dump 非空但没有受管块标记：判定「没上」。
	t.Setenv(nginxDumpCmdEnv, `sh -c 'echo "server_name rw-gate.example.com;"'`)
	raw := callRaw(t, "site.rewrite.set", map[string]any{"domain": domain, "text": customRewriteSample})
	if raw.Error == nil || raw.Error.Code != "E_CONFLICT" {
		t.Fatalf("生效性门应回 E_CONFLICT，实际 %+v", raw.Error)
	}
	if !strings.Contains(raw.Error.Message, "未被加载") {
		t.Fatalf("错误消息应说清「未被加载」: %s", raw.Error.Message)
	}
	if got := readVHost(t, path); got != before {
		t.Fatalf("生效性门失败后 vhost 未回滚:\n%s", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "rewrite.d")); !os.IsNotExist(err) {
		t.Fatalf("0.11.1 起不再写 rewrite.d/.inc：目录不应存在（err=%v）", err)
	}
}

// TestCustomRewriteRemoveRestoresDefault 断言 remove 后逐字节回到未启用状态。
func TestCustomRewriteRemoveRestoresDefault(t *testing.T) {
	dir := useTempConfDir(t)
	domain := "rw-rm.example.com"
	path, _ := createTestSite(t, dir, domain)
	created := readVHost(t, path)

	callOK(t, "site.rewrite.set", map[string]any{"domain": domain, "text": customRewriteSample})
	removed := decodeResult[customRewriteRemoveResult](t, callOK(t, "site.rewrite.remove", map[string]any{"domain": domain}))
	if !removed.Changed || !removed.Applied {
		t.Fatalf("remove 结果不对: %+v", removed)
	}
	if got := readVHost(t, path); got != created {
		t.Fatalf("remove 后 vhost 应与建站时逐字节一致:\n期望:\n%s\n实际:\n%s", created, got)
	}
	if _, err := os.Stat(filepath.Join(dir, "rewrite.d")); !os.IsNotExist(err) {
		t.Fatalf("remove 后不得留下 rewrite.d/.inc（err=%v）", err)
	}
	got := decodeResult[customRewriteGetResult](t, callOK(t, "site.rewrite.get", map[string]any{"domain": domain}))
	if got.Present || got.Text != "" || got.Lines != 0 {
		t.Fatalf("remove 后 get 应为空: %+v", got)
	}
	// 幂等：再 remove 一次不报错、不改变内容。
	callOK(t, "site.rewrite.remove", map[string]any{"domain": domain})
	if again := readVHost(t, path); again != created {
		t.Fatalf("重复 remove 改变了 vhost")
	}
}

// TestCustomRewriteRootLocationOwnsContentSlot 断言自带 location / 时不再生成默认块。
func TestCustomRewriteRootLocationOwnsContentSlot(t *testing.T) {
	dir := useTempConfDir(t)
	domain := "rw-root.example.com"
	path, _ := createTestSite(t, dir, domain)

	text := "location / {\n    try_files $uri $uri/ /index.html;\n}"
	result := decodeResult[customRewriteSetResult](t, callOK(t, "site.rewrite.set", map[string]any{
		"domain": domain, "text": text,
	}))
	if !result.RootLocation {
		t.Fatalf("root_location 应为 true: %+v", result)
	}
	content := readVHost(t, path)
	if n := strings.Count(content, "location / {"); n != 1 {
		t.Fatalf("location / 出现 %d 次，期望 1 次（不得与默认块重复）:\n%s", n, content)
	}
	mustContain(t, content, "try_files $uri $uri/ /index.html;")
	mustNotContain(t, content, "try_files $uri $uri/ =404;")
}

// TestCustomRewriteClearsProxyAndRejectsTemplateConflict 断言与既有槽位的互斥口径。
func TestCustomRewriteClearsProxyAndRejectsTemplateConflict(t *testing.T) {
	dir := useTempConfDir(t)
	domain := "rw-slot.example.com"
	path, _ := createTestSite(t, dir, domain)
	t.Setenv(nginxTestCmdEnv, "/bin/true")

	callOK(t, "site.setProxy", map[string]any{"domain": domain, "upstream": "http://127.0.0.1:18081"})
	result := decodeResult[customRewriteSetResult](t, callOK(t, "site.rewrite.set", map[string]any{
		"domain": domain, "text": "location / {\n    try_files $uri $uri/ /index.html;\n}",
	}))
	if !result.ProxyCleared {
		t.Fatalf("自定义 location / 应自动清除反向代理（同槽位互斥）: %+v", result)
	}
	content := readVHost(t, path)
	mustNotContain(t, content, "proxy_pass")

	// 固定模板与自带 location / 的文本冲突时必须明确拒绝，而不是让 nginx -t 报 duplicate。
	callOK(t, "site.setRewrite", map[string]any{"domain": domain, "template": "nextjs"})
	raw := callRaw(t, "site.rewrite.set", map[string]any{
		"domain": domain, "text": "location / {\n    try_files $uri /index.html;\n}",
	})
	if raw.Error == nil || raw.Error.Code != "E_INVALID" || !strings.Contains(raw.Error.Message, "冲突") {
		t.Fatalf("模板 + 自定义 location / 应回 E_INVALID（含「冲突」），实际 %+v", raw.Error)
	}
}

// TestCustomRewriteLimits 断言类目上限（字节 / 行数）。
func TestCustomRewriteLimits(t *testing.T) {
	dir := useTempConfDir(t)
	domain := "rw-limit.example.com"
	createTestSite(t, dir, domain)

	tooManyLines := strings.Repeat("location = /a-"+strings.Repeat("x", 8)+"/ {\n}\n", rewriteMaxLines)
	raw := callRaw(t, "site.rewrite.set", map[string]any{"domain": domain, "text": tooManyLines})
	if raw.Error == nil || !strings.Contains(raw.Error.Message, "行超过上限") {
		t.Fatalf("超行数应回 E_INVALID，实际 %+v", raw.Error)
	}

	tooLongLine := "location = /" + strings.Repeat("y", rewriteMaxLineRunes) + "/ {\n}"
	raw = callRaw(t, "site.rewrite.set", map[string]any{"domain": domain, "text": tooLongLine})
	if raw.Error == nil || !strings.Contains(raw.Error.Message, "字符") {
		t.Fatalf("超单行长度应回 E_INVALID，实际 %+v", raw.Error)
	}

	// 空文本：set 明确拒绝，清空必须走 remove（避免「悄悄删掉」与「静默无操作」两种歧义）。
	raw = callRaw(t, "site.rewrite.set", map[string]any{"domain": domain, "text": "   \n\n"})
	if raw.Error == nil || !strings.Contains(raw.Error.Message, "site.rewrite.remove") {
		t.Fatalf("空文本应提示改走 remove，实际 %+v", raw.Error)
	}
}

// callRaw 发一个业务请求并返回原始响应（需要断言错误码/消息时用，不做任何断言）。
func callRaw(t *testing.T, method string, params any) *pluginapi.Response {
	t.Helper()
	raw, err := json.Marshal(params)
	if err != nil {
		t.Fatalf("序列化 %s 入参: %v", method, err)
	}
	return invoke(t, method, "r-raw-"+method, raw)
}

// ---- 跨仓 golden：渲染输出 ⇄ 内核校验器（task-190 真验证） ----

// kernelGoldenDir 是 kore 侧内核校验器测试的 fixture 目录。
//
// 为什么 fixture 放 kore 侧：只有 kore 模块能 import pkg/pluginapi 的
// nginx.vhost.v2 校验器（本插件 go.mod 钉的 pluginapi 版本尚未导出它）。分工是：
//   - 本测试（插件侧）：renderVHost(state) 的输出必须**逐字节等于** fixture；
//   - kore 侧 TestSiteRewriteInlineVHostPassesKernelValidator：fixture 必须过内核
//     `pluginapi.ValidateNginxVHostV2Fragment`。
//
// 两端合起来才是「site 渲染出的含内联规则的 vhost 一定能过内核策略」，而不是靠人肉
// 抄一份文本各测各的。kore 仓不在同级目录时本测试 skip（独立插件仓 CI 的常态）。
const kernelGoldenDir = "../kore/internal/core/httpapi/testdata"

// kernelGoldenBasic 是常规迁移向规则：精确跳转 + 前缀 rewrite（不带 location /）。
const kernelGoldenBasic = `location = /old-path/ {
    return 301 /new-path/;
}
location /news/ {
    rewrite ^/news/(.*)$ /articles/$1 last;
}`

// kernelGoldenRoot 是自带 location / 的形态：if + rewrite + try_files（thinkphp 类）。
const kernelGoldenRoot = `location = /sitemap.xml {
    return 301 /sitemap_index.xml;
}
location / {
    if (!-e $request_filename) {
        rewrite ^(.*)$ /index.php?s=$1 last;
    }
    try_files $uri $uri/ =404;
}`

// kernelGoldenStates 是 fixture 与渲染共用的唯一状态源（改这里 = 改两份产物）。
func kernelGoldenStates() []struct {
	name  string
	state siteState
} {
	return []struct {
		name  string
		state siteState
	}{
		{
			name: "site-rewrite-inline-vhost",
			state: siteState{
				Domain:        "inline.example.com",
				Root:          "/var/www/inline.example.com",
				Port:          80,
				Index:         []string{"index.html", "index.htm"},
				Rewrite:       rewriteNone,
				RewriteCustom: strings.Split(kernelGoldenBasic, "\n"),
				Redirects: []redirectRule{{
					FromPath: "/old",
					ToURL:    "https://inline.example.com/new",
					Code:     301,
				}},
			},
		},
		{
			name: "site-rewrite-inline-vhost-root",
			state: siteState{
				Domain:        "inline-root.example.com",
				Root:          "/var/www/inline-root.example.com",
				Port:          80,
				Index:         []string{"index.php", "index.html"},
				Rewrite:       rewriteNone,
				RewriteCustom: strings.Split(kernelGoldenRoot, "\n"),
			},
		},
		{
			// force_https：两个 server 块各自一条固定 WAF include，验证 v2 的
			// 「每 server 恰好一次 include」+ 自定义块仍在 include 之后、return 之前。
			name: "site-rewrite-inline-vhost-tls",
			state: siteState{
				Domain:        "inline-tls.example.com",
				Root:          "/var/www/inline-tls.example.com",
				Port:          80,
				Index:         []string{"index.html"},
				Rewrite:       rewriteNone,
				RewriteCustom: strings.Split(kernelGoldenBasic, "\n"),
				SSL: &sslState{
					CertPath:   "/etc/kore-test/ssl/inline-tls.crt",
					KeyPath:    "/etc/kore-test/ssl/inline-tls.key",
					ForceHTTPS: true,
					TLSPort:    8443,
				},
			},
		},
	}
}

// TestRenderVHostMatchesKernelGoldens 钉死「插件渲染 == kore 侧内核校验 fixture」。
//
// 更新 fixture：KORE_SITE_REWRITE_UPDATE_GOLDEN=1 go test -run TestRenderVHostMatchesKernelGoldens
func TestRenderVHostMatchesKernelGoldens(t *testing.T) {
	update := os.Getenv("KORE_SITE_REWRITE_UPDATE_GOLDEN") == "1"
	if !update {
		if _, err := os.Stat(kernelGoldenDir); err != nil {
			t.Skipf("kore 仓不在同级目录（%v）：跨仓 golden 只在 kore-pl 工作区校验", err)
		}
	}
	for _, tc := range kernelGoldenStates() {
		path := filepath.Join(kernelGoldenDir, tc.name+".conf")
		got := string(renderVHost(tc.state))
		if update {
			if err := os.MkdirAll(kernelGoldenDir, 0o755); err != nil {
				t.Fatalf("建 golden 目录: %v", err)
			}
			if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
				t.Fatalf("写 golden %s: %v", path, err)
			}
			t.Logf("已更新 golden: %s", path)
			continue
		}
		want, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("缺少 golden %s（先跑 KORE_SITE_REWRITE_UPDATE_GOLDEN=1 go test -run TestRenderVHostMatchesKernelGoldens）: %v", path, err)
		}
		if got != string(want) {
			t.Fatalf("渲染输出与 kore 侧 golden 漂移：%s\n--- golden ---\n%s\n--- 渲染 ---\n%s", path, want, got)
		}
	}
}
