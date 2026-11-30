package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// 本文件是 ADR-0068 §3.2 / §13.1 在 site 侧的**行为证据**：
//
//  1. 渲染位置：每个 server（含 force_https 跳转 server）各恰好一行固定 include，
//     且在 listen/server_name/TLS 之后、root 之前、任何 return/rewrite 之前；
//  2. 升级：旧 v1 vhost 一次性重渲染为 v2，计数可核对，第二次调用幂等；
//  3. 回退：写入/校验失败时按逆序恢复旧内容，回退后 `-t` 通过才 reload；
//     reverted / config_valid / verified 三字段分开报告；
//  4. fail-closed：无法确认全部（清单漂移、文件缺失、来历不明）时不写盘、业务入口报错；
//  5. v1 不回归：旧内容仍是合法 v1 片段（v1 策略一行未改）。

const wafIncludeLine = "    " + nginxWAFV2IncludeDirective

// newTestStore 构造一个不触发自动升级的 store（测试直接调 runV2Upgrade 观察计数）。
func newTestStore(dir string) *vhostStore {
	return &vhostStore{dir: dir}
}

// seedManifest 把域名→路径写入测试 conf.d 的站点清单。
func seedManifest(t *testing.T, dir string, entries map[string]string) {
	t.Helper()
	m := newSiteManifest()
	for domain, path := range entries {
		m.Sites[domain] = path
	}
	if err := atomicWrite(filepath.Join(dir, manifestName), encode(m)); err != nil {
		t.Fatalf("写测试清单失败: %v", err)
	}
}

// seedV1VHost 落一份 0.9.0 形态（无固定 include）的托管 vhost。
func seedV1VHost(t *testing.T, dir, domain string) []byte {
	t.Helper()
	content := vhostTemplate(domain, "/var/www/"+domain, defaultPort)
	if err := os.WriteFile(filepath.Join(dir, vhostFileName(domain)), content, 0o600); err != nil {
		t.Fatalf("写 v1 vhost 失败: %v", err)
	}
	return content
}

func useFakeNginx(t *testing.T, testCmd string) {
	t.Helper()
	t.Setenv(nginxTestCmdEnv, testCmd)
	t.Setenv(nginxReloadCmdEnv, "/bin/true")
	t.Setenv(nginxDumpCmdEnv, "/bin/true")
}

// TestWAFIncludeDirectiveMatchesKernelContract 逐字钉死固定 include 行。
//
// 本仓依赖的 pluginapi 版本尚未导出 `NginxWAFP1IncludeDirective`（P1-K2 提交未发
// pkg/pluginapi tag），所以不能直接引用内核常量；这里做的就是用**同一个字面量**
// 断言本仓常量，等价于把「两处必须逐字一致」变成可执行的用例。SDK 发版后本用例
// 应改为 `nginxWAFV2IncludeDirective == pluginapi.NginxWAFP1IncludeDirective`。
func TestWAFIncludeDirectiveMatchesKernelContract(t *testing.T) {
	want := "include /etc/nginx/conf.d/kore-waf-*.inc;"
	if nginxWAFV2IncludeDirective != want {
		t.Fatalf("固定 include 行=%q，内核契约=%q", nginxWAFV2IncludeDirective, want)
	}
	// 字面量必须是单 token 路径 + 分号，不带变量/引号/其它路径（ADR-0068 §3.2 第 3 条）。
	for _, banned := range []string{"$", `"`, "'", "\\", "\n", "\r"} {
		if strings.Contains(nginxWAFV2IncludeDirective, banned) {
			t.Fatalf("固定 include 行含禁用字符 %q: %q", banned, nginxWAFV2IncludeDirective)
		}
	}
	if !strings.HasSuffix(nginxWAFV2IncludeDirective, ".inc;") {
		t.Fatalf("固定 include 行必须以 .inc; 结尾: %q", nginxWAFV2IncludeDirective)
	}
}

// TestRenderVHostIncludePositionAndCount 覆盖普通站与 force_https 双 server 站。
func TestRenderVHostIncludePositionAndCount(t *testing.T) {
	t.Run("plain", func(t *testing.T) {
		content := string(renderVHost(siteState{
			Domain: "plain.example.com", Root: "/var/www/plain.example.com",
			Port: 8080, Index: []string{"index.html"}, Rewrite: rewriteNone,
		}))
		if got := strings.Count(content, nginxWAFV2IncludeDirective); got != 1 {
			t.Fatalf("单 server vhost 的固定 include 出现 %d 次，期望 1：\n%s", got, content)
		}
		assertIncludeAfterHeadersBeforeRoot(t, content)
		if !strings.Contains(content, "    root /var/www/plain.example.com;\n") {
			t.Fatalf("root 行缺失：\n%s", content)
		}
	})

	t.Run("force_https", func(t *testing.T) {
		content := string(renderVHost(siteState{
			Domain: "tls.example.com", Root: "/var/www/tls.example.com", Port: 80,
			Index: []string{"index.html"}, Rewrite: rewriteNone,
			SSL: &sslState{CertPath: "/etc/ssl/tls.crt", KeyPath: "/etc/ssl/tls.key", ForceHTTPS: true},
		}))
		servers := splitServerBlocks(t, content)
		if len(servers) != 2 {
			t.Fatalf("force_https 应渲染 2 个 server 块，实际 %d：\n%s", len(servers), content)
		}
		for index, block := range servers {
			if got := strings.Count(block, nginxWAFV2IncludeDirective); got != 1 {
				t.Fatalf("第 %d 个 server 的固定 include 出现 %d 次，期望恰好 1：\n%s", index+1, got, block)
			}
		}
		// 跳转 server：include 必须在 return 之前，否则 301 短路 WAF（ADR-0068 §3.2 第 2 条）。
		redirect := servers[0]
		if !strings.Contains(redirect, "return 301 https://$host$request_uri;") {
			t.Fatalf("跳转 server 缺少 return 301：\n%s", redirect)
		}
		if strings.Index(redirect, nginxWAFV2IncludeDirective) > strings.Index(redirect, "return 301") {
			t.Fatalf("跳转 server 的 include 在 return 之后（会被短路）：\n%s", redirect)
		}
		assertIncludeAfterHeadersBeforeRoot(t, servers[1])
	})
}

// assertIncludeAfterHeadersBeforeRoot 断言普通 server 的 include 位置契约。
func assertIncludeAfterHeadersBeforeRoot(t *testing.T, block string) {
	t.Helper()
	include := strings.Index(block, nginxWAFV2IncludeDirective)
	if include < 0 {
		t.Fatalf("server 块缺少固定 include：\n%s", block)
	}
	for _, before := range []string{"listen ", "server_name "} {
		index := strings.Index(block, before)
		if index < 0 {
			t.Fatalf("server 块缺少 %q：\n%s", before, block)
		}
		if index > include {
			t.Fatalf("%q 出现在 include 之后（契约要求 listen/server_name 在前）：\n%s", before, block)
		}
	}
	root := strings.Index(block, "\n    root ")
	if root < 0 {
		t.Fatalf("server 块缺少 server 级 root：\n%s", block)
	}
	if root < include {
		t.Fatalf("root 出现在 include 之前（契约要求 include 在 root 之前）：\n%s", block)
	}
	if location := strings.Index(block, "location "); location >= 0 && location < include {
		t.Fatalf("location 出现在 include 之前：\n%s", block)
	}
	if ret := strings.Index(block, "\n    return "); ret >= 0 && ret < include {
		t.Fatalf("server 级 return 出现在 include 之前（会被短路）：\n%s", block)
	}
	if rw := strings.Index(block, "\n    rewrite "); rw >= 0 && rw < include {
		t.Fatalf("server 级 rewrite 出现在 include 之前：\n%s", block)
	}
}

// splitServerBlocks 按 `server {` 起始行切出每个 server 块（到下一个 server 前）。
func splitServerBlocks(t *testing.T, content string) []string {
	t.Helper()
	var blocks []string
	var current strings.Builder
	depth := 0
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if depth == 0 && trimmed == "server {" {
			current.Reset()
			depth = 1
			current.WriteString(line + "\n")
			continue
		}
		if depth == 0 {
			continue
		}
		current.WriteString(line + "\n")
		depth += strings.Count(trimmed, "{") - strings.Count(trimmed, "}")
		if depth == 0 {
			blocks = append(blocks, current.String())
		}
	}
	return blocks
}

// TestRenderVHostV2Idempotent 断言「渲染 → 解析 → 再渲染」逐字节稳定（幂等升级前提）。
func TestRenderVHostV2Idempotent(t *testing.T) {
	first := renderVHost(siteState{
		Domain: "idem.example.com", Root: "/var/www/idem.example.com", Port: 8443,
		Index: []string{"index.html", "index.htm"}, Rewrite: "wordpress",
	})
	second := renderVHost(parseSiteState("idem.example.com", string(first)))
	if string(first) != string(second) {
		t.Fatalf("v2 渲染不幂等：\nfirst:\n%s\nsecond:\n%s", first, second)
	}
	if strings.Count(string(second), nginxWAFV2IncludeDirective) != 1 {
		t.Fatalf("幂等重渲染后 include 数量漂移：\n%s", second)
	}
}

// TestV2UpgradeRewritesAllManagedVHosts 覆盖「升级后重渲染全部 + 计数 + 幂等」。
func TestV2UpgradeRewritesAllManagedVHosts(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(vhostDirEnv, dir)
	useFakeNginx(t, "/bin/true")

	domains := []string{"one.example.com", "two.example.com"}
	old := make(map[string][]byte, len(domains))
	for _, domain := range domains {
		old[domain] = seedV1VHost(t, dir, domain)
	}
	seedManifest(t, dir, map[string]string{
		domains[0]: vhostPath(domains[0]),
		domains[1]: vhostPath(domains[1]),
	})

	store := newTestStore(dir)
	result, perr := store.runV2Upgrade()
	if perr != nil {
		t.Fatalf("升级失败: %v", perr)
	}
	if result.Total != 2 || result.Rewritten != 2 || result.AlreadyCurrent != 0 {
		t.Fatalf("计数不符：%+v（期望 total=2 rewritten=2）", result)
	}
	if result.ServerBlocks != 2 || !result.TestPassed || !result.Reloaded || !result.Verified {
		t.Fatalf("升级结果不完整：%+v", result)
	}
	if result.Reverted {
		t.Fatalf("成功路径不应 reverted：%+v", result)
	}
	for _, domain := range domains {
		content, err := os.ReadFile(vhostPath(domain))
		if err != nil {
			t.Fatalf("读取 %s 失败: %v", domain, err)
		}
		if string(content) == string(old[domain]) {
			t.Fatalf("%s 未被重渲染（仍是 v1 内容）", domain)
		}
		if got := strings.Count(string(content), nginxWAFV2IncludeDirective); got != 1 {
			t.Fatalf("%s 重渲染后 include 数量=%d，期望 1", domain, got)
		}
		if !isManagedVHostContent(domain, content) {
			t.Fatalf("%s 重渲染后托管标记丢失", domain)
		}
	}

	// 幂等：第二次调用必须 0 次写入、逐字节不变。
	before := map[string][]byte{}
	for _, domain := range domains {
		before[domain], _ = os.ReadFile(vhostPath(domain))
	}
	second, perr := store.runV2Upgrade()
	if perr != nil {
		t.Fatalf("第二次升级失败: %v", perr)
	}
	if second.Rewritten != 0 || second.AlreadyCurrent != 2 {
		t.Fatalf("第二次升级应幂等，实际 %+v", second)
	}
	for _, domain := range domains {
		after, _ := os.ReadFile(vhostPath(domain))
		if string(after) != string(before[domain]) {
			t.Fatalf("%s 幂等重渲染改动了内容", domain)
		}
	}
}

// TestV2UpgradeRollbackOnWriteFailure 覆盖「半途写失败 → 逆序回退旧内容 → -t 通过才 reload」。
func TestV2UpgradeRollbackOnWriteFailure(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(vhostDirEnv, dir)
	useFakeNginx(t, "/bin/true")

	good, bad := "a-good.example.com", "z-bad.example.com"
	oldGood := seedV1VHost(t, dir, good)
	seedV1VHost(t, dir, bad)
	seedManifest(t, dir, map[string]string{
		good: vhostPath(good),
		bad:  vhostPath(bad),
	})

	var legacyCalls []string
	store := &vhostStore{
		dir: dir,
		writer: func(domain string, content []byte) error {
			if domain == bad {
				return os.ErrPermission
			}
			return os.WriteFile(vhostPath(domain), content, 0o600)
		},
		legacyWriter: func(domain string, content []byte) error {
			legacyCalls = append(legacyCalls, domain)
			return os.WriteFile(vhostPath(domain), content, 0o600)
		},
	}
	result, perr := store.runV2Upgrade()
	if perr == nil {
		t.Fatal("写失败时必须返回错误，不能静默半升级")
	}
	if !result.Reverted || !result.ConfigValid || result.Verified {
		t.Fatalf("回退三字段不符：%+v（期望 reverted=true config_valid=true verified=false）", result)
	}
	if len(legacyCalls) != 1 || legacyCalls[0] != good {
		t.Fatalf("回退写通道调用=%v，期望仅回退已写的 %s", legacyCalls, good)
	}
	restored, err := os.ReadFile(vhostPath(good))
	if err != nil || string(restored) != string(oldGood) {
		t.Fatalf("回退后 %s 内容不是升级前原文: err=%v\n%s", good, err, restored)
	}
	detail := decodeMigrationDetail(t, perr)
	if !detail.Reverted || !detail.ConfigValid || detail.Verified {
		t.Fatalf("错误 detail.migration 三字段不符：%+v", detail)
	}
}

// TestV2UpgradeRollbackOnTestFailure 覆盖 `nginx -t` 失败的整批回退：
// 回退后再次 `-t` 仍失败 → config_valid=false，且绝不 reload。
func TestV2UpgradeRollbackOnTestFailure(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(vhostDirEnv, dir)
	// 校验命令恒失败：第一次（升级后）与第二次（回退后）都失败。
	useFakeNginx(t, "false")

	domain := "syntax.example.com"
	old := seedV1VHost(t, dir, domain)
	seedManifest(t, dir, map[string]string{domain: vhostPath(domain)})

	var wrote, restored int
	store := &vhostStore{
		dir: dir,
		writer: func(_ string, content []byte) error {
			wrote++
			return os.WriteFile(vhostPath(domain), content, 0o600)
		},
		legacyWriter: func(_ string, content []byte) error {
			restored++
			return os.WriteFile(vhostPath(domain), content, 0o600)
		},
	}
	result, perr := store.runV2Upgrade()
	if perr == nil || perr.Code != pluginapi.E_INVALID {
		t.Fatalf("nginx -t 失败应回 E_INVALID，实际 %v", perr)
	}
	if wrote != 1 || restored != 1 {
		t.Fatalf("写入=%d 回退=%d，期望各 1 次", wrote, restored)
	}
	if !result.Reverted || result.ConfigValid || result.Verified || result.Reloaded {
		t.Fatalf("回退三字段不符：%+v（期望 reverted=true config_valid=false verified=false）", result)
	}
	current, err := os.ReadFile(vhostPath(domain))
	if err != nil || string(current) != string(old) {
		t.Fatalf("回退后内容不是升级前原文: err=%v", err)
	}
}

// TestV2UpgradeFailsClosedOnUnrecognizedContent 覆盖「不能确定全部」：
// 清单内文件没有本插件托管标记时拒绝自动重渲染（不写盘）。
func TestV2UpgradeFailsClosedOnUnrecognizedContent(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(vhostDirEnv, dir)
	useFakeNginx(t, "/bin/true")

	domain := "foreign.example.com"
	foreign := []byte("server {\n    listen 80;\n    server_name foreign.example.com;\n}\n")
	if err := os.WriteFile(vhostPath(domain), foreign, 0o600); err != nil {
		t.Fatal(err)
	}
	seedManifest(t, dir, map[string]string{domain: vhostPath(domain)})

	writes := 0
	store := &vhostStore{dir: dir, writer: func(string, []byte) error {
		writes++
		return nil
	}}
	result, perr := store.runV2Upgrade()
	if perr == nil || perr.Code != pluginapi.E_CONFLICT {
		t.Fatalf("来历不明的内容应 fail-closed E_CONFLICT，实际 %v", perr)
	}
	if writes != 0 {
		t.Fatalf("fail-closed 路径不得写盘，实际写入 %d 次", writes)
	}
	if !result.Reverted || result.ConfigValid || result.Verified {
		t.Fatalf("fail-closed 三字段不符：%+v", result)
	}
	current, _ := os.ReadFile(vhostPath(domain))
	if string(current) != string(foreign) {
		t.Fatalf("fail-closed 后文件被改动")
	}
}

// TestV2UpgradeMigratesDisabledBackup 覆盖停用站点：插件自有目录里的 .disabled
// 副本也要升级，否则 enable 写回 v1 内容会被 v2 策略拒绝。
func TestV2UpgradeMigratesDisabledBackup(t *testing.T) {
	dir := t.TempDir()
	stateDir := t.TempDir()
	t.Setenv(vhostDirEnv, dir)
	t.Setenv("KORE_STATE_DIR", stateDir)
	useFakeNginx(t, "/bin/true")

	domain := "disabled.example.com"
	if err := os.WriteFile(filepath.Join(dir, vhostFileName(domain)), nil, 0o600); err == nil {
		_ = os.Remove(filepath.Join(dir, vhostFileName(domain)))
	}
	old := vhostTemplate(domain, "/var/www/"+domain, defaultPort)
	if err := os.WriteFile(filepath.Join(stateDir, vhostFileName(domain)+disabledSuffix), old, 0o600); err != nil {
		t.Fatal(err)
	}
	seedManifest(t, stateDir, map[string]string{domain: vhostPath(domain)})

	store := newTestStore(dir)
	result, perr := store.runV2Upgrade()
	if perr != nil {
		t.Fatalf("停用站点升级失败: %v", perr)
	}
	if result.Rewritten != 1 || result.Disabled != 1 {
		t.Fatalf("停用站点计数不符：%+v", result)
	}
	updated, err := os.ReadFile(filepath.Join(stateDir, vhostFileName(domain)+disabledSuffix))
	if err != nil || !strings.Contains(string(updated), nginxWAFV2IncludeDirective) {
		t.Fatalf("停用副本未升级为 v2: err=%v\n%s", err, updated)
	}
}

// TestV2UpgradeNoManifestIsNoop 断言空清单不写盘、不跑 nginx（即使命令恒失败也不报错）。
func TestV2UpgradeNoManifestIsNoop(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(vhostDirEnv, dir)
	t.Setenv(nginxTestCmdEnv, "false")
	t.Setenv(nginxReloadCmdEnv, "false")
	t.Setenv(nginxDumpCmdEnv, "false")

	result, perr := newTestStore(dir).runV2Upgrade()
	if perr != nil {
		t.Fatalf("空清单不应触发 nginx: %v", perr)
	}
	if result.Total != 0 || result.Rewritten != 0 {
		t.Fatalf("空清单计数应为 0：%+v", result)
	}
}

// TestV1PolicyStillAcceptsLegacyAndRejectsV2Include 证明 v1 策略一行未改：
// 旧内容仍合法，而带固定 include 的 v2 内容仍被 v1 以「include 无条件拒绝」拒掉
// （这正是必须新增 v2 策略、不能原地放宽 v1 的原因）。
func TestV1PolicyStillAcceptsLegacyAndRejectsV2Include(t *testing.T) {
	legacy := vhostTemplate("v1.example.com", "/var/www/v1.example.com", defaultPort)
	if err := pluginapi.ValidateNginxVHostFragment(legacy, pluginapi.DefaultNginxPolicy()); err != nil {
		t.Fatalf("旧 v1 内容不再被 v1 策略接受（v1 回归）: %v", err)
	}
	v2 := renderVHost(parseSiteState("v1.example.com", string(legacy)))
	if err := pluginapi.ValidateNginxVHostFragment(v2, pluginapi.DefaultNginxPolicy()); err == nil {
		t.Fatal("v1 策略开始接受 include 行：v1 的绝对真言被放宽")
	}
}

// decodeMigrationDetail 从协议错误 detail 里解出 migration 三字段。
func decodeMigrationDetail(t *testing.T, perr *pluginapi.Error) v2UpgradeResult {
	t.Helper()
	var detail struct {
		Migration v2UpgradeResult `json:"migration"`
		Hint      string          `json:"hint"`
	}
	if err := json.Unmarshal(perr.Detail, &detail); err != nil {
		t.Fatalf("解析 detail 失败: %v (%s)", err, perr.Detail)
	}
	return detail.Migration
}

// TestFirstBusinessCallMigratesV1VHosts 证明「首次调用」接线：site.list 走到
// newSiteService → newVHostStore → 一次性重渲染，旧 v1 文件在同一进程内变为 v2。
func TestFirstBusinessCallMigratesV1VHosts(t *testing.T) {
	dir := useTempConfDir(t)
	domain := "firstcall.example.com"
	old := seedV1VHost(t, dir, domain)
	seedManifest(t, dir, map[string]string{domain: vhostPath(domain)})

	response := invoke(t, "site.list", "r-list", nil)
	if response.Error != nil {
		t.Fatalf("首次调用升级失败: code=%s message=%s", response.Error.Code, response.Error.Message)
	}
	content, err := os.ReadFile(vhostPath(domain))
	if err != nil {
		t.Fatalf("读取 vhost 失败: %v", err)
	}
	if string(content) == string(old) {
		t.Fatal("首次调用未把 v1 vhost 重渲染为 v2")
	}
	if got := strings.Count(string(content), nginxWAFV2IncludeDirective); got != 1 {
		t.Fatalf("首次调用重渲染后 include 数量=%d，期望 1", got)
	}
}

// TestFirstCallFailsClosedOnUnrecognizedContent 证明升级失败会把后续业务入口
// fail-closed（不是只让升级函数自己报错、业务照常写）。
func TestFirstCallFailsClosedOnUnrecognizedContent(t *testing.T) {
	dir := useTempConfDir(t)
	domain := "foreign-first.example.com"
	if err := os.WriteFile(vhostPath(domain), []byte("not-a-managed-vhost\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	seedManifest(t, dir, map[string]string{domain: vhostPath(domain)})

	response := invoke(t, "site.list", "r-list", nil)
	if response.Error == nil || response.Error.Code != pluginapi.E_CONFLICT {
		t.Fatalf("升级失败后业务入口必须 fail-closed E_CONFLICT，实际 %v", response.Error)
	}
	detail := decodeMigrationDetail(t, response.Error)
	if !detail.Reverted || detail.ConfigValid || detail.Verified {
		t.Fatalf("fail-closed detail 三字段不符：%+v", detail)
	}
}

// TestCreateAndEditKeepV2Shape 断言新建与编辑都渲染 v2 形态（每 server 恰好一行 include）。
func TestCreateAndEditKeepV2Shape(t *testing.T) {
	dir := useTempConfDir(t)
	domain := "shape.example.com"
	create := invoke(t, "site.create", "r-create", json.RawMessage(`{"domain":"shape.example.com"}`))
	if create.Error != nil {
		t.Fatalf("建站失败: %v", create.Error)
	}
	assertV2File(t, filepath.Join(dir, vhostFileName(domain)))

	edit := invoke(t, "site.setIndex", "r-index",
		json.RawMessage(`{"domain":"shape.example.com","files":["home.html"]}`))
	if edit.Error != nil {
		t.Fatalf("编辑失败: %v", edit.Error)
	}
	content := assertV2File(t, filepath.Join(dir, vhostFileName(domain)))
	if !strings.Contains(content, "index home.html;") {
		t.Fatalf("编辑未生效：\n%s", content)
	}
}

// assertV2File 读取文件并断言恰好一行固定 include，返回内容。
func assertV2File(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取 %s 失败: %v", path, err)
	}
	content := string(raw)
	if got := strings.Count(content, nginxWAFV2IncludeDirective); got != 1 {
		t.Fatalf("%s 的固定 include 出现 %d 次，期望 1：\n%s", path, got, content)
	}
	if !isManagedVHostContent(strings.TrimSuffix(filepath.Base(path), ".conf")[len(vhostPrefix):], raw) {
		t.Fatalf("%s 托管标记缺失：\n%s", path, content)
	}
	return content
}
