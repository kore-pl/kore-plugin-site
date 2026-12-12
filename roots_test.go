package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// ADR-0069：未显式指定 root 时默认根恒为 /var/www/<domain>（与 nginx.vhost.v2 策略
// 的 SiteRootPrefixes 一致），KORE_PLUGIN_DATA 只触发一次性提示、不改变默认根。

// TestDefaultSiteRootIgnoresPluginData 注入 KORE_PLUGIN_DATA 也不改默认根。
func TestDefaultSiteRootIgnoresPluginData(t *testing.T) {
	data := t.TempDir()
	t.Setenv(pluginDataEnv, data)
	t.Setenv(installDirEnv, "")
	root, inData := defaultSiteRoot("a.example.com")
	if inData || root != "/var/www/a.example.com" {
		t.Fatalf("注入 %s 后默认根仍应为 /var/www/<domain>: %q inData=%v", pluginDataEnv, root, inData)
	}
}

// TestDefaultSiteRootWithoutEnv 未注入时同样是 /var/www（默认根不依赖环境变量）。
func TestDefaultSiteRootWithoutEnv(t *testing.T) {
	t.Setenv(pluginDataEnv, "")
	t.Setenv(installDirEnv, "")
	root, inData := defaultSiteRoot("b.example.com")
	if inData || root != "/var/www/b.example.com" {
		t.Fatalf("缺变量时默认根应为 /var/www/<domain>: %q inData=%v", root, inData)
	}
}

// TestDefaultSiteRootBaseIsVarWww 默认根父目录同样回归 /var/www（前端据此展示）。
func TestDefaultSiteRootBaseIsVarWww(t *testing.T) {
	t.Setenv(pluginDataEnv, t.TempDir())
	t.Setenv(installDirEnv, "")
	if got := defaultSiteRootBase(); got != "/var/www" {
		t.Fatalf("default_root_base 应为 /var/www（含注入 %s 时），实际 %q", pluginDataEnv, got)
	}
}

// TestPluginDataNoticeMentionsPolicyReview 环境检测保留为提示：未注入时说明 ADR-0069
// 回退，注入时说明 ADR-0079 R3 安装内默认，两种都不得暗示 KORE_PLUGIN_DATA 是默认根。
func TestPluginDataNoticeMentionsPolicyReview(t *testing.T) {
	t.Setenv(installDirEnv, "")
	fallback := pluginDataNotice("/srv/kore/data/plugin-data/site", "n.example.com")
	for _, want := range []string{pluginDataEnv, installDirEnv, "/var/www/n.example.com", "ADR-0069", "不迁移"} {
		if !strings.Contains(fallback, want) {
			t.Fatalf("未注入时的提示缺少 %q:\n%s", want, fallback)
		}
	}

	t.Setenv(installDirEnv, "/opt/kore-r3")
	injected := pluginDataNotice("/srv/kore/data/plugin-data/site", "n.example.com")
	for _, want := range []string{"/opt/kore-r3/sites/n.example.com", "ADR-0079", "KORE_PLUGIN_DATA 不作默认根", "不迁移"} {
		if !strings.Contains(injected, want) {
			t.Fatalf("注入时的提示缺少 %q:\n%s", want, injected)
		}
	}
}

// TestCreateUsesDefaultRoot 新建站点（未显式 root）落到 /var/www/<domain>，与 v2 策略一致。
func TestCreateUsesDefaultRoot(t *testing.T) {
	confDir := useTempConfDir(t)
	t.Setenv(pluginDataEnv, t.TempDir())
	t.Setenv(installDirEnv, "")
	callOK(t, "site.create", map[string]any{"domain": "default.example.com"})
	content, err := os.ReadFile(filepath.Join(confDir, "kore-site-default.example.com.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(content), "root /var/www/default.example.com;") {
		t.Fatalf("vhost 未写入默认根 /var/www/<domain>:\n%s", content)
	}
}

// TestExplicitRootWins 显式 root 永远优先（本卡不动用户写的路径）。
func TestExplicitRootWins(t *testing.T) {
	confDir := useTempConfDir(t)
	t.Setenv(pluginDataEnv, t.TempDir())
	t.Setenv(installDirEnv, "")
	explicit := filepath.Join(t.TempDir(), "custom-root")
	callOK(t, "site.create", map[string]any{"domain": "explicit.example.com", "root": explicit})
	content, err := os.ReadFile(filepath.Join(confDir, "kore-site-explicit.example.com.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(content), "root "+explicit+";") {
		t.Fatalf("显式 root 必须原样保留:\n%s", content)
	}
}

// TestDefaultRootPassesV2Policy 默认根必须满足 nginx.vhost.v2 策略。
//
// v2 策略 = v1 + 每个 server 一条固定 WAF include（ADR-0068 §3.2）；本仓钉住的
// pluginapi v0.3.0 尚未导出 `ValidateNginxVHostV2Fragment`（P1-K2 未发 SDK tag），
// 因此这里用与内核相同的 `DefaultNginxPolicy().SiteRootPrefixes` 判站点根，再剥掉
// 固定 include 行后走 v1 校验（v1 是其余全部规则的唯一真源），等价覆盖 v2 的两半。
// SDK 发版后应改为直接调用 `ValidateNginxVHostV2Fragment`。
func TestDefaultRootPassesV2Policy(t *testing.T) {
	t.Setenv(installDirEnv, "")
	policy := pluginapi.DefaultNginxPolicy()
	root, _ := defaultSiteRoot("v2.example.com")
	if !rootAllowedByPolicy(root, policy.SiteRootPrefixes) {
		t.Fatalf("默认根 %q 不在 v2 策略允许前缀 %v 内", root, policy.SiteRootPrefixes)
	}
	// 反例控制：0.9.x 的零侵入默认根形态必须被同一判据拒掉，证明判据有牙齿。
	legacy := filepath.Join(t.TempDir(), "sites", "v2.example.com")
	if rootAllowedByPolicy(legacy, policy.SiteRootPrefixes) {
		t.Fatalf("零侵入默认根 %q 不应落在 v2 策略允许前缀 %v 内", legacy, policy.SiteRootPrefixes)
	}

	content := renderVHost(siteState{
		Domain: "v2.example.com",
		Root:   root,
		Port:   80,
		Index:  []string{"index.html"},
	})
	servers := strings.Count(string(content), "server {")
	includes := strings.Count(string(content), nginxWAFV2IncludeDirective)
	if servers == 0 || servers != includes {
		t.Fatalf("v2 契约要求每个 server 恰好一条固定 include：server=%d include=%d\n%s", servers, includes, content)
	}
	stripped := strings.ReplaceAll(string(content), "    "+nginxWAFV2IncludeDirective+"\n", "")
	if err := pluginapi.ValidateNginxVHostFragment([]byte(stripped), policy); err != nil {
		t.Fatalf("默认根渲染片段未通过 v2 策略（v1 部分）: %v\n%s", err, stripped)
	}
}

// rootAllowedByPolicy 判断站点根是否落在策略允许前缀内（与内核 checkPathInPrefixes 同语义）。
func rootAllowedByPolicy(root string, prefixes []string) bool {
	for _, prefix := range prefixes {
		if strings.HasPrefix(root, prefix) {
			return true
		}
	}
	return false
}

// TestExistingSiteRootNotMigrated 既有站点重写时不因默认值变化被搬走（关键回归）。
func TestExistingSiteRootNotMigrated(t *testing.T) {
	confDir := useTempConfDir(t)
	t.Setenv(pluginDataEnv, "")
	t.Setenv(installDirEnv, "")
	callOK(t, "site.create", map[string]any{"domain": "legacy.example.com", "root": "/var/www/legacy.example.com"})
	t.Setenv(pluginDataEnv, t.TempDir())
	callOK(t, "site.create", map[string]any{"domain": "legacy.example.com"})
	content, err := os.ReadFile(filepath.Join(confDir, "kore-site-legacy.example.com.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(content), "root /var/www/legacy.example.com;") {
		t.Fatalf("既有站点根不得迁移:\n%s", content)
	}
}

// TestOutsideInstallMarked 安装目录外的站点在 status/list 里被标记（只读提示，不搬迁）。
func TestOutsideInstallMarked(t *testing.T) {
	useTempConfDir(t)
	install := t.TempDir()
	t.Setenv(installDirEnv, install)
	t.Setenv(pluginDataEnv, "")
	callOK(t, "site.create", map[string]any{"domain": "outside.example.com", "root": "/var/www/outside.example.com"})

	raw := callOK(t, "site.status", map[string]any{"domain": "outside.example.com"})
	var status map[string]any
	if err := json.Unmarshal(raw, &status); err != nil {
		t.Fatal(err)
	}
	if status["outside_install"] != true {
		t.Fatalf("status 应标记 outside_install: %v", status)
	}
	hint, _ := status["outside_install_hint"].(string)
	if !strings.Contains(hint, "ADR-0069") || !strings.Contains(hint, "不自动搬迁") {
		t.Fatalf("hint 应说明策略评审与不自动搬迁，且不得再提示不存在的 site.move: %q", hint)
	}
	if strings.Contains(hint, "site.move") {
		t.Fatalf("hint 不得提示未实现的 site.move: %q", hint)
	}
	raw = callOK(t, "site.list", map[string]any{})
	var list siteListResult
	if err := json.Unmarshal(raw, &list); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, site := range list.Sites {
		if site.Domain == "outside.example.com" {
			found = true
			if !site.OutsideInstall || !strings.Contains(site.OutsideInstallHint, "ADR-0069") {
				t.Fatalf("list 应标记 outside_install: %+v", site)
			}
		}
	}
	if !found {
		t.Fatal("列表里没有 outside.example.com")
	}

	// 安装目录内的站点不标记。
	inside := filepath.Join(install, "data", "plugin-data", "site", "sites", "inside.example.com")
	callOK(t, "site.create", map[string]any{"domain": "inside.example.com", "root": inside})
	raw = callOK(t, "site.status", map[string]any{"domain": "inside.example.com"})
	var insideStatus map[string]any
	if err := json.Unmarshal(raw, &insideStatus); err != nil {
		t.Fatal(err)
	}
	if insideStatus["outside_install"] == true {
		t.Fatalf("安装目录内不应标记: %v", insideStatus)
	}
}

// --- ADR-0079 R3：KORE_INSTALL_DIR 注入后的默认根动态化 ---

// TestDefaultSiteRootUsesInstallDir 注入合法安装根时默认根与父目录都指向安装内。
func TestDefaultSiteRootUsesInstallDir(t *testing.T) {
	install := "/opt/kore-r3"
	t.Setenv(installDirEnv, install)
	t.Setenv(pluginDataEnv, "")
	root, inInstall := defaultSiteRoot("inside.example.com")
	if want := install + "/sites/inside.example.com"; root != want || !inInstall {
		t.Fatalf("注入 %s 后默认根应为 %q inInstall=true，实际 %q inInstall=%v", installDirEnv, want, root, inInstall)
	}
	if got, want := defaultSiteRootBase(), install+"/sites"; got != want {
		t.Fatalf("default_root_base=%q，期望 %q", got, want)
	}
}

// TestCreateUsesInstallRootWhenInjected 建站结果与实际 vhost 的 root 都落在安装内默认根。
func TestCreateUsesInstallRootWhenInjected(t *testing.T) {
	confDir := useTempConfDir(t)
	install := t.TempDir()
	t.Setenv(installDirEnv, install)
	t.Setenv(pluginDataEnv, "")
	raw := callOK(t, "site.create", map[string]any{"domain": "install.example.com"})
	var res siteCreateResult
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(install, "sites", "install.example.com")
	if res.Root != want || res.DefaultRoot != want {
		t.Fatalf("create root/default_root=%q/%q，期望均为 %q", res.Root, res.DefaultRoot, want)
	}
	content, err := os.ReadFile(filepath.Join(confDir, "kore-site-install.example.com.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(content), "root "+want+";") {
		t.Fatalf("vhost 未写入安装内默认根:\n%s", content)
	}
}

// TestExplicitRootWinsWithInstallDir 注入安装根也不覆盖用户显式 root（ADR-0069 §2 #2）。
func TestExplicitRootWinsWithInstallDir(t *testing.T) {
	confDir := useTempConfDir(t)
	t.Setenv(installDirEnv, "/opt/kore-r3")
	t.Setenv(pluginDataEnv, "")
	explicit := filepath.Join(t.TempDir(), "custom-root")
	callOK(t, "site.create", map[string]any{"domain": "explicit-install.example.com", "root": explicit})
	content, err := os.ReadFile(filepath.Join(confDir, "kore-site-explicit-install.example.com.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(content), "root "+explicit+";") {
		t.Fatalf("显式 root 必须原样保留:\n%s", content)
	}
}

// TestInstallRootPassesSiteRootPolicy 注入后的默认根过 SDK 的「安装内站点根」策略形状。
func TestInstallRootPassesSiteRootPolicy(t *testing.T) {
	install := t.TempDir()
	t.Setenv(installDirEnv, install)
	t.Setenv(pluginDataEnv, "")
	root, inInstall := defaultSiteRoot("policy.example.com")
	if !inInstall {
		t.Fatalf("注入后应标记为安装内默认根: %q", root)
	}
	policy := pluginapi.NginxPolicyWithSiteRoots([]string{filepath.Join(install, "sites")})
	if !rootAllowedByPolicy(root, policy.SiteRootPrefixes) {
		t.Fatalf("默认根 %q 不在注入策略允许前缀 %v 内", root, policy.SiteRootPrefixes)
	}
	content := renderVHost(siteState{
		Domain: "policy.example.com", Root: root, Port: 80, Index: []string{"index.html"},
	})
	stripped := strings.ReplaceAll(string(content), "    "+nginxWAFV2IncludeDirective+"\n", "")
	if err := pluginapi.ValidateNginxVHostFragment([]byte(stripped), policy); err != nil {
		t.Fatalf("安装内默认根渲染片段未过策略: %v\n%s", err, stripped)
	}
}

// TestInstallDirUnsafeValuesFallBack 反例：.. / 相对 / 非规范 / 控制字符 / 软链特征
// 一律安全回退 /var/www，不把不可信环境值拼进 vhost root。
func TestInstallDirUnsafeValuesFallBack(t *testing.T) {
	t.Setenv(pluginDataEnv, "")
	unsafe := []string{
		"/opt/kore/../etc",  // ..
		"relative/install",  // 相对路径
		"./install",         // 非绝对
		"install",           // 裸相对
		"/opt/kore/./sites", // 非规范
		"/opt/kore\nbad",    // 控制字符
		"/opt/kore@evil",    // 软链特征
		"/opt/kore->/etc",   // 软链特征
	}
	for _, install := range unsafe {
		t.Run(install, func(t *testing.T) {
			t.Setenv(installDirEnv, install)
			root, inInstall := defaultSiteRoot("unsafe.example.com")
			if root != "/var/www/unsafe.example.com" || inInstall {
				t.Fatalf("非法 %s=%q 应安全回退 /var/www，实际 %q inInstall=%v", installDirEnv, install, root, inInstall)
			}
			if got := defaultSiteRootBase(); got != "/var/www" {
				t.Fatalf("非法安装根时 default_root_base=%q，期望 /var/www", got)
			}
		})
	}
}

// TestCreateWithUnsafeInstallDirFallsBack 建站路径同样安全回退（不落半截安装外路径）。
func TestCreateWithUnsafeInstallDirFallsBack(t *testing.T) {
	confDir := useTempConfDir(t)
	t.Setenv(installDirEnv, "/opt/kore/../etc")
	t.Setenv(pluginDataEnv, "")
	callOK(t, "site.create", map[string]any{"domain": "unsafe-create.example.com"})
	content, err := os.ReadFile(filepath.Join(confDir, "kore-site-unsafe-create.example.com.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(content), "root /var/www/unsafe-create.example.com;") {
		t.Fatalf("非法安装根应回退 /var/www 默认根:\n%s", content)
	}
}
