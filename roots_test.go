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
	root, inData := defaultSiteRoot("a.example.com")
	if inData || root != "/var/www/a.example.com" {
		t.Fatalf("注入 %s 后默认根仍应为 /var/www/<domain>: %q inData=%v", pluginDataEnv, root, inData)
	}
}

// TestDefaultSiteRootWithoutEnv 未注入时同样是 /var/www（默认根不依赖环境变量）。
func TestDefaultSiteRootWithoutEnv(t *testing.T) {
	t.Setenv(pluginDataEnv, "")
	root, inData := defaultSiteRoot("b.example.com")
	if inData || root != "/var/www/b.example.com" {
		t.Fatalf("缺变量时默认根应为 /var/www/<domain>: %q inData=%v", root, inData)
	}
}

// TestDefaultSiteRootBaseIsVarWww 默认根父目录同样回归 /var/www（前端据此展示）。
func TestDefaultSiteRootBaseIsVarWww(t *testing.T) {
	t.Setenv(pluginDataEnv, t.TempDir())
	if got := defaultSiteRootBase(); got != "/var/www" {
		t.Fatalf("default_root_base 应为 /var/www（含注入 %s 时），实际 %q", pluginDataEnv, got)
	}
}

// TestPluginDataNoticeMentionsPolicyReview 环境检测保留为提示：必须点名待评审事项与 ADR，
// 避免用户误以为默认根已经落在安装目录内。
func TestPluginDataNoticeMentionsPolicyReview(t *testing.T) {
	notice := pluginDataNotice("/srv/kore/data/plugin-data/site", "n.example.com")
	for _, want := range []string{
		pluginDataEnv,
		"/srv/kore/data/plugin-data/site/sites/n.example.com", // 零侵入默认根的完整形态
		"/var/www/n.example.com",                              // 本次实际默认根
		"策略评审",
		"ADR-0069",
	} {
		if !strings.Contains(notice, want) {
			t.Fatalf("提示缺少 %q:\n%s", want, notice)
		}
	}
}

// TestCreateUsesDefaultRoot 新建站点（未显式 root）落到 /var/www/<domain>，与 v2 策略一致。
func TestCreateUsesDefaultRoot(t *testing.T) {
	confDir := useTempConfDir(t)
	t.Setenv(pluginDataEnv, t.TempDir())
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
