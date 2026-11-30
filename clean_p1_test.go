package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// 本文件是 P1「干净机器建站不得静默成功」的行为证据（方案 §1.2C/§1.2E/§4）：
//  1. mode=off 时 create 必须如实回报「配置已保存·未生效」，不得 applied=true；
//  2. 默认根由后端回报（default_root / default_root_base / 实际 root），前端不再写死 /var/www；
//  3. E_CONFLICT 必须带完整路径与处理建议；
//  4. 受控写目录（协议类别）与读写/回报目录同源，host_conf_dir 分叉必须 fail-closed。

// TestCreateOffModeReportsSavedNotApplied 断言无 nginx 时写盘成功 ≠ 站点已生效。
func TestCreateOffModeReportsSavedNotApplied(t *testing.T) {
	stateDir := isolatePluginEnv(t)
	confDir := t.TempDir()
	dataDir := t.TempDir()
	t.Setenv(vhostDirEnv, confDir)
	t.Setenv(pluginDataEnv, dataDir)
	writeSettingsFile(t, stateDir, pluginSettings{
		NginxMode: nginxModeOff, DockerConfDir: "/etc/nginx/conf.d", HostConfDir: confDir,
	})

	created := decodeResult[siteCreateResult](t, callOK(t, "site.create", map[string]any{
		"domain": "off-saved.example.com",
	}))
	if created.Applied {
		t.Fatalf("mode=off 不得返回 applied=true（静默成功谎报）: %+v", created)
	}
	if !created.ConfigSaved || !created.Created {
		t.Fatalf("配置应已保存（config_saved/created=true）: %+v", created)
	}
	if created.Status != siteStatusSavedNotApplied {
		t.Fatalf("status=%q 期望 %q", created.Status, siteStatusSavedNotApplied)
	}
	if !created.TestSkipped || !created.ReloadSkipped {
		t.Fatalf("无 nginx 时 test/reload 应标记 skipped: %+v", created)
	}
	for _, want := range []string{"配置已保存", "未生效", "nginx"} {
		if !strings.Contains(created.Message, want) {
			t.Fatalf("白话说明应包含 %q: %q", want, created.Message)
		}
	}
	if _, err := os.Stat(filepath.Join(confDir, vhostFileName("off-saved.example.com"))); err != nil {
		t.Fatalf("配置应真的落盘（只保存不生效）: %v", err)
	}
	// 默认根由后端解析，前端不需要自己拼 /var/www；ADR-0069：注入 KORE_PLUGIN_DATA
	// 也不改默认根，未显式 root 的站点仍落 /var/www/<domain>（与 v2 策略一致）。
	if want := "/var/www/off-saved.example.com"; created.DefaultRoot != want {
		t.Fatalf("default_root=%q 期望 %q", created.DefaultRoot, want)
	}
	if created.Root != created.DefaultRoot {
		t.Fatalf("未显式 root 时实际 root 应等于 default_root: root=%q default=%q", created.Root, created.DefaultRoot)
	}
}

// TestCreateAppliedStatusWhenCommandsRun 断言真有 nginx 命令跑通时 status=applied 且无白话告警。
func TestCreateAppliedStatusWhenCommandsRun(t *testing.T) {
	useTempConfDir(t)
	created := decodeResult[siteCreateResult](t, callOK(t, "site.create", map[string]any{
		"domain": "applied.example.com",
	}))
	if !created.Applied || created.Status != siteStatusApplied {
		t.Fatalf("命令执行成功时应 applied/status=applied: %+v", created)
	}
	if created.Message != "" {
		t.Fatalf("已生效时不应带未生效说明: %q", created.Message)
	}
	if !created.ConfigSaved {
		t.Fatalf("已生效时配置当然已保存: %+v", created)
	}
}

// TestListReturnsDefaultRootBase 断言 list 回报默认根父目录（前端据此展示，不写死 /var/www）。
// ADR-0069：默认根与 v2 策略同源，注入 KORE_PLUGIN_DATA 时父目录仍是 /var/www。
func TestListReturnsDefaultRootBase(t *testing.T) {
	useTempConfDir(t)
	t.Setenv(pluginDataEnv, t.TempDir())
	list := decodeResult[siteListResult](t, callOK(t, "site.list", map[string]any{}))
	if want := "/var/www"; list.DefaultRootBase != want {
		t.Fatalf("default_root_base=%q 期望 %q", list.DefaultRootBase, want)
	}
}

// TestConflictErrorIncludesPathAndHint 断言 E_CONFLICT 给出具体路径与「不自动删/覆盖」建议。
func TestConflictErrorIncludesPathAndHint(t *testing.T) {
	confDir := useTempConfDir(t)
	domain := "occupied.example.com"
	path := filepath.Join(confDir, vhostFileName(domain))
	if err := os.WriteFile(path, []byte("server {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	response := invoke(t, "site.create", "r-conflict", mustJSON(t, map[string]any{"domain": domain}))
	if response.Error == nil || response.Error.Code != pluginapi.E_CONFLICT {
		t.Fatalf("同名宿主文件应 E_CONFLICT，实际 error=%v result=%s", response.Error, response.Result)
	}
	if !strings.Contains(response.Error.Message, path) {
		t.Fatalf("E_CONFLICT 消息必须含完整路径 %q: %q", path, response.Error.Message)
	}
	var detail struct {
		Hint string `json:"hint"`
	}
	if err := json.Unmarshal(response.Error.Detail, &detail); err != nil {
		t.Fatalf("解析 detail 失败: %v（%s）", err, response.Error.Detail)
	}
	for _, want := range []string{"不会自动删除或覆盖", "改名或迁移"} {
		if !strings.Contains(detail.Hint, want) {
			t.Fatalf("conflict hint 应包含 %q: %q", want, detail.Hint)
		}
	}
	// fail-closed：宿主文件必须原样保留。
	content, err := os.ReadFile(path)
	if err != nil || string(content) != "server {}\n" {
		t.Fatalf("冲突失败不得改写宿主文件: %q err=%v", content, err)
	}
}

// TestChannelConfDirMismatchFailsClosed 断言走内核受控写时 host_conf_dir 与协议类别目录
// 不一致必须拒绝（否则写到 /etc/nginx/conf.d、回报/冲突检查却在自定义目录，§1.2E 分叉）。
func TestChannelConfDirMismatchFailsClosed(t *testing.T) {
	stateDir := isolatePluginEnv(t)
	customDir := t.TempDir()
	t.Setenv(vhostDirEnv, customDir)
	// 三要素齐备即视作通道可用（不会真的连 UDS）。
	t.Setenv("KORE_KERNEL_SOCK", filepath.Join(t.TempDir(), "kore-channel.sock"))
	t.Setenv("KORE_PLUGIN_TOKEN", "test-token")
	t.Setenv("KORE_PLUGIN_ID", "site")
	writeSettingsFile(t, stateDir, pluginSettings{
		NginxMode: nginxModeOff, DockerConfDir: "/etc/nginx/conf.d", HostConfDir: customDir,
	})

	response := invoke(t, "site.create", "r-split", mustJSON(t, map[string]any{"domain": "split.example.com"}))
	if response.Error == nil || response.Error.Code != pluginapi.E_INVALID {
		t.Fatalf("目录分叉应 fail-closed E_INVALID，实际 error=%v", response.Error)
	}
	for _, want := range []string{"配置路径分叉", protocolVHostDir, customDir} {
		if !strings.Contains(response.Error.Message, want) {
			t.Fatalf("错误消息应含 %q: %q", want, response.Error.Message)
		}
	}
	if _, err := os.Stat(filepath.Join(customDir, vhostFileName("split.example.com"))); !os.IsNotExist(err) {
		t.Fatalf("拒绝后不得在自定义目录落盘: %v", err)
	}
}

// TestChannelStoreDirIsProtocolCategory 断言通道可用时读写目录同源为协议类别目录。
func TestChannelStoreDirIsProtocolCategory(t *testing.T) {
	isolatePluginEnv(t)
	customDir := t.TempDir()
	t.Setenv(vhostDirEnv, customDir)
	t.Setenv("KORE_KERNEL_SOCK", filepath.Join(t.TempDir(), "kore-channel.sock"))
	t.Setenv("KORE_PLUGIN_TOKEN", "test-token")
	t.Setenv("KORE_PLUGIN_ID", "site")

	store := newVHostStore()
	if store.dir != protocolVHostDir {
		t.Fatalf("通道可用时 store.dir=%q 期望协议类别目录 %q", store.dir, protocolVHostDir)
	}
}

// TestDeleteOffModeReportsSavedNotApplied 断言删站同样不把「磁盘删了」当「已生效」。
func TestDeleteOffModeReportsSavedNotApplied(t *testing.T) {
	stateDir := isolatePluginEnv(t)
	confDir := t.TempDir()
	t.Setenv(vhostDirEnv, confDir)
	writeSettingsFile(t, stateDir, pluginSettings{
		NginxMode: nginxModeOff, DockerConfDir: "/etc/nginx/conf.d", HostConfDir: confDir,
	})
	callOK(t, "site.create", map[string]any{"domain": "off-del.example.com"})
	deleted := decodeResult[siteDeleteResult](t, callOK(t, "site.delete", map[string]any{"domain": "off-del.example.com"}))
	if deleted.Applied {
		t.Fatalf("mode=off 删站不得 applied=true: %+v", deleted)
	}
	if !deleted.Deleted || deleted.Status != siteStatusSavedNotApplied || deleted.Message == "" {
		t.Fatalf("删站应如实回报已删除但未生效: %+v", deleted)
	}
}

// TestInstallCommandForOSRelease 覆盖包管理器识别（识别不出时宁可不给命令）。
func TestInstallCommandForOSRelease(t *testing.T) {
	cases := []struct {
		name    string
		release string
		want    string
	}{
		{"debian", "ID=debian\n", "sudo apt-get update && sudo apt-get install -y nginx"},
		{"ubuntu via ID_LIKE", "ID=linuxmint\nID_LIKE=\"ubuntu debian\"\n", "sudo apt-get update && sudo apt-get install -y nginx"},
		{"fedora", "ID=fedora\n", "sudo dnf install -y nginx"},
		{"rocky via ID_LIKE", "ID=rocky\nID_LIKE=\"rhel centos fedora\"\n", "sudo dnf install -y nginx"},
		{"alpine", "ID=alpine\n", "sudo apk add --no-cache nginx"},
		{"arch", "ID=arch\n", "sudo pacman -S --noconfirm nginx"},
		{"unknown", "ID=plan9\n", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := installCommandForOSRelease(tc.release); got != tc.want {
				t.Fatalf("installCommandForOSRelease=%q 期望 %q", got, tc.want)
			}
		})
	}
}

// mustJSON 是测试用的入参序列化小工具。
func mustJSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("序列化入参失败: %v", err)
	}
	return raw
}
