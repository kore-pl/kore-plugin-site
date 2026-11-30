package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// ADR-0069（站点默认根回归 /var/www）：未显式指定 root 时的默认根必须落在内核
// `nginx.vhost.v2` 策略允许的前缀内。0.10.0 起 vhost 写入走该策略，其
// `SiteRootPrefixes` 只有 `/var/www/`（`pkg/pluginapi/nginxconf.go` 的
// DefaultNginxPolicy）；0.9.x 引入的「注入 KORE_PLUGIN_DATA 时默认落
// <data>/sites/<domain>」因此在真内核上 100% 被拒（WAF P1 E2E P1-1）。
//
// 本文件的契约（ADR-0069 §3）：
//  1. 默认根 = `/var/www/<domain>`，与 v2 策略同源；
//  2. 显式 root（site.create / clone）永远优先，本文件只决定「未指定时的默认值」；
//  3. KORE_PLUGIN_DATA 检测保留，但**不作默认根**：检测到只打一条一次性提示，
//     注明零侵入默认根（<data>/sites/<domain>）待单独策略评审；
//  4. 既有站点不做任何迁移：只读标记 outside_install + hint，搬迁走另外的方法。

const pluginDataEnv = "KORE_PLUGIN_DATA"
const installDirEnv = "KORE_INSTALL_DIR"

var pluginDataNoticeOnce sync.Once

// pluginDataNotice 是检测到 KORE_PLUGIN_DATA 时的一次性提示：只陈述当前默认根与
// 待评审事项，不承诺零侵入默认根已生效。与落盘行为解耦，便于单测逐字断言。
func pluginDataNotice(data, domain string) string {
	return fmt.Sprintf("[WARN] 检测到 %s=%s：未显式指定 root 的站点仍默认落在 %s；"+
		"零侵入默认根 %s 待单独策略评审（ADR-0069）——当前 nginx.vhost.v2 策略只允许 /var/www/，"+
		"本版本不迁移既有站点。\n",
		pluginDataEnv, data, fmt.Sprintf(defaultRoot, domain), filepath.Join(data, "sites", domain))
}

// defaultSiteRoot 返回未显式指定 root 时的默认站点根。
//
// 第二个返回值是「是否落在插件数据根内」的兼容标记：默认根恒定在 /var/www，
// 因此恒为 false；保留双返回值是为了不动非本卡写域的调用点（vhost.go / apply.go）。
func defaultSiteRoot(domain string) (string, bool) {
	if data := os.Getenv(pluginDataEnv); data != "" {
		pluginDataNoticeOnce.Do(func() {
			fmt.Fprint(os.Stderr, pluginDataNotice(data, domain))
		})
	}
	return fmt.Sprintf(defaultRoot, domain), false
}

// defaultSiteRootBase 返回未显式指定 root 时的默认**父目录**（不含域名）。
// 与 defaultSiteRoot 同源：从同一模板推导，恒为 /var/www（与 v2 策略一致）。
// 前端用它展示「新站点将落在哪里」，不在页面里写死 /var/www。
func defaultSiteRootBase() string {
	return filepath.Dir(fmt.Sprintf(defaultRoot, "domain"))
}

// mustDefaultSiteRoot 是 parseSiteState 用的单返回值包装（解析期不能返回错误）。
func mustDefaultSiteRoot(domain string) string {
	root, _ := defaultSiteRoot(domain)
	return root
}

// siteRootOutsideInstall 判断站点根是否在安装目录之外。
// 未注入 KORE_INSTALL_DIR 时无法判定，返回 false（不误报），由调用方在 hint 里保持沉默。
func siteRootOutsideInstall(root string) bool {
	install := os.Getenv(installDirEnv)
	if install == "" || root == "" {
		return false
	}
	return !withinDir(install, root)
}

// outsideInstallHint 是只读提示：只说明边界与当前策略，不承诺自动搬迁。
// 旧文案曾提示不存在的 `site.move`，且迁入安装目录本身会被 nginx.vhost.v2 拒绝，
// 因此改为指向策略评审（ADR-0069），不留假下一步。
func outsideInstallHint() string {
	return "站点根在安装目录之外（零侵入边界外）：当前 nginx.vhost.v2 策略只允许 /var/www/，" +
		"零侵入默认根待单独策略评审（ADR-0069）；本版本不自动搬迁。"
}
