package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// 站点默认根的两段契约（ADR-0069 §2/§3 + ADR-0079 R3）：
//
//  1. 未注入 KORE_INSTALL_DIR：默认根 /var/www/<domain>，与 nginx.vhost.v2 策略同源（ADR-0069 回退）；
//  2. 注入合法 KORE_INSTALL_DIR：默认根 <install>/sites/<domain>（安装内 A 圈，受控目录预置，ADR-0079 R3）；
//  3. 显式 root（site.create / clone）永远优先，本文件只决定「未指定时的默认值」；
//  4. 非法 KORE_INSTALL_DIR（相对路径 / .. / 非规范 / 控制字符 / 软链特征）安全回退 /var/www，不猜安装根；
//  5. KORE_PLUGIN_DATA 检测保留，但**不作默认根**：只打一次性提示；既有站点永不迁移。
//
// R5 真 nginx E2E 与蓝军反例通过前，默认根切换只在本插件的默认值层生效（内核目录预置由 R2 提供，
// requires_kore 下界已抬到 0.1.19）；未注入安装根的部署仍走 ADR-0069 的 /var/www 回退。

const pluginDataEnv = "KORE_PLUGIN_DATA"
const installDirEnv = "KORE_INSTALL_DIR"

var (
	pluginDataNoticeOnce sync.Once
	installDirWarnOnce   sync.Once
)

// hasControlRune 判断字符串是否含控制字符（换行 / 制表 / NUL / DEL 等）。
// 与 SDK 的 dir_provision 形状纪律同源：这类字符进路径会污染配置与审计。
func hasControlRune(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// installRootFromEnv 返回经形状校验的安装根；未注入或非法时返回空串（安全回退 /var/www）。
// 只验形状，不做文件系统解析：realpath / Lstat 收口属内核 R2 执行器，插件不猜安装目录。
func installRootFromEnv() string {
	install := os.Getenv(installDirEnv)
	if install == "" {
		return ""
	}
	if !filepath.IsAbs(install) || filepath.Clean(install) != install ||
		strings.Contains(install, "..") || strings.ContainsAny(install, `\@`) ||
		strings.Contains(install, "->") || hasControlRune(install) {
		installDirWarnOnce.Do(func() {
			fmt.Fprintf(os.Stderr, "[WARN] %s=%q 非法（须为规范化绝对路径，不得含 .. / 控制字符 / 软链特征）：忽略，默认根回退 /var/www/<domain>。\n",
				installDirEnv, install)
		})
		return ""
	}
	return install
}

// pluginDataNotice 是检测到 KORE_PLUGIN_DATA 时的一次性提示：陈述当前默认根与边界，
// 与落盘行为解耦，便于单测逐字断言（两种安装根注入状态分别给出准确说明）。
func pluginDataNotice(data, domain string) string {
	if install := installRootFromEnv(); install != "" {
		return fmt.Sprintf("[WARN] 检测到 %s=%s：已注入 %s，默认站点根为 %s（ADR-0079 R3，安装内 A 圈）；"+
			"KORE_PLUGIN_DATA 不作默认根，既有站点不迁移。\n",
			pluginDataEnv, data, installDirEnv, fmt.Sprintf(installSiteRoot, install, domain))
	}
	return fmt.Sprintf("[WARN] 检测到 %s=%s：未注入 %s，未显式指定 root 的站点仍默认落在 %s（ADR-0069 回退）；"+
		"注入后默认根为 <install>/sites/<domain>（ADR-0079 R3），既有站点不迁移。\n",
		pluginDataEnv, data, installDirEnv, fmt.Sprintf(defaultRoot, domain))
}

// defaultSiteRoot 返回未显式指定 root 时的默认站点根。
//
// 第二个返回值表示「是否落在安装根内」（新默认）：注入合法 KORE_INSTALL_DIR 时为 true，
// 未注入 / 注入非法时为 false。保留双返回值是为了不动既有调用点（apply.go / parse.go）。
func defaultSiteRoot(domain string) (string, bool) {
	if data := os.Getenv(pluginDataEnv); data != "" {
		pluginDataNoticeOnce.Do(func() {
			fmt.Fprint(os.Stderr, pluginDataNotice(data, domain))
		})
	}
	if install := installRootFromEnv(); install != "" {
		return fmt.Sprintf(installSiteRoot, install, domain), true
	}
	return fmt.Sprintf(defaultRoot, domain), false
}

// defaultSiteRootBase 返回未显式指定 root 时的默认**父目录**（不含域名）。
// 与 defaultSiteRoot 同源：注入安装根时为 <install>/sites，否则 /var/www。
// 前端用它展示「新站点将落在哪里」，不在页面里写死 /var/www。
func defaultSiteRootBase() string {
	if install := installRootFromEnv(); install != "" {
		return filepath.Join(install, "sites")
	}
	return filepath.Dir(fmt.Sprintf(defaultRoot, "domain"))
}

// mustDefaultSiteRoot 是 parseSiteState 用的单返回值包装（解析期不能返回错误）。
func mustDefaultSiteRoot(domain string) string {
	root, _ := defaultSiteRoot(domain)
	return root
}

// siteRootOutsideInstall 判断站点根是否在安装目录之外。
// 未注入（或注入非法）KORE_INSTALL_DIR 时无法判定，返回 false（不误报），由调用方保持沉默。
func siteRootOutsideInstall(root string) bool {
	install := installRootFromEnv()
	if install == "" || root == "" {
		return false
	}
	return !withinDir(install, root)
}

// outsideInstallHint 是只读提示：说明边界与当前合法默认，不承诺自动搬迁。
// 不提示不存在的 site.move：迁入安装目录需要 R2 受控目录预置，不是插件自己能做的。
func outsideInstallHint() string {
	return "站点根在安装目录之外：未注入 " + installDirEnv + " 时 /var/www/<domain> 是合法回退默认（ADR-0069）；" +
		"注入后新站默认 <install>/sites/<domain>（ADR-0079 R3，受控目录预置），既有站点不自动搬迁。"
}
