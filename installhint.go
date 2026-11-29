package main

import (
	"os"
	"strings"
)

// nginx 未安装时给用户一条**可复制**的安装命令（P1 三选一之一）。
//
// 为什么由后端识别：前端读不到宿主 /etc/os-release，若在 JS 里猜包管理器，
// 在非 Debian 系机器上会给出跑不通的命令——那是另一种「静默失败」。
// 识别不出来时返回空串，前端只显示「请按发行版安装 nginx」，不编造命令。
const osReleasePath = "/etc/os-release"

// nginxInstallCommand 读宿主发行版信息并返回 nginx 安装命令；读不到/识别不出返回 ""。
func nginxInstallCommand() string {
	raw, err := os.ReadFile(osReleasePath)
	if err != nil {
		return ""
	}
	return installCommandForOSRelease(string(raw))
}

// installCommandForOSRelease 是纯函数：从 os-release 文本推导安装命令（便于单测）。
// 只覆盖常见发行版家族；未知家族返回空串（宁可不给命令，也不猜错）。
func installCommandForOSRelease(release string) string {
	for _, id := range osReleaseIDs(release) {
		switch id {
		case "debian", "ubuntu", "linuxmint", "raspbian", "kali", "pop", "elementary":
			return "sudo apt-get update && sudo apt-get install -y nginx"
		case "fedora", "rhel", "centos", "rocky", "almalinux", "ol":
			return "sudo dnf install -y nginx"
		case "alpine":
			return "sudo apk add --no-cache nginx"
		case "arch", "manjaro", "endeavouros":
			return "sudo pacman -S --noconfirm nginx"
		case "opensuse", "opensuse-leap", "opensuse-tumbleweed", "sles":
			return "sudo zypper install -y nginx"
		}
	}
	return ""
}

// osReleaseIDs 返回 ID 与 ID_LIKE 里出现的发行版标识（ID 优先，去重保序）。
func osReleaseIDs(release string) []string {
	var ids []string
	seen := make(map[string]bool)
	add := func(v string) {
		v = strings.ToLower(strings.TrimSpace(v))
		if v != "" && !seen[v] {
			seen[v] = true
			ids = append(ids, v)
		}
	}
	for _, line := range strings.Split(release, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "ID="):
			add(unquoteOSReleaseValue(strings.TrimPrefix(line, "ID=")))
		case strings.HasPrefix(line, "ID_LIKE="):
			for _, v := range strings.Fields(unquoteOSReleaseValue(strings.TrimPrefix(line, "ID_LIKE="))) {
				add(v)
			}
		}
	}
	return ids
}

// unquoteOSReleaseValue 去掉 os-release 值两端的单/双引号（标准允许带引号）。
func unquoteOSReleaseValue(raw string) string {
	raw = strings.TrimSpace(raw)
	if len(raw) >= 2 {
		if (raw[0] == '"' && raw[len(raw)-1] == '"') || (raw[0] == '\'' && raw[len(raw)-1] == '\'') {
			return raw[1 : len(raw)-1]
		}
	}
	return raw
}
