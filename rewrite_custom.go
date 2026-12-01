package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// 本文件是「自定义伪静态（rewrite）管理面」的唯一实现：站点详情 → 伪静态文本域 →
// 校验 → 受控写 → nginx -t → nginx -T marker → reload → 失败回滚。
//
// 为什么需要它：v1 的 site.setRewrite 只接受固定模板枚举（wordpress/thinkphp/…），
// 迁移过来的站点几乎都带手写 rewrite 规则，竞品 BT / 1Panel 都提供「自定义伪静态」。
//
// 两层落点（刻意分开）：
//  1. **受控产物**：`<plugin-data>/rewrite.d/kore-site-<domain>.rewrite.inc`
//     类目名 nginx.site.rewrite.d（目录/后缀/权限/上限在本文件定义一次），
//     供迁移、导出与「将来改成 include 生效」复用；
//  2. **生效面**：vhost 内联成受管块 `# >>> kore-site:rewrite-custom >>>`，
//     位置在固定 WAF include 之后、root 之前 —— 即早于本 server 内任何
//     return / rewrite（nginx 的 rewrite 模块按配置顺序执行），且不与 WAF include 冲突。
//
// 为什么生效面不是 `include`：内核内容策略 nginx.vhost.v2 只剥离**唯一固定**的
// `include /etc/nginx/conf.d/kore-waf-*.inc;`，其余 include 一律交 v1 的
// 「无条件拒绝 include」拒掉（kore/pkg/pluginapi/nginxconf.go:96 /
// nginxconf_v2.go 的 isNginxWAFP1FixedInclude 分支）。内核侧接线方案与补丁文本见
// .agents/verify/site-rewrite.md §残余/接线，本仓不跨仓改内核策略。
//
// 校验口径：白名单只放行 location / if / rewrite / return / try_files，上下文与
// 内核 nginx.vhost.v1/v2 逐条对齐（rewrite 只在 location/if、return 只在
// server/location、if 只在 location、try_files 只在 location）。维持的性质是
// 「过本校验 ⇒ 过内核策略」：插件先给可读错误，内核仍是最终闸门，nginx -t 是第四道门。

const (
	// rewriteIncClass 是受控写类目名（与内核 FileWritePrefixClasses 同命名口径：
	// <上下文>.<用途>.d）。本仓自有目录可写，因此类目在这里实现，不经内核 root_action。
	rewriteIncClass = "nginx.site.rewrite.d"
	// rewriteIncDirName 是类目目录名（相对插件私有状态目录）。
	rewriteIncDirName = "rewrite.d"
	// rewriteIncSuffix 是类目强制后缀：`.inc` 刻意不是 `.conf`——
	// conf.d 的 http include 只匹配 `*.conf`，`.inc` 不会被误加载到 http 上下文。
	rewriteIncSuffix = ".inc"
	// rewriteIncMaxBytes 是类目正文上限（协议硬顶 256 KiB 的自我收紧；32 KiB 足够
	// 覆盖 BT/1Panel 迁移过来的最长规则集，同时给内核 MaxDirectives 留足余量）。
	rewriteIncMaxBytes = 32 << 10
	// rewriteMaxLines 是行数上限（防御解析成本；100 行 > 实测最长迁移规则集）。
	rewriteMaxLines = 100
	// rewriteMaxLineRunes 是单行字符上限（正则再长也不该超过这个量级）。
	rewriteMaxLineRunes = 512
)

// rewriteIncMode 是 .inc 落盘权限：0640（属主插件、组内可读）。
// 不用 0644 的理由：该文件可能含内网路径/上游端口，能被「将来改成 include」前
// 不应给所有人读；也不改协议受控写的 0644 口径——那是宿主 conf.d 类目的事。
const rewriteIncMode os.FileMode = 0o640

// rewriteIncDirMode 是类目目录权限。
const rewriteIncDirMode os.FileMode = 0o750

// rewriteIncMu 串行化 .inc 与 vhost 的「先写产物、再改生效面、失败一起回滚」。
//
// 加锁顺序固定为 rewriteIncMu → editMu（applyEdit 内部自己拿 editMu），
// 反向不存在：applyEdit 内部不碰 .inc，因此不会死锁。
var rewriteIncMu sync.Mutex

// rewriteIncFileName 返回类目下的文件名（单层、带域名、带类目后缀）。
func rewriteIncFileName(domain string) string {
	return "kore-site-" + domain + rewriteIncSuffix
}

// rewriteIncPath 返回类目内落盘路径（目录由类目固定，domain 已过 validateDomain）。
func rewriteIncPath(stateDir, domain string) string {
	return filepath.Join(stateDir, rewriteIncDirName, rewriteIncFileName(domain))
}

// rewriteIncHeader 是 .inc 的固定头注释：说明类目、域名与「手改会被覆盖」。
func rewriteIncHeader(domain string) string {
	return "# kore-site 自定义伪静态（class: " + rewriteIncClass + "）\n" +
		"# domain: " + domain + " · 由 site.rewrite.set 生成；手改会在下次 set/remove 时整体覆盖\n"
}

// writeRewriteInc 以类目权限原子写 .inc；调用方负责持 rewriteIncMu 与失败回滚。
func writeRewriteInc(path, domain string, lines []string) error {
	if err := os.MkdirAll(filepath.Dir(path), rewriteIncDirMode); err != nil {
		return fmt.Errorf("建类目目录: %w", err)
	}
	body := rewriteIncHeader(domain) + strings.Join(lines, "\n")
	if len(lines) > 0 {
		body += "\n"
	}
	if len(body) > rewriteIncMaxBytes {
		return fmt.Errorf("类目正文 %d 字节超过上限 %d", len(body), rewriteIncMaxBytes)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".kore-site-rewrite-*.tmp")
	if err != nil {
		return fmt.Errorf("创建临时文件: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }
	if err := tmp.Chmod(rewriteIncMode); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("设置权限: %w", err)
	}
	if _, err := tmp.WriteString(body); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("写临时文件: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("同步临时文件: %w", err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return fmt.Errorf("关闭临时文件: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		cleanup()
		return fmt.Errorf("原子替换 %s: %w", path, err)
	}
	return nil
}

// incSnapshot 是 .inc 的改动前快照（失败时据此恢复原文或删除新建文件）。
type incSnapshot struct {
	path    string
	data    []byte
	existed bool
}

// snapshotRewriteInc 读取 .inc 现状；不存在不算错误（快照记 exists=false）。
func snapshotRewriteInc(path string) (incSnapshot, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return incSnapshot{path: path}, nil
	}
	if err != nil {
		return incSnapshot{}, err
	}
	return incSnapshot{path: path, data: data, existed: true}, nil
}

// restore 把 .inc 恢复成快照状态：原来存在则写回原字节，原来不存在则删除。
func (s incSnapshot) restore() error {
	if !s.existed {
		if err := os.Remove(s.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	return writeRewriteIncRaw(s.path, s.data)
}

// writeRewriteIncRaw 按类目权限原子写原始字节（恢复旧内容用，不再套头注释）。
func writeRewriteIncRaw(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".kore-site-rewrite-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }
	if err := tmp.Chmod(rewriteIncMode); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		cleanup()
		return err
	}
	return nil
}

// ---- 校验：白名单 + 上下文 + 参数形状 + 危险面 ----

// 上下文位掩码：与内核 nginxconf.go 的 nginxInServer/nginxInLocation/nginxInIf 同口径。
const (
	rwCtxServer = 1 << iota
	rwCtxLocation
	rwCtxIf
)

// customRewriteRule 是一条放行规则：允许出现的上下文、是否块指令、参数形状校验。
type customRewriteRule struct {
	contexts int
	block    bool
	validate func(args []string, line int) *pluginapi.Error
}

// customRewriteRules 是**唯一白名单**：不在表内的指令一律拒绝（含 include 的变体）。
//
// 允许面与内核 nginx.vhost.v1 的 allowlist 子集逐条对应（内核侧多出的
// root/proxy_pass/fastcgi_*/ssl_* 等由本面板自己的方法持有，伪静态不得越权）。
var customRewriteRules = map[string]customRewriteRule{
	"location":  {contexts: rwCtxServer, block: true, validate: validateLocationArgs},
	"if":        {contexts: rwCtxLocation, block: true, validate: validateIfArgs},
	"rewrite":   {contexts: rwCtxLocation | rwCtxIf, validate: validateRewriteArgs},
	"return":    {contexts: rwCtxServer | rwCtxLocation, validate: validateReturnArgs},
	"try_files": {contexts: rwCtxLocation, validate: validateTryFilesArgs},
}

// customRewriteDenied 是白名单之外**额外**逐条拒绝的危险指令，只为了让错误信息能
// 说清「为什么不行」，而不是一句「不在白名单内」。措辞与内核 DeniedNginxDirectives 同源。
var customRewriteDenied = map[string]string{
	"include":              "可读取任意 root 可读文件，并把目标文件内容带进站点配置",
	"js_include":           "加载任意 njs 脚本文件，等于在本 server 内注入代码",
	"load_module":          "加载任意 .so，等于把代码注入 root nginx 进程",
	"root":                 "站点根由建站参数 / 站点迁移持有，伪静态不得改",
	"alias":                "可把宿主任意目录映射成站点路径（越界读）",
	"proxy_pass":           "反代由 site.setProxy 持有，且与伪静态互斥（都占用 location /）",
	"fastcgi_pass":         "PHP-FPM 由 site.setPHP 持有",
	"fastcgi_param":        "FastCGI 参数由 PHP 面板持有",
	"auth_basic":           "访问控制由登录保护面板持有",
	"auth_basic_user_file": "指向宿主口令文件",
	"ssl_certificate":      "证书记录由 SSL 面板持有",
	"ssl_certificate_key":  "私钥由 SSL 面板持有",
	"access_log":           "以 root master 打开/创建任意文件（可写 /etc/cron.d 等）",
	"error_log":            "同 access_log：以 root master 创建/截断任意文件",
	"server":               "每个 vhost 只允许一个 server 块（防 default_server 抢占，红队 R6）",
	"listen":               "监听端口由建站参数 / SSL 面板持有",
	"server_name":          "域名由建站参数持有",
	"index":                "默认文档由 site.setIndex 持有",
	"user":                 "进程身份不可由站点配置改",
	"worker_processes":     "仅 main 上下文合法",
	"env":                  "仅 main 上下文合法",
	"http":                 "仅 main 上下文合法",
	"stream":               "仅 main 上下文合法",
	"upstream":             "仅 http 上下文合法",
	"map":                  "仅 http 上下文合法",
	"types":                "仅 http 上下文合法",
	"resolver":             "DNS 解析不可由站点配置改",
	"mirror":               "镜像请求可把本站流量导出到外部主机",
	"dav_methods":          "WebDAV 写面，等于给站点开文件写入口",
	"perl":                 "嵌入 Perl 解释器",
	"lua_package_path":     "加载任意 Lua 模块路径",
	"set_by_lua_block":     "在本 server 内执行 Lua 代码",
	"content_by_lua_block": "在本 server 内执行 Lua 代码",
}

// customRewriteDeniedPrefixes 是前缀拒绝（Lua / Perl / njs 全家桶一次覆盖）。
var customRewriteDeniedPrefixes = []string{"lua_", "perl_", "js_", "njs_"}

// 参数形状用的字符集：与内核 nginxconf.go:562/564 逐字同值（改一处必须同步另一处）。
var (
	rwURIPattern    = regexp.MustCompile(`^/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]*$`)
	rwTokenPattern  = regexp.MustCompile("^[A-Za-z0-9._~:/?#\\[\\]@!$&'()*+,;=%^|\\-\\\\ ]+$")
	rwStatusPattern = regexp.MustCompile(`^[1-5][0-9]{2}$`)
	// rwFSRootPattern 是**绝对文件系统路径**的形状（/etc、/var、/root …）。
	// 它与 URI 路径（/index.php、/news/）必须分开判：rewrite 的目标天生以 / 开头，
	// 一刀切拒绝 "/" 会让伪静态整个不可用；真正的越界面是文件系统根目录前缀。
	rwFSRootPattern = regexp.MustCompile(`^/(etc|usr|var|proc|sys|dev|run|tmp|root|home|opt|srv|mnt|media|boot|lib|lib64|bin|sbin)(/|$)`)
)

// validateCustomRewrite 把用户文本校验成「可渲染的受管块行」。
//
// 返回的 lines 保留用户缩进（只去行尾空白），空行归零、首尾空行裁掉——
// 这样 get 回读与用户输入一致，重渲染逐字节稳定（幂等）。
func validateCustomRewrite(text string) ([]string, *pluginapi.Error) {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	if !utf8.ValidString(text) {
		return nil, invalidParam("rewrite 文本必须是合法 UTF-8")
	}
	if len(text) > rewriteIncMaxBytes {
		return nil, invalidParam(fmt.Sprintf("rewrite 文本 %d 字节超过上限 %d 字节", len(text), rewriteIncMaxBytes))
	}
	rawLines := strings.Split(text, "\n")
	if len(rawLines) > rewriteMaxLines {
		return nil, invalidParam(fmt.Sprintf("rewrite 文本 %d 行超过上限 %d 行", len(rawLines), rewriteMaxLines))
	}
	var (
		lines      []string
		stack      []string
		locations  = map[string]int{}
		serverLine int
	)
	for index, raw := range rawLines {
		lineNo := index + 1
		line := strings.TrimRight(raw, " \t")
		if utf8.RuneCountInString(line) > rewriteMaxLineRunes {
			return nil, invalidParam(fmt.Sprintf("第 %d 行超过 %d 字符", lineNo, rewriteMaxLineRunes))
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			lines = append(lines, "")
			continue
		}
		if strings.HasPrefix(trimmed, "#") {
			lines = append(lines, line)
			continue
		}
		tokens, perr := tokenizeCustomRewriteLine(trimmed, lineNo)
		if perr != nil {
			return nil, perr
		}
		if len(tokens) == 0 {
			lines = append(lines, line)
			continue
		}
		if tokens[0] == "}" {
			if len(tokens) != 1 {
				return nil, invalidParam(fmt.Sprintf("第 %d 行：} 必须独占一行", lineNo))
			}
			if len(stack) == 0 {
				return nil, invalidParam(fmt.Sprintf("第 %d 行：多余的 }", lineNo))
			}
			stack = stack[:len(stack)-1]
			lines = append(lines, line)
			continue
		}
		// 块符号只能出现在行尾（`… {`）或独占一行（`}`）；出现在中间说明一行写了多条指令。
		for _, token := range tokens[:len(tokens)-1] {
			if token == "{" || token == "}" {
				return nil, invalidParam(fmt.Sprintf("第 %d 行：一行只允许一条指令（块符号 { } 必须在行尾或独占一行）", lineNo))
			}
		}
		block := tokens[len(tokens)-1] == "{"
		if !block && tokens[len(tokens)-1] != ";" {
			return nil, invalidParam(fmt.Sprintf("第 %d 行：指令必须以 ; 或 { 结尾（当前 %q）", lineNo, line))
		}
		name := tokens[0]
		args := tokens[1 : len(tokens)-1]
		context := customRewriteContext(stack, serverLine, lineNo)
		if context == 0 {
			return nil, invalidParam(fmt.Sprintf("第 %d 行：结构不合法（%s 未闭合）", lineNo, strings.Join(stack, ">")))
		}
		if perr := checkCustomRewriteDirective(name, args, context, lineNo); perr != nil {
			return nil, perr
		}
		if perr := checkCustomRewritePaths(args, lineNo); perr != nil {
			return nil, perr
		}
		rule := customRewriteRules[name]
		if rule.block {
			if len(stack) == 0 {
				serverLine = lineNo
			}
			stack = append(stack, name)
			if name == "location" {
				key := strings.Join(args, " ")
				locations[key]++
			}
		}
		lines = append(lines, line)
	}
	if len(stack) != 0 {
		return nil, invalidParam("rewrite 文本结构不合法：" + strings.Join(stack, ">") + " 块未闭合")
	}
	// 裁掉首尾空行：渲染与回读都稳定，不因用户在末尾多敲一个回车而变化。
	for len(lines) > 0 && strings.TrimSpace(lines[0]) == "" {
		lines = lines[1:]
	}
	for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) == 0 {
		return nil, nil
	}
	return lines, nil
}

// customRewriteContext 依据块栈推导当前行的上下文；未知嵌套返回 0（调用方报错）。
func customRewriteContext(stack []string, serverLine, lineNo int) int {
	switch len(stack) {
	case 0:
		return rwCtxServer
	case 1:
		if stack[0] == "location" {
			return rwCtxLocation
		}
	case 2:
		if stack[0] == "location" && stack[1] == "if" {
			return rwCtxIf
		}
	}
	return 0
}

// checkCustomRewriteDirective 判指令是否放行、上下文是否合法、参数形状是否合规。
func checkCustomRewriteDirective(name string, args []string, context, lineNo int) *pluginapi.Error {
	if reason, ok := customRewriteDenied[name]; ok {
		return invalidParam(fmt.Sprintf("第 %d 行：拒绝 %s —— %s", lineNo, name, reason))
	}
	for _, prefix := range customRewriteDeniedPrefixes {
		if strings.HasPrefix(name, prefix) {
			return invalidParam(fmt.Sprintf("第 %d 行：拒绝 %s —— %s* 指令族（可执行代码注入面）", lineNo, name, prefix))
		}
	}
	rule, ok := customRewriteRules[name]
	if !ok {
		return invalidParam(fmt.Sprintf("第 %d 行：%s 不在伪静态白名单内（只允许 location / if / rewrite / return / try_files）",
			lineNo, name))
	}
	if rule.contexts&context == 0 {
		return invalidParam(fmt.Sprintf("第 %d 行：%s 不允许出现在 %s 内（伪静态只支持 server 级 location/return、location 内 if/rewrite/return/try_files、if 内 rewrite）",
			lineNo, name, customRewriteContextName(context)))
	}
	return rule.validate(args, lineNo)
}

// customRewriteContextName 返回上下文中文名（错误信息用）。
func customRewriteContextName(context int) string {
	switch context {
	case rwCtxServer:
		return "server"
	case rwCtxLocation:
		return "location"
	case rwCtxIf:
		return "if"
	default:
		return "未知上下文"
	}
}

// checkCustomRewritePaths 拒绝**绝对文件系统路径**与路径穿越（本面板的核心安全边界）。
func checkCustomRewritePaths(args []string, lineNo int) *pluginapi.Error {
	for _, arg := range args {
		if strings.Contains(arg, "..") {
			return invalidParam(fmt.Sprintf("第 %d 行：参数 %q 含路径穿越（..），已拒绝", lineNo, arg))
		}
		if rwFSRootPattern.MatchString(arg) {
			return invalidParam(fmt.Sprintf("第 %d 行：参数 %q 是绝对文件系统路径，伪静态只允许 URI（以 / 开头的站点内路径）", lineNo, arg))
		}
	}
	return nil
}

// validateLocationArgs 校验 location 参数：1 项为前缀路径，2 项为「修饰符 + 路径/正则」。
// 与内核 nginxconf.go checkLocationArgs 同口径（修饰符只允许 = ^~ ~ ~*）。
func validateLocationArgs(args []string, lineNo int) *pluginapi.Error {
	if len(args) == 0 || len(args) > 2 {
		return invalidParam(fmt.Sprintf("第 %d 行：location 应为 [修饰符] <path|regex>", lineNo))
	}
	if len(args) == 1 {
		return checkCustomLocationPath(args[0], lineNo)
	}
	switch args[0] {
	case "=", "^~":
		return checkCustomLocationPath(args[1], lineNo)
	case "~", "~*":
		if utf8.RuneCountInString(args[1]) > 256 {
			return invalidParam(fmt.Sprintf("第 %d 行：location 正则超过 256 字符", lineNo))
		}
		if !rwTokenPattern.MatchString(args[1]) {
			return invalidParam(fmt.Sprintf("第 %d 行：location 正则含非法字符 %q", lineNo, args[1]))
		}
		return nil
	default:
		return invalidParam(fmt.Sprintf("第 %d 行：location 修饰符 %q 不在 {=, ^~, ~, ~*} 内", lineNo, args[0]))
	}
}

// checkCustomLocationPath 校验前缀式 location 路径。
func checkCustomLocationPath(value string, lineNo int) *pluginapi.Error {
	if !strings.HasPrefix(value, "/") {
		return invalidParam(fmt.Sprintf("第 %d 行：location 路径必须以 / 开头：%q", lineNo, value))
	}
	if !rwURIPattern.MatchString(value) {
		return invalidParam(fmt.Sprintf("第 %d 行：location 路径含非法字符：%q", lineNo, value))
	}
	return nil
}

// validateIfArgs 只放行规范形态 `(!-e $request_filename)`（两个 token、不加引号）。
// 与内核 nginxconf.go blockContext："if 条件只允许未加引号的两个 token" 同口径。
func validateIfArgs(args []string, lineNo int) *pluginapi.Error {
	if len(args) != 2 || args[0] != "(!-e" || args[1] != "$request_filename)" {
		return invalidParam(fmt.Sprintf(`第 %d 行：if 条件只允许未加引号的两个 token "(!-e" + "$request_filename)"（当前 %d 项：%q）`,
			lineNo, len(args), args))
	}
	return nil
}

// validateReturnArgs 校验 return：<code> [target]，单参数只允许 4xx/5xx，带目标只允许跳转码。
// 与内核 nginxconf.go checkReturn 同口径。
func validateReturnArgs(args []string, lineNo int) *pluginapi.Error {
	if len(args) == 0 || len(args) > 2 {
		return invalidParam(fmt.Sprintf("第 %d 行：return 参数应为 <code> [target]", lineNo))
	}
	if !rwStatusPattern.MatchString(args[0]) {
		return invalidParam(fmt.Sprintf("第 %d 行：return 状态码 %q 不是三位数字", lineNo, args[0]))
	}
	if len(args) == 1 {
		code := args[0]
		if code[0] != '4' && code[0] != '5' {
			return invalidParam(fmt.Sprintf("第 %d 行：单参数 return 只允许 4xx/5xx（跳转必须给目标）", lineNo))
		}
		return nil
	}
	switch args[0] {
	case "301", "302", "303", "307", "308":
	default:
		return invalidParam(fmt.Sprintf("第 %d 行：带目标的 return 只允许 301/302/303/307/308", lineNo))
	}
	target := args[1]
	if !strings.HasPrefix(target, "http://") && !strings.HasPrefix(target, "https://") &&
		!strings.HasPrefix(target, "$scheme://") && !strings.HasPrefix(target, "/") {
		return invalidParam(fmt.Sprintf("第 %d 行：跳转目标必须以 http(s)://、$scheme:// 或 / 开头：%q", lineNo, target))
	}
	if !rwTokenPattern.MatchString(target) {
		return invalidParam(fmt.Sprintf("第 %d 行：跳转目标含非法字符：%q", lineNo, target))
	}
	return nil
}

// validateRewriteArgs 校验 rewrite <regex> <replacement> [flag]。
// 与内核 nginxconf.go checkRewrite 同口径。
func validateRewriteArgs(args []string, lineNo int) *pluginapi.Error {
	if len(args) < 2 || len(args) > 3 {
		return invalidParam(fmt.Sprintf("第 %d 行：rewrite 参数应为 <regex> <replacement> [flag]", lineNo))
	}
	if utf8.RuneCountInString(args[0]) > 256 {
		return invalidParam(fmt.Sprintf("第 %d 行：rewrite 正则超过 256 字符", lineNo))
	}
	if !rwTokenPattern.MatchString(args[0]) {
		return invalidParam(fmt.Sprintf("第 %d 行：rewrite 正则含非法字符：%q", lineNo, args[0]))
	}
	replacement := args[1]
	if !strings.HasPrefix(replacement, "/") && !strings.HasPrefix(replacement, "$") &&
		!strings.HasPrefix(replacement, "http://") && !strings.HasPrefix(replacement, "https://") {
		return invalidParam(fmt.Sprintf("第 %d 行：rewrite 目标必须以 /、$ 或 http(s):// 开头：%q", lineNo, replacement))
	}
	if !rwTokenPattern.MatchString(replacement) {
		return invalidParam(fmt.Sprintf("第 %d 行：rewrite 目标含非法字符：%q", lineNo, replacement))
	}
	if len(args) == 3 {
		switch args[2] {
		case "last", "break", "redirect", "permanent":
		default:
			return invalidParam(fmt.Sprintf("第 %d 行：rewrite flag %q 不在 {last, break, redirect, permanent} 内", lineNo, args[2]))
		}
	}
	return nil
}

// validateTryFilesArgs 校验 try_files 候选：$uri 形态、/URI 或 =状态码。
// 与内核 nginxconf.go checkTryFiles 同口径。
func validateTryFilesArgs(args []string, lineNo int) *pluginapi.Error {
	if len(args) == 0 || len(args) > 16 {
		return invalidParam(fmt.Sprintf("第 %d 行：try_files 参数应为 1–16 个候选", lineNo))
	}
	for _, candidate := range args {
		switch {
		case candidate == "$uri" || candidate == "$uri/" || candidate == "$uri/index.html":
			continue
		case strings.HasPrefix(candidate, "="):
			code := strings.TrimPrefix(candidate, "=")
			if !rwStatusPattern.MatchString(code) || (code[0] != '4' && code[0] != '5') {
				return invalidParam(fmt.Sprintf("第 %d 行：try_files fallback %q 必须是 4xx/5xx 三位状态码", lineNo, candidate))
			}
		case strings.HasPrefix(candidate, "/"):
			if !rwURIPattern.MatchString(candidate) {
				return invalidParam(fmt.Sprintf("第 %d 行：try_files 候选 %q 含非法字符", lineNo, candidate))
			}
		default:
			return invalidParam(fmt.Sprintf("第 %d 行：try_files 候选 %q 既不是 $uri 形式、也不是 /URI 或 =状态码", lineNo, candidate))
		}
	}
	return nil
}

// tokenizeCustomRewriteLine 把一行切成 token：`;` `{` `}` 在 token 起始处是独立 token，
// 出现在 token 中间时按 nginx 语义算作 token 的一部分（正则量词 `{2,3}` 靠这条存活）。
func tokenizeCustomRewriteLine(line string, lineNo int) ([]string, *pluginapi.Error) {
	var (
		tokens  []string
		current strings.Builder
		quote   rune
	)
	flush := func() {
		if current.Len() == 0 {
			return
		}
		tokens = append(tokens, current.String())
		current.Reset()
	}
	for _, r := range line {
		if quote != 0 {
			if r == quote {
				quote = 0
				continue
			}
			current.WriteRune(r)
			continue
		}
		switch r {
		case '"', '\'':
			quote = r
		case '#':
			// 注释只从 token 起始处开始（`#` 出现在 token 内按普通字符处理）。
			if current.Len() == 0 {
				flush()
				return tokens, nil
			}
			current.WriteRune(r)
		case ' ', '\t':
			flush()
		case ';':
			// `;` 永远是 token 终止符（指令结尾），从不属于参数。
			flush()
			tokens = append(tokens, ";")
		case '{', '}':
			// `{` / `}` 只在 token 起始处是独立 token（块起始/结束）；
			// 出现在 token 中间时按 nginx 语义算 token 的一部分（正则量词 `{2,3}` 靠这条存活）。
			if current.Len() == 0 {
				tokens = append(tokens, string(r))
				continue
			}
			current.WriteRune(r)
		default:
			current.WriteRune(r)
		}
	}
	if quote != 0 {
		return nil, invalidParam(fmt.Sprintf("第 %d 行：引号未闭合", lineNo))
	}
	flush()
	return tokens, nil
}

// hasCustomRootLocation 判断自定义文本是否自带前缀式 `location /`（或 `location ^~ /`）。
//
// 它决定渲染时是否再生成默认的 `location / { try_files … =404; }`：两者同槽位，
// 同时存在会让 nginx -t 报 duplicate location "/"。`location = /` 是精确匹配，
// 与默认前缀块不冲突，因此不算。
func hasCustomRootLocation(lines []string) bool {
	for _, line := range lines {
		tokens, perr := tokenizeCustomRewriteLine(strings.TrimSpace(line), 0)
		if perr != nil || len(tokens) == 0 || tokens[0] != "location" {
			continue
		}
		args := tokens[1:]
		if len(args) > 0 && args[len(args)-1] == "{" {
			args = args[:len(args)-1]
		}
		if len(args) == 1 && args[0] == "/" {
			return true
		}
		if len(args) == 2 && args[0] == "^~" && args[1] == "/" {
			return true
		}
	}
	return false
}

// ---- 方法实现 ----

// customRewriteParams 是 site.rewrite.set 入参。
type customRewriteParams struct {
	Domain string `json:"domain"`
	Text   string `json:"text"`
}

// customRewriteIncInfo 是三个方法共用的 .inc 落点信息。
type customRewriteIncInfo struct {
	IncPath  string `json:"inc_path"`
	IncClass string `json:"inc_class"`
	// Included=false 表示生效面是 vhost 受管块内联，.inc 是受控产物（迁移/导出），
	// 不是 include 目标——前端据此说明「为什么 vhost 里看不到 include 行」。
	Included bool `json:"included"`
}

// customRewriteGetResult 是 site.rewrite.get 结果。
type customRewriteGetResult struct {
	customRewriteIncInfo
	Domain       string `json:"domain"`
	VHostPath    string `json:"vhost_path"`
	Text         string `json:"text"`
	Lines        int    `json:"lines"`
	Bytes        int    `json:"bytes"`
	Present      bool   `json:"present"`
	Enabled      bool   `json:"enabled"`
	RootLocation bool   `json:"root_location"`
}

// customRewriteSetResult 是 site.rewrite.set 结果。
type customRewriteSetResult struct {
	applyResult
	customRewriteIncInfo
	Lines        int  `json:"lines"`
	Bytes        int  `json:"bytes"`
	RootLocation bool `json:"root_location"`
	ProxyCleared bool `json:"proxy_cleared"`
}

// customRewriteRemoveResult 是 site.rewrite.remove 结果。
type customRewriteRemoveResult struct {
	applyResult
	customRewriteIncInfo
	Removed bool `json:"removed"`
}

// setCustomRewriteHandler 写入自定义伪静态：受控 .inc → vhost 重渲染 → 四道门 → 失败一起回滚。
func setCustomRewriteHandler(svc *siteService, raw json.RawMessage) (any, *pluginapi.Error) {
	p, perr := decodeParams[customRewriteParams](raw)
	if perr != nil {
		return nil, perr
	}
	if perr := validateDomain(p.Domain); perr != nil {
		return nil, perr
	}
	lines, perr := validateCustomRewrite(p.Text)
	if perr != nil {
		return nil, perr
	}
	if len(lines) == 0 {
		return nil, invalidParam("rewrite 文本为空：清空请用 site.rewrite.remove")
	}
	rootLocation := hasCustomRootLocation(lines)
	incPath := rewriteIncPath(svc.store.stateDir(), p.Domain)

	rewriteIncMu.Lock()
	defer rewriteIncMu.Unlock()
	prevInc, err := snapshotRewriteInc(incPath)
	if err != nil {
		return nil, internalErr("读取伪静态 .inc 失败: " + err.Error())
	}
	if err := writeRewriteInc(incPath, p.Domain, lines); err != nil {
		return nil, internalErr("写伪静态 .inc 失败: " + err.Error())
	}

	var proxyCleared bool
	res, _, perr := svc.applyEditWith(p.Domain, func(st *siteState) *pluginapi.Error {
		if rootLocation && st.Rewrite != rewriteNone {
			return invalidParam("自定义伪静态已含 location /，与模板 " + st.Rewrite +
				" 的 location / 冲突：请先 site.setRewrite template=none")
		}
		if rootLocation && st.Proxy != nil {
			st.Proxy = nil
			proxyCleared = true
		}
		st.RewriteCustom = lines
		return nil
	}, func() *pluginapi.Error { return verifyCustomRewriteLoaded(svc.runner, p.Domain) })
	if perr != nil {
		if rbErr := prevInc.restore(); rbErr != nil {
			return nil, internalErr(fmt.Sprintf(
				"vhost 应用失败且回滚 .inc 失败: %v（原始错误: %s/%s）", rbErr, perr.Code, perr.Message))
		}
		return nil, perr
	}
	return customRewriteSetResult{
		applyResult: res,
		customRewriteIncInfo: customRewriteIncInfo{
			IncPath: incPath, IncClass: rewriteIncClass, Included: false,
		},
		Lines:        len(lines),
		Bytes:        len(strings.Join(lines, "\n")),
		RootLocation: rootLocation,
		ProxyCleared: proxyCleared,
	}, nil
}

// getCustomRewriteHandler 读回自定义伪静态文本（从 vhost 受管块解析，不跑 nginx）。
func getCustomRewriteHandler(svc *siteService, raw json.RawMessage) (any, *pluginapi.Error) {
	p, perr := decodeParams[siteDomainParams](raw)
	if perr != nil {
		return nil, perr
	}
	if perr := validateDomain(p.Domain); perr != nil {
		return nil, perr
	}
	st, enabled, perr := readSiteState(p.Domain)
	if perr != nil {
		return nil, perr
	}
	text := strings.Join(st.RewriteCustom, "\n")
	return customRewriteGetResult{
		customRewriteIncInfo: customRewriteIncInfo{
			IncPath:  rewriteIncPath(svc.store.stateDir(), p.Domain),
			IncClass: rewriteIncClass,
			Included: false,
		},
		Domain:       p.Domain,
		VHostPath:    vhostPath(p.Domain),
		Text:         text,
		Lines:        len(st.RewriteCustom),
		Bytes:        len(text),
		Present:      len(st.RewriteCustom) > 0,
		Enabled:      enabled,
		RootLocation: hasCustomRootLocation(st.RewriteCustom),
	}, nil
}

// verifyCustomRewriteLoaded 是四道门的第三道：`nginx -T` 里必须同时看到
// 本域名的 server_name 与自定义伪静态受管块标记。
//
// 口径与 v2 升级第三门一致：dump 不可用（未执行/失败/空输出，例如单测里的假命令）
// 一律视为**不可判定**，不据此回滚——「没测」不能被说成「测挂」，但也不能当作通过。
// 只有 dump 真的非空、却看不到标记时，才判定「写对了但没上」并回滚。
func verifyCustomRewriteLoaded(runner *nginxRunner, domain string) *pluginapi.Error {
	dump := runner.runDump()
	if !dump.ran || dump.err != nil || strings.TrimSpace(dump.output) == "" {
		return nil
	}
	marker := beginMarker(blockKeyRewriteCustom)
	if !strings.Contains(dump.output, marker) {
		return &pluginapi.Error{
			Code: pluginapi.E_CONFLICT,
			Message: "nginx -T 未包含伪静态受管块标记 " + marker +
				"：配置已写入但未被加载（检查 conf.d 是否被 include、站点是否停用），已回滚",
		}
	}
	if !strings.Contains(dump.output, "server_name "+domain+";") {
		return &pluginapi.Error{
			Code:    pluginapi.E_CONFLICT,
			Message: "nginx -T 未包含 server_name " + domain + ";：该站点未被加载，已回滚",
		}
	}
	return nil
}

// removeCustomRewriteHandler 清空自定义伪静态：删 .inc + 去掉 vhost 受管块，失败一起回滚。
func removeCustomRewriteHandler(svc *siteService, raw json.RawMessage) (any, *pluginapi.Error) {
	p, perr := decodeParams[siteDomainParams](raw)
	if perr != nil {
		return nil, perr
	}
	if perr := validateDomain(p.Domain); perr != nil {
		return nil, perr
	}
	incPath := rewriteIncPath(svc.store.stateDir(), p.Domain)
	rewriteIncMu.Lock()
	defer rewriteIncMu.Unlock()
	prevInc, err := snapshotRewriteInc(incPath)
	if err != nil {
		return nil, internalErr("读取伪静态 .inc 失败: " + err.Error())
	}
	removed := prevInc.existed
	res, _, perr := svc.applyEdit(p.Domain, func(st *siteState) *pluginapi.Error {
		if len(st.RewriteCustom) > 0 {
			removed = true
		}
		st.RewriteCustom = nil
		return nil
	})
	if perr != nil {
		return nil, perr
	}
	if err := os.Remove(incPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, internalErr(fmt.Sprintf(
			"vhost 已清空但删除伪静态 .inc 失败（下次 set 会覆盖）: %v", err))
	}
	return customRewriteRemoveResult{
		applyResult: res,
		customRewriteIncInfo: customRewriteIncInfo{
			IncPath: incPath, IncClass: rewriteIncClass, Included: false,
		},
		Removed: removed,
	}, nil
}
