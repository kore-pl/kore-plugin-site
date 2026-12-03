package main

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// 伪静态迁移文本的规范化与白名单校验（原内核 siteimport_rewrite.go 的业务语义）。
// 内核只负责读取源面板文件；「什么规则可迁移」由 site 插件判定。

const (
	rewriteImportMaxBytes     = 32 << 10
	rewriteImportMaxLines     = 100
	rewriteImportMaxLineRunes = 512
	rewriteImportMaxIssues    = 20
)

// migrateRewriteIssue 是一条不可迁移原因（带行号，前端可直接定位）。
type migrateRewriteIssue struct {
	Line   int    `json:"line"`
	Reason string `json:"reason"`
	Hint   string `json:"hint,omitempty"`
}

// normalizeRewriteNewlines 统一换行（与 site 插件 validateCustomRewrite 同口径）。
func normalizeRewriteNewlines(text string) string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	return text
}

// normalizeRewriteText 是回读比对用的规范化：统一换行、去行尾空白、裁掉首尾空行。
// 与 site 插件 validateCustomRewrite 的落盘形态一致（重复应用是幂等的）。
func normalizeRewriteText(text string) string {
	lines := strings.Split(normalizeRewriteNewlines(text), "\n")
	for i := range lines {
		lines[i] = strings.TrimRight(lines[i], " \t")
	}
	for len(lines) > 0 && strings.TrimSpace(lines[0]) == "" {
		lines = lines[1:]
	}
	for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) == 0 {
		return ""
	}
	return strings.Join(lines, "\n")
}

// countRewriteLines 返回规范化后的行数（空文本为 0）。
func countRewriteLines(text string) int {
	norm := normalizeRewriteText(text)
	if norm == "" {
		return 0
	}
	return strings.Count(norm, "\n") + 1
}

// ── 白名单校验（与 rewrite_custom.go 同口径）──────────────────────────────
// 上下文位掩码复用 rewrite_custom.go 的 rwCtxServer / rwCtxLocation / rwCtxIf，
// 同一套伪静态语义只保留一份定义。

type migrateRewriteRule struct {
	contexts int
	block    bool
	validate func(args []string, lineNo int) string
}

// migrateRewriteRules 是唯一白名单：location / if / rewrite / return / try_files。
var migrateRewriteRules = map[string]migrateRewriteRule{
	"location":  {contexts: rwCtxServer, block: true, validate: validateMigrateLocationArgs},
	"if":        {contexts: rwCtxLocation, block: true, validate: validateMigrateIfArgs},
	"rewrite":   {contexts: rwCtxLocation | rwCtxIf, validate: validateMigrateRewriteArgs},
	"return":    {contexts: rwCtxServer | rwCtxLocation, validate: validateMigrateReturnArgs},
	"try_files": {contexts: rwCtxLocation, validate: validateMigrateTryFilesArgs},
}

// migrateRewriteDenied 是白名单之外额外逐条拒绝的危险指令（只为给可读原因）。
var migrateRewriteDenied = map[string]string{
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
	"server":               "每个 vhost 只允许一个 server 块（防 default_server 抢占）",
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

// migrateRewriteDeniedPrefixes 是前缀拒绝（Lua / Perl / njs 全家桶一次覆盖）。
var migrateRewriteDeniedPrefixes = []string{"lua_", "perl_", "js_", "njs_"}

var (
	migrateRewriteURIPattern    = regexp.MustCompile(`^/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]*$`)
	migrateRewriteTokenPattern  = regexp.MustCompile("^[A-Za-z0-9._~:/?#\\[\\]@!$&'()*+,;=%^|\\-\\\\ ]+$")
	migrateRewriteStatusPattern = regexp.MustCompile(`^[1-5][0-9]{2}$`)
	migrateRewriteFSRootPattern = regexp.MustCompile(`^/(etc|usr|var|proc|sys|dev|run|tmp|root|home|opt|srv|mnt|media|boot|lib|lib64|bin|sbin)(/|$)`)
)

// validateMigrateRewrite 把用户文本校验成「可渲染的受管块行」，并返回逐条可读原因。
// 返回的 lines 保留缩进、只去行尾空白、裁掉首尾空行（与插件落盘形态一致）。
func validateMigrateRewrite(text string) ([]string, []migrateRewriteIssue) {
	var issues []migrateRewriteIssue
	addIssue := func(line int, reason string) {
		if len(issues) >= rewriteImportMaxIssues {
			return
		}
		issues = append(issues, migrateRewriteIssue{
			Line: line, Reason: reason,
			Hint: "只能写 location / if / rewrite / return / try_files；涉及站点根、反代、证书、日志请用站点详情对应设置项。",
		})
	}
	text = normalizeRewriteNewlines(text)
	if !utf8.ValidString(text) {
		addIssue(0, "伪静态文本不是合法 UTF-8")
		return nil, issues
	}
	if len(text) > rewriteImportMaxBytes {
		addIssue(0, fmt.Sprintf("伪静态文本 %d 字节超过上限 %d 字节", len(text), rewriteImportMaxBytes))
	}
	rawLines := strings.Split(text, "\n")
	if len(rawLines) > rewriteImportMaxLines {
		addIssue(0, fmt.Sprintf("伪静态文本 %d 行超过上限 %d 行", len(rawLines), rewriteImportMaxLines))
	}
	var (
		lines []string
		stack []string
	)
	for index, raw := range rawLines {
		lineNo := index + 1
		line := strings.TrimRight(raw, " \t")
		if utf8.RuneCountInString(line) > rewriteImportMaxLineRunes {
			addIssue(lineNo, fmt.Sprintf("第 %d 行超过 %d 字符", lineNo, rewriteImportMaxLineRunes))
			continue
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
		tokens, reason := tokenizeMigrateRewriteLine(trimmed, lineNo)
		if reason != "" {
			addIssue(lineNo, reason)
			continue
		}
		if len(tokens) == 0 {
			lines = append(lines, line)
			continue
		}
		if tokens[0] == "}" {
			if len(tokens) != 1 {
				addIssue(lineNo, fmt.Sprintf("第 %d 行：} 必须独占一行", lineNo))
				continue
			}
			if len(stack) == 0 {
				addIssue(lineNo, fmt.Sprintf("第 %d 行：多余的 }", lineNo))
				continue
			}
			stack = stack[:len(stack)-1]
			lines = append(lines, line)
			continue
		}
		badBlock := false
		for _, token := range tokens[:len(tokens)-1] {
			if token == "{" || token == "}" {
				addIssue(lineNo, fmt.Sprintf("第 %d 行：一行只允许一条指令（块符号 { } 必须在行尾或独占一行）", lineNo))
				badBlock = true
				break
			}
		}
		if badBlock {
			continue
		}
		block := tokens[len(tokens)-1] == "{"
		if !block && tokens[len(tokens)-1] != ";" {
			addIssue(lineNo, fmt.Sprintf("第 %d 行：指令必须以 ; 或 { 结尾", lineNo))
			continue
		}
		name := tokens[0]
		args := tokens[1 : len(tokens)-1]
		context := migrateRewriteContext(stack)
		if context == 0 {
			addIssue(lineNo, fmt.Sprintf("第 %d 行：结构不合法（%s 未闭合）", lineNo, strings.Join(stack, ">")))
			continue
		}
		if reason := checkMigrateRewriteDirective(name, args, context, lineNo); reason != "" {
			addIssue(lineNo, reason)
			continue
		}
		if reason := checkMigrateRewritePaths(args, lineNo); reason != "" {
			addIssue(lineNo, reason)
			continue
		}
		rule := migrateRewriteRules[name]
		if rule.block {
			stack = append(stack, name)
		}
		lines = append(lines, line)
	}
	if len(stack) != 0 {
		addIssue(len(rawLines), "伪静态文本结构不合法："+strings.Join(stack, ">")+" 块未闭合")
	}
	for len(lines) > 0 && strings.TrimSpace(lines[0]) == "" {
		lines = lines[1:]
	}
	for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) == 0 {
		return nil, issues
	}
	return lines, issues
}

// migrateRewriteContext 依据块栈推导当前行的上下文；未知嵌套返回 0。
func migrateRewriteContext(stack []string) int {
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

// checkMigrateRewriteDirective 判指令是否放行、上下文是否合法、参数形状是否合规。
func checkMigrateRewriteDirective(name string, args []string, context, lineNo int) string {
	if reason, ok := migrateRewriteDenied[name]; ok {
		return fmt.Sprintf("第 %d 行：拒绝 %s —— %s", lineNo, name, reason)
	}
	for _, prefix := range migrateRewriteDeniedPrefixes {
		if strings.HasPrefix(name, prefix) {
			return fmt.Sprintf("第 %d 行：拒绝 %s —— %s* 指令族（可执行代码注入面）", lineNo, name, prefix)
		}
	}
	rule, ok := migrateRewriteRules[name]
	if !ok {
		return fmt.Sprintf("第 %d 行：%s 不在伪静态白名单内（只允许 location / if / rewrite / return / try_files）", lineNo, name)
	}
	if rule.contexts&context == 0 {
		return fmt.Sprintf("第 %d 行：%s 不允许出现在 %s 内（伪静态只支持 server 级 location/return、location 内 if/rewrite/return/try_files、if 内 rewrite）",
			lineNo, name, migrateRewriteContextName(context))
	}
	return rule.validate(args, lineNo)
}

// migrateRewriteContextName 返回上下文中文名（错误信息用）。
func migrateRewriteContextName(context int) string {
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

// checkMigrateRewritePaths 拒绝绝对文件系统路径与路径穿越。
func checkMigrateRewritePaths(args []string, lineNo int) string {
	for _, arg := range args {
		if strings.Contains(arg, "..") {
			return fmt.Sprintf("第 %d 行：参数 %q 含路径穿越（..），已拒绝", lineNo, arg)
		}
		if migrateRewriteFSRootPattern.MatchString(arg) {
			return fmt.Sprintf("第 %d 行：参数 %q 是绝对文件系统路径，伪静态只允许 URI（以 / 开头的站点内路径）", lineNo, arg)
		}
	}
	return ""
}

func validateMigrateLocationArgs(args []string, lineNo int) string {
	if len(args) == 0 || len(args) > 2 {
		return fmt.Sprintf("第 %d 行：location 应为 [修饰符] <path|regex>", lineNo)
	}
	if len(args) == 1 {
		return checkMigrateLocationPath(args[0], lineNo)
	}
	switch args[0] {
	case "=", "^~":
		return checkMigrateLocationPath(args[1], lineNo)
	case "~", "~*":
		if utf8.RuneCountInString(args[1]) > 256 {
			return fmt.Sprintf("第 %d 行：location 正则超过 256 字符", lineNo)
		}
		if !migrateRewriteTokenPattern.MatchString(args[1]) {
			return fmt.Sprintf("第 %d 行：location 正则含非法字符 %q", lineNo, args[1])
		}
		return ""
	default:
		return fmt.Sprintf("第 %d 行：location 修饰符 %q 不在 {=, ^~, ~, ~*} 内", lineNo, args[0])
	}
}

func checkMigrateLocationPath(value string, lineNo int) string {
	if !strings.HasPrefix(value, "/") {
		return fmt.Sprintf("第 %d 行：location 路径必须以 / 开头：%q", lineNo, value)
	}
	if !migrateRewriteURIPattern.MatchString(value) {
		return fmt.Sprintf("第 %d 行：location 路径含非法字符：%q", lineNo, value)
	}
	return ""
}

func validateMigrateIfArgs(args []string, lineNo int) string {
	if len(args) != 2 || args[0] != "(!-e" || args[1] != "$request_filename)" {
		return fmt.Sprintf(`第 %d 行：if 条件只允许未加引号的两个 token "(!-e" + "$request_filename)"（当前 %d 项：%q）`,
			lineNo, len(args), args)
	}
	return ""
}

func validateMigrateReturnArgs(args []string, lineNo int) string {
	if len(args) == 0 || len(args) > 2 {
		return fmt.Sprintf("第 %d 行：return 参数应为 <code> [target]", lineNo)
	}
	if !migrateRewriteStatusPattern.MatchString(args[0]) {
		return fmt.Sprintf("第 %d 行：return 状态码 %q 不是三位数字", lineNo, args[0])
	}
	if len(args) == 1 {
		if code := args[0]; code[0] != '4' && code[0] != '5' {
			return fmt.Sprintf("第 %d 行：单参数 return 只允许 4xx/5xx（跳转必须给目标）", lineNo)
		}
		return ""
	}
	switch args[0] {
	case "301", "302", "303", "307", "308":
	default:
		return fmt.Sprintf("第 %d 行：带目标的 return 只允许 301/302/303/307/308", lineNo)
	}
	target := args[1]
	if !strings.HasPrefix(target, "http://") && !strings.HasPrefix(target, "https://") &&
		!strings.HasPrefix(target, "$scheme://") && !strings.HasPrefix(target, "/") {
		return fmt.Sprintf("第 %d 行：跳转目标必须以 http(s)://、$scheme:// 或 / 开头：%q", lineNo, target)
	}
	if !migrateRewriteTokenPattern.MatchString(target) {
		return fmt.Sprintf("第 %d 行：跳转目标含非法字符：%q", lineNo, target)
	}
	return ""
}

func validateMigrateRewriteArgs(args []string, lineNo int) string {
	if len(args) < 2 || len(args) > 3 {
		return fmt.Sprintf("第 %d 行：rewrite 参数应为 <regex> <replacement> [flag]", lineNo)
	}
	if utf8.RuneCountInString(args[0]) > 256 {
		return fmt.Sprintf("第 %d 行：rewrite 正则超过 256 字符", lineNo)
	}
	if !migrateRewriteTokenPattern.MatchString(args[0]) {
		return fmt.Sprintf("第 %d 行：rewrite 正则含非法字符：%q", lineNo, args[0])
	}
	replacement := args[1]
	if !strings.HasPrefix(replacement, "/") && !strings.HasPrefix(replacement, "$") &&
		!strings.HasPrefix(replacement, "http://") && !strings.HasPrefix(replacement, "https://") {
		return fmt.Sprintf("第 %d 行：rewrite 目标必须以 /、$ 或 http(s):// 开头：%q", lineNo, replacement)
	}
	if !migrateRewriteTokenPattern.MatchString(replacement) {
		return fmt.Sprintf("第 %d 行：rewrite 目标含非法字符：%q", lineNo, replacement)
	}
	if len(args) == 3 {
		switch args[2] {
		case "last", "break", "redirect", "permanent":
		default:
			return fmt.Sprintf("第 %d 行：rewrite flag %q 不在 {last, break, redirect, permanent} 内", lineNo, args[2])
		}
	}
	return ""
}

func validateMigrateTryFilesArgs(args []string, lineNo int) string {
	if len(args) == 0 || len(args) > 16 {
		return fmt.Sprintf("第 %d 行：try_files 参数应为 1–16 个候选", lineNo)
	}
	for _, candidate := range args {
		switch {
		case candidate == "$uri" || candidate == "$uri/" || candidate == "$uri/index.html":
			continue
		case strings.HasPrefix(candidate, "="):
			code := strings.TrimPrefix(candidate, "=")
			if !migrateRewriteStatusPattern.MatchString(code) || (code[0] != '4' && code[0] != '5') {
				return fmt.Sprintf("第 %d 行：try_files fallback %q 必须是 4xx/5xx 三位状态码", lineNo, candidate)
			}
		case strings.HasPrefix(candidate, "/"):
			if !migrateRewriteURIPattern.MatchString(candidate) {
				return fmt.Sprintf("第 %d 行：try_files 候选 %q 含非法字符", lineNo, candidate)
			}
		default:
			return fmt.Sprintf("第 %d 行：try_files 候选 %q 既不是 $uri 形式、也不是 /URI 或 =状态码", lineNo, candidate)
		}
	}
	return ""
}

// tokenizeMigrateRewriteLine 与 site 插件 tokenizeCustomRewriteLine（以及内核 tokenizer）
// 同口径：`#` 只允许出现在 token 起点；引号只能包住整个 token；`${}` 不支持；
// `{` / `}` 只在 token 起点是块符号。
func tokenizeMigrateRewriteLine(line string, lineNo int) ([]string, string) {
	var tokens []string
	var current strings.Builder
	var quote rune
	flush := func() {
		if current.Len() == 0 {
			return
		}
		tokens = append(tokens, current.String())
		current.Reset()
	}
	runes := []rune(line)
	for index := 0; index < len(runes); index++ {
		r := runes[index]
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
			if current.Len() > 0 {
				return nil, fmt.Sprintf("第 %d 行：未加引号的 token 中出现引号（nginx 内核解析会直接报错，请把整个参数加引号）", lineNo)
			}
			quote = r
		case '#':
			if current.Len() == 0 {
				flush()
				return tokens, ""
			}
			return nil, fmt.Sprintf("第 %d 行：# 只能出现在 token 起点（注释必须独占一行；URI 里的 # 需加引号）", lineNo)
		case ' ', '\t':
			flush()
		case ';':
			flush()
			tokens = append(tokens, ";")
		case '{', '}':
			if current.Len() == 0 {
				tokens = append(tokens, string(r))
				continue
			}
			return nil, fmt.Sprintf("第 %d 行：块符号 %q 不能出现在 token 中间（正则量词 {2,3} 请改写；nginx 内核解析同样不接受）",
				lineNo, string(r))
		case '$':
			if index+1 < len(runes) && runes[index+1] == '{' {
				return nil, fmt.Sprintf("第 %d 行：不支持 ${} 复合变量写法（nginx 内核解析不支持，请用 $name）", lineNo)
			}
			current.WriteRune(r)
		default:
			current.WriteRune(r)
		}
	}
	if quote != 0 {
		return nil, fmt.Sprintf("第 %d 行：引号未闭合", lineNo)
	}
	flush()
	return tokens, ""
}

// ── 插件方法：伪静态迁移文本解析与校验 ────────────────────────────────────

// importRewriteFile 是内核读到的单个源伪静态文件。
type importRewriteFile struct {
	Path   string `json:"path"`
	Domain string `json:"domain"`
	Text   string `json:"text"`
}

// importRewriteParams 是 site.import.rewriteParse 的入参。
type importRewriteParams struct {
	Files []importRewriteFile `json:"files"`
}

// importRewriteParsed 是单个文件的规范化结果与校验结论。
type importRewriteParsed struct {
	Path   string                `json:"path"`
	Domain string                `json:"domain"`
	Text   string                `json:"text"`
	Lines  int                   `json:"lines"`
	Bytes  int                   `json:"bytes"`
	Valid  bool                  `json:"valid"`
	Issues []migrateRewriteIssue `json:"issues"`
}

// importRewriteResult 是 site.import.rewriteParse 的结果。
type importRewriteResult struct {
	Files []importRewriteParsed `json:"files"`
}

// importRewriteParseHandler 统一换行、跑白名单校验并返回可落盘的规范化文本。
func importRewriteParseHandler(_ *siteService, raw json.RawMessage) (any, *pluginapi.Error) {
	var p importRewriteParams
	if len(raw) != 0 && string(raw) != "null" {
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, invalidParam("params 解析失败: " + err.Error())
		}
	}
	result := importRewriteResult{Files: make([]importRewriteParsed, 0, len(p.Files))}
	for _, f := range p.Files {
		if strings.TrimSpace(f.Path) == "" {
			continue
		}
		text := normalizeRewriteNewlines(f.Text)
		_, issues := validateMigrateRewrite(text)
		item := importRewriteParsed{
			Path: f.Path, Domain: f.Domain, Text: text,
			Lines: countRewriteLines(text), Bytes: len(text),
			Valid: len(issues) == 0, Issues: issues,
		}
		if item.Issues == nil {
			item.Issues = []migrateRewriteIssue{}
		}
		result.Files = append(result.Files, item)
	}
	return result, nil
}
