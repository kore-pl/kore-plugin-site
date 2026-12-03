package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// 站点迁移扫描：解析外部面板（宝塔 / 1Panel）的 nginx 站点配置，产出显式 DTO。
// 业务语义归属 site 插件；内核只做特权只读宿主适配（读文件）并把原文作为参数传进来。

const (
	// siteImportMaxFiles 是单次扫描的文件上限（防止指向 / 之类的大目录把内核拖住）。
	siteImportMaxFiles = 240
	// siteImportMaxFileBytes 是单个 conf 的读取上限；正常 vhost 远小于此。
	siteImportMaxFileBytes = 1 << 20
	// siteImportMaxDepth 是递归搜索 .conf 的目录深度上限。
	siteImportMaxDepth = 5
	// siteImportMaxSites 是单次返回的站点条数上限。
	siteImportMaxSites = 240
)

// errNginxUnbalanced 表示花括号不配对（半截文件 / 非 nginx 语法）。
var errNginxUnbalanced = errors.New("配置块的花括号不配对，可能不是 nginx 站点配置")

// ── nginx 配置的极简语法树 ────────────────────────────────────────────────
//
// nginx 配置只需要三样东西：指令名、参数、子块。注释与引号由 tokenizer 收口，
// 词法足够覆盖宝塔 / 1Panel 生成的 vhost（实测样本见 handlers_site_import_test.go）。

type nginxNode struct {
	Name  string
	Args  []string
	Block []nginxNode
}

type nginxToken struct {
	Text string
	Kind byte // 'w' 词 / '{' / '}' / ';'
}

// tokenizeNginx 把配置切成 token；引号内的空白与分号不作为分隔符。
func tokenizeNginx(src []byte) []nginxToken {
	toks := make([]nginxToken, 0, 256)
	i, n := 0, len(src)
	for i < n {
		c := src[i]
		switch {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			i++
		case c == '#':
			for i < n && src[i] != '\n' {
				i++
			}
		case c == '{' || c == '}' || c == ';':
			toks = append(toks, nginxToken{Text: string(c), Kind: c})
			i++
		case c == '"' || c == '\'':
			quote := c
			i++
			var b strings.Builder
			for i < n && src[i] != quote {
				if src[i] == '\\' && i+1 < n {
					i++
					b.WriteByte(src[i])
					i++
					continue
				}
				b.WriteByte(src[i])
				i++
			}
			if i < n {
				i++ // 吃掉右引号
			}
			toks = append(toks, nginxToken{Text: b.String(), Kind: 'w'})
		default:
			start := i
			for i < n {
				c2 := src[i]
				if c2 == ' ' || c2 == '\t' || c2 == '\r' || c2 == '\n' ||
					c2 == '{' || c2 == '}' || c2 == ';' || c2 == '#' {
					break
				}
				i++
			}
			if i > start {
				toks = append(toks, nginxToken{Text: string(src[start:i]), Kind: 'w'})
			}
		}
	}
	return toks
}

// parseNginxNodes 把 token 还原成指令树；花括号不配对时返回 errNginxUnbalanced。
func parseNginxNodes(src []byte) ([]nginxNode, error) {
	toks := tokenizeNginx(src)
	type frame struct {
		node  nginxNode
		nodes []nginxNode
	}
	stack := []*frame{{}}
	words := make([]string, 0, 8)
	emit := func(name string, args []string) {
		cp := make([]string, len(args))
		copy(cp, args)
		top := stack[len(stack)-1]
		top.nodes = append(top.nodes, nginxNode{Name: strings.ToLower(name), Args: cp})
	}
	for _, tk := range toks {
		switch tk.Kind {
		case 'w':
			words = append(words, tk.Text)
		case ';':
			if len(words) > 0 {
				emit(words[0], words[1:])
				words = words[:0]
			}
		case '{':
			if len(words) == 0 {
				return nil, errNginxUnbalanced
			}
			cp := make([]string, len(words)-1)
			copy(cp, words[1:])
			stack = append(stack, &frame{node: nginxNode{Name: strings.ToLower(words[0]), Args: cp}})
			words = words[:0]
		case '}':
			if len(stack) == 1 {
				return nil, errNginxUnbalanced
			}
			if len(words) > 0 {
				emit(words[0], words[1:])
				words = words[:0]
			}
			top := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			node := top.node
			node.Block = top.nodes
			parent := stack[len(stack)-1]
			parent.nodes = append(parent.nodes, node)
		}
	}
	if len(stack) != 1 {
		return nil, errNginxUnbalanced
	}
	if len(words) > 0 { // 文件末尾少了分号：宽容收口，不因一个符号判定整站不可读
		emit(words[0], words[1:])
	}
	return stack[0].nodes, nil
}

// nginxServerScan 是单个 server 块里与"能不能搬过来"相关的字段。
type nginxServerScan struct {
	Domains  []string
	Ports    []int
	SSL      bool
	Root     string
	CertPath string
	KeyPath  string
	Proxy    string
	PHP      string
	Index    []string
	Rewrites []string
}

// scanNginxServers 收集指令树里的全部 server 块（含 http{} 包裹的情形）。
func scanNginxServers(nodes []nginxNode) []nginxServerScan {
	out := make([]nginxServerScan, 0, 4)
	var walk func(ns []nginxNode, depth int)
	walk = func(ns []nginxNode, depth int) {
		if depth > 3 {
			return
		}
		for i := range ns {
			n := ns[i]
			if n.Name == "server" && n.Block != nil {
				out = append(out, scanOneServer(n.Block))
				continue
			}
			if n.Block != nil {
				walk(n.Block, depth+1)
			}
		}
	}
	walk(nodes, 0)
	return out
}

// scanOneServer 抽取单个 server 块的关键指令；location 内的覆盖值只在无值时兜底。
func scanOneServer(block []nginxNode) nginxServerScan {
	var s nginxServerScan
	var walk func(ns []nginxNode, depth int)
	walk = func(ns []nginxNode, depth int) {
		if depth > 4 {
			return
		}
		for _, n := range ns {
			switch n.Name {
			case "server_name":
				// nginx 允许把多个域名写在一个引号串里（"a.com b.com"），按空白拆开。
				for _, a := range n.Args {
					for _, one := range strings.Fields(a) {
						one = strings.ToLower(strings.TrimSpace(one))
						if one != "" {
							s.Domains = appendUniq(s.Domains, one)
						}
					}
				}
			case "listen":
				if len(n.Args) > 0 {
					if port := parseScanListenPort(n.Args[0]); port > 0 {
						s.Ports = appendUniqInt(s.Ports, port)
						if port == 443 {
							s.SSL = true
						}
					}
					for _, a := range n.Args[1:] {
						if strings.EqualFold(a, "ssl") {
							s.SSL = true
						}
					}
				}
			case "ssl":
				if len(n.Args) > 0 && strings.EqualFold(n.Args[0], "on") {
					s.SSL = true
				}
			case "root":
				if v := lastArg(n.Args); v != "" {
					if depth == 0 || s.Root == "" { // server 级 root 优先，location 级只兜底
						s.Root = strings.TrimRight(v, "/")
					}
				}
			case "ssl_certificate":
				if v := lastArg(n.Args); v != "" && s.CertPath == "" {
					s.CertPath = v
				}
			case "ssl_certificate_key":
				if v := lastArg(n.Args); v != "" && s.KeyPath == "" {
					s.KeyPath = v
				}
			case "proxy_pass":
				if v := lastArg(n.Args); v != "" && s.Proxy == "" {
					s.Proxy = v
				}
			case "fastcgi_pass":
				if v := phpFromPath(lastArg(n.Args)); v != "" && s.PHP == "" {
					s.PHP = v
				}
			case "include":
				if v := phpFromInclude(lastArg(n.Args)); v != "" && s.PHP == "" {
					s.PHP = v
				}
			case "index":
				for _, a := range n.Args {
					s.Index = appendUniq(s.Index, a)
				}
			case "rewrite":
				if len(n.Args) > 0 {
					s.Rewrites = append(s.Rewrites, strings.Join(n.Args, " "))
				}
			}
			if n.Block != nil {
				walk(n.Block, depth+1)
			}
		}
	}
	walk(block, 0)
	return s
}

// parseScanListenPort 从 listen 的第一个参数取端口："443" / "443 ssl" / "1.2.3.4:8080" / "[::]:80"。
func parseScanListenPort(arg string) int {
	arg = strings.TrimSpace(arg)
	if i := strings.LastIndex(arg, ":"); i >= 0 {
		arg = arg[i+1:]
	}
	arg = strings.Trim(arg, "[]")
	port, err := strconv.Atoi(arg)
	if err != nil || port <= 0 || port > 65535 {
		return 0
	}
	return port
}

// phpFromInclude 从 include 目标识别 PHP 版本：enable-php-74.conf → 7.4。
func phpFromInclude(arg string) string {
	lower := strings.ToLower(arg)
	idx := strings.Index(lower, "enable-php")
	if idx < 0 {
		return ""
	}
	rest := lower[idx+len("enable-php"):]
	rest = strings.TrimPrefix(rest, "-")
	var digits strings.Builder
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		if (c >= '0' && c <= '9') || c == '.' {
			digits.WriteByte(c)
			continue
		}
		break
	}
	return normalizePHPVersion(digits.String())
}

// phpFromPath 从 fastcgi_pass 目标识别 PHP 版本：
// unix:/tmp/php-cgi-74.sock → 7.4；/run/php/php8.2-fpm.sock → 8.2；127.0.0.1:9000 → 认不出返回空。
func phpFromPath(arg string) string {
	lower := strings.ToLower(arg)
	idx := strings.Index(lower, "php-cgi-")
	if idx >= 0 {
		rest := lower[idx+len("php-cgi-"):]
		var digits strings.Builder
		for i := 0; i < len(rest); i++ {
			c := rest[i]
			if (c >= '0' && c <= '9') || c == '.' {
				digits.WriteByte(c)
				continue
			}
			break
		}
		if v := normalizePHPVersion(digits.String()); v != "" {
			return v
		}
	}
	idx = strings.Index(lower, "php")
	if idx < 0 {
		return ""
	}
	rest := lower[idx+len("php"):]
	var digits strings.Builder
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		if (c >= '0' && c <= '9') || c == '.' {
			digits.WriteByte(c)
			continue
		}
		if digits.Len() > 0 {
			break
		}
		return "" // php-fpm.sock 这类不带版本号：认不出
	}
	return normalizePHPVersion(digits.String())
}

// normalizePHPVersion 把 "74" / "8" / "8.2" 归一成 "7.4" / "8" / "8.2"。
func normalizePHPVersion(raw string) string {
	raw = strings.Trim(raw, ".")
	if raw == "" {
		return ""
	}
	if strings.Contains(raw, ".") {
		return raw
	}
	switch len(raw) {
	case 1:
		return raw
	case 2:
		return raw[:1] + "." + raw[1:]
	default:
		return ""
	}
}

func lastArg(args []string) string {
	for i := len(args) - 1; i >= 0; i-- {
		if v := strings.TrimSpace(args[i]); v != "" {
			return v
		}
	}
	return ""
}

func appendUniq(list []string, v string) []string {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}

func appendUniqInt(list []int, v int) []int {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}

// siteImportSource 是一个源面板的探测结果（显式 DTO，G-24）。
type siteImportSource struct {
	Panel     string `json:"panel"`     // bt / 1panel
	Label     string `json:"label"`     // 宝塔面板 / 1Panel
	Root      string `json:"root"`      // 探测的根目录
	ConfDir   string `json:"conf_dir"`  // 实际命中的站点配置目录
	Available bool   `json:"available"` // true = 本机有这个面板的配置
	Note      string `json:"note"`      // 给用户看的一句说明
}

// siteImportIssue 是「为什么不支持」的一条原因（reason + 怎么办 hint）。
type siteImportIssue struct {
	Reason string `json:"reason"`
	Hint   string `json:"hint"`
}

// siteImportSite 是一个可预览的站点（显式 DTO，G-24）。
type siteImportSite struct {
	ID            string            `json:"id"`
	Panel         string            `json:"panel"`
	ConfPath      string            `json:"conf_path"`
	Domains       []string          `json:"domains"` // 原始 server_name 列表
	Aliases       []string          `json:"aliases"` // 除主域名外的其余域名（导入后需手工添加）
	PrimaryDomain string            `json:"primary_domain"`
	Root          string            `json:"root"`
	Kind          string            `json:"kind"`       // static / php / proxy / unknown
	KindLabel     string            `json:"kind_label"` // 静态站点 / PHP 站点 / 反向代理 / 未识别
	PHPVersion    string            `json:"php_version"`
	ProxyUpstream string            `json:"proxy_upstream"`
	Ports         []int             `json:"ports"`
	HTTPS         bool              `json:"https"`
	SSLCert       string            `json:"ssl_cert"`
	SSLKey        string            `json:"ssl_key"`
	SSLReady      bool              `json:"ssl_ready"` // 证书与私钥在**本机**存在且可读
	Importable    bool              `json:"importable"`
	Blockers      []siteImportIssue `json:"blockers"`
	Notes         []string          `json:"notes"`
}

// siteImportSkip 是一个没能解析成站点的文件（逐条说明原因与怎么办）。
type siteImportSkip struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
	Hint   string `json:"hint"`
}

// siteImportScanBody 是扫描响应（显式 DTO，G-24）。
type siteImportScanBody struct {
	Panel      string             `json:"panel"` // bt / 1panel / generic / none
	PanelLabel string             `json:"panel_label"`
	SourceRoot string             `json:"source_root"`
	ConfDir    string             `json:"conf_dir"`
	Scanned    int                `json:"scanned"` // 成功解析的文件数
	Partial    bool               `json:"partial"` // true = 有文件因超时/超限未解析
	Sites      []siteImportSite   `json:"sites"`
	Skipped    []siteImportSkip   `json:"skipped"`
	Warnings   []string           `json:"warnings"`
	Detected   []siteImportSource `json:"detected"`
	Note       string             `json:"note"`
}

// siteImportCandidate 是一个文件解析出的 server 块集合。
type siteImportCandidate struct {
	panel    string
	confPath string
	scans    []nginxServerScan
}

// loadSiteImportFile 解析内核传来的单个 conf 原文；返回 (server 块, skip 说明, err)。
// 文件大小与可读性由内核（特权只读宿主适配层）先判，这里只处理语法。
func loadSiteImportFile(path, content string) ([]nginxServerScan, *siteImportSkip, error) {
	skip := &siteImportSkip{Path: path}
	nodes, err := parseNginxNodes([]byte(content))
	if err != nil {
		skip.Reason = "解析失败：" + err.Error()
		skip.Hint = "先在原面板确认该文件能被 nginx 正常加载，或对照文件在「网站」页手工创建站点"
		return nil, skip, err
	}
	scans := scanNginxServers(nodes)
	if len(scans) == 0 {
		skip.Reason = "该文件不含 server 块（通常是全局配置或 upstream 定义）"
		skip.Hint = "无需导入，直接忽略即可"
		return nil, skip, fmt.Errorf("no server block")
	}
	return scans, nil, nil
}

// buildSiteImportSites 把 server 块合并成站点 DTO，并给每个不可导入项写原因与怎么办。
func buildSiteImportSites(cands []siteImportCandidate) ([]siteImportSite, []siteImportSkip) {
	sites := make([]siteImportSite, 0, len(cands))
	skips := make([]siteImportSkip, 0)
	for _, cand := range cands {
		merged := mergeServerScans(cand.scans)
		if len(merged) == 0 {
			continue
		}
		for idx, scan := range merged {
			if len(sites) >= siteImportMaxSites {
				skips = append(skips, siteImportSkip{
					Path: cand.confPath, Reason: "本次解析的站点已达上限",
					Hint: "请缩小到具体站点目录后再扫一次",
				})
				break
			}
			sites = append(sites, newSiteImportSite(cand.panel, cand.confPath, idx, scan))
		}
	}
	return sites, skips
}

// mergeServerScans 合并同文件里域名集合相同的 server 块（宝塔 80 与 443 常写成两块）。
func mergeServerScans(scans []nginxServerScan) []nginxServerScan {
	out := make([]nginxServerScan, 0, len(scans))
	index := make(map[string]int, len(scans))
	for _, scan := range scans {
		key := strings.Join(scan.Domains, "|")
		if pos, ok := index[key]; ok {
			// 同一个域名集合：合并端口 / 证书 / 根目录等字段
			cur := out[pos]
			for _, p := range scan.Ports {
				cur.Ports = appendUniqInt(cur.Ports, p)
			}
			cur.SSL = cur.SSL || scan.SSL
			if cur.Root == "" {
				cur.Root = scan.Root
			}
			if cur.CertPath == "" {
				cur.CertPath = scan.CertPath
			}
			if cur.KeyPath == "" {
				cur.KeyPath = scan.KeyPath
			}
			if cur.Proxy == "" {
				cur.Proxy = scan.Proxy
			}
			if cur.PHP == "" {
				cur.PHP = scan.PHP
			}
			for _, x := range scan.Index {
				cur.Index = appendUniq(cur.Index, x)
			}
			cur.Rewrites = append(cur.Rewrites, scan.Rewrites...)
			out[pos] = cur
			continue
		}
		index[key] = len(out)
		out = append(out, scan)
	}
	return out
}

// koreDomainOK 与 site 插件同口径的域名判定（小写字母数字连字符与点，至少两个标签）。
func koreDomainOK(domain string) bool {
	if domain == "" || len(domain) > 253 {
		return false
	}
	if domain != strings.ToLower(domain) {
		return false
	}
	if strings.ContainsAny(domain, "*_$/: ") {
		return false
	}
	labels := strings.Split(domain, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 {
			return false
		}
		if strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
				continue
			}
			return false
		}
	}
	return true
}

// newSiteImportSite 把一次合并结果翻成 DTO：能导的标 can，不能导的写清原因与怎么办。
func newSiteImportSite(panel, confPath string, idx int, scan nginxServerScan) siteImportSite {
	site := siteImportSite{
		Panel: panel, ConfPath: confPath,
		Domains: []string{}, Aliases: []string{},
		Blockers: []siteImportIssue{}, Notes: []string{},
		Root: scan.Root, Ports: scan.Ports, HTTPS: scan.SSL,
		SSLCert: scan.CertPath, SSLKey: scan.KeyPath,
		ProxyUpstream: scan.Proxy, PHPVersion: scan.PHP,
	}
	valid := make([]string, 0, len(scan.Domains))
	invalid := make([]string, 0)
	for _, d := range scan.Domains {
		if d == "_" || d == "localhost" {
			invalid = append(invalid, d)
			continue
		}
		if koreDomainOK(d) {
			valid = append(valid, d)
			continue
		}
		invalid = append(invalid, d)
	}
	site.Domains = append(site.Domains, scan.Domains...)
	if len(valid) > 0 {
		site.PrimaryDomain = valid[0]
		site.Aliases = append(site.Aliases, valid[1:]...)
	}
	site.ID = fmt.Sprintf("%s:%d:%s", panel, idx, site.PrimaryDomain)

	switch {
	case scan.Proxy != "":
		site.Kind = "proxy"
		site.KindLabel = "反向代理"
	case scan.PHP != "":
		site.Kind = "php"
		site.KindLabel = "PHP 站点"
	case scan.Root != "":
		site.Kind = "static"
		site.KindLabel = "静态站点"
	default:
		site.Kind = "unknown"
		site.KindLabel = "未识别"
	}

	if len(invalid) > 0 {
		site.Notes = append(site.Notes, "这些域名 Kore 不能直接建站："+strings.Join(invalid, "、")+
			"（例：下划线、通配符或占位名）；导入后请在站点详情里手工添加")
	}
	if len(site.Aliases) > 0 {
		site.Notes = append(site.Notes, fmt.Sprintf("原站还有 %d 个别名域名（%s）：导入只写主域名 %s，别名需在站点详情手工添加",
			len(site.Aliases), strings.Join(site.Aliases, "、"), site.PrimaryDomain))
	}
	if len(scan.Ports) > 0 {
		site.Notes = append(site.Notes, fmt.Sprintf("原站监听端口：%s", joinInts(scan.Ports)))
	}
	if scan.Root == "" {
		if site.Kind == "static" || site.Kind == "php" {
			site.Notes = append(site.Notes, "原配置没写网站根目录，导入后 Kore 会用默认目录 /var/www/"+site.PrimaryDomain+
				"；请把网站文件放到该目录，或在站点详情改成原目录")
		}
	}
	if scan.Proxy != "" {
		site.Notes = append(site.Notes, "反向代理上游："+scan.Proxy+
			"；导入只建站点，上游地址需在站点详情「反向代理」里重新保存")
	}
	if scan.PHP != "" {
		site.Notes = append(site.Notes, "原站使用 PHP "+scan.PHP+
			"；导入时会尝试启用，本机没有该版本时站点按静态站导入（可到「运行环境」装好后再开）")
	}
	// 证书在本机是否可读由内核探测（插件进程无宿主读权限），
	// 结论经 site.import.finalize 回传后由 finalizeImportSites 补写 ssl_ready 与说明。

	// ── 不可导入：逐条原因 + 怎么办 ──
	if site.PrimaryDomain == "" {
		raw := strings.Join(scan.Domains, "、")
		if raw == "" {
			raw = "（空）"
		}
		site.Blockers = append(site.Blockers, siteImportIssue{
			Reason: "没有可用的域名，原配置的 server_name 是：" + raw,
			Hint:   "这种配置通常只做端口转发或占位；请到「网站」页手工创建站点并填真实域名",
		})
	}
	if strings.Contains(scan.Root, "$") {
		site.Blockers = append(site.Blockers, siteImportIssue{
			Reason: "网站根目录是变量（" + scan.Root + "），Kore 无法确定真实目录",
			Hint:   "请到「网站」页手工创建站点并把根目录填成实际路径（去掉变量的那一层目录）",
		})
	}
	site.Importable = len(site.Blockers) == 0
	return site
}

// markSiteImportDuplicates 标出本次扫描里域名重复的站点（多半是两个文件同时生效）。
func markSiteImportDuplicates(sites []siteImportSite) {
	seen := make(map[string]int, len(sites))
	for i := range sites {
		d := sites[i].PrimaryDomain
		if d == "" {
			continue
		}
		if first, ok := seen[d]; ok {
			sites[i].Importable = false
			sites[i].Blockers = append(sites[i].Blockers, siteImportIssue{
				Reason: fmt.Sprintf("域名 %s 与 %s 重复（同一域名在两个文件里各写了一次）", d, sites[first].ConfPath),
				Hint:   "请先确认哪个文件是生效的，把废弃的那个移走后再扫一次；直接导入会互相覆盖",
			})
			continue
		}
		seen[d] = i
	}
}

func joinInts(nums []int) string {
	parts := make([]string, 0, len(nums))
	for _, n := range nums {
		parts = append(parts, fmt.Sprintf("%d", n))
	}
	return strings.Join(parts, "、")
}

// ── 插件方法：站点迁移扫描 / 证书可读性收口 ────────────────────────────────

// importScanFile 是内核读到的单个站点配置原文（路径 + 内容）。
type importScanFile struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}

// importScanParams 是 site.import.scan 的入参。
type importScanParams struct {
	Panel string           `json:"panel"`
	Files []importScanFile `json:"files"`
}

// importScanResult 是 site.import.scan 的结果；
// probe_paths 是需要在宿主侧探测可读性的证书 / 私钥路径（插件进程读不到）。
type importScanResult struct {
	Scanned    int              `json:"scanned"`
	Sites      []siteImportSite `json:"sites"`
	Skipped    []siteImportSkip `json:"skipped"`
	ProbePaths []string         `json:"probe_paths"`
}

// importScanHandler 解析内核传来的站点配置原文，产出可预览的站点 DTO。
func importScanHandler(_ *siteService, raw json.RawMessage) (any, *pluginapi.Error) {
	var p importScanParams
	if len(raw) != 0 && string(raw) != "null" {
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, invalidParam("params 解析失败: " + err.Error())
		}
	}
	panel := strings.TrimSpace(p.Panel)
	if panel == "" {
		panel = "generic"
	}
	result := importScanResult{Sites: []siteImportSite{}, Skipped: []siteImportSkip{}, ProbePaths: []string{}}
	cands := make([]siteImportCandidate, 0, len(p.Files))
	for _, f := range p.Files {
		if strings.TrimSpace(f.Path) == "" {
			continue
		}
		scans, skip, err := loadSiteImportFile(f.Path, f.Content)
		if err != nil {
			result.Skipped = append(result.Skipped, *skip)
			continue
		}
		result.Scanned++
		cands = append(cands, siteImportCandidate{panel: panel, confPath: f.Path, scans: scans})
	}
	sites, skips := buildSiteImportSites(cands)
	result.Sites = sites
	result.Skipped = append(result.Skipped, skips...)
	markSiteImportDuplicates(result.Sites)
	result.ProbePaths = collectSiteImportProbePaths(result.Sites)
	return result, nil
}

// collectSiteImportProbePaths 收集需要在宿主侧判断可读性的证书与私钥路径。
func collectSiteImportProbePaths(sites []siteImportSite) []string {
	out := make([]string, 0, len(sites)*2)
	seen := make(map[string]bool, len(sites)*2)
	add := func(path string) {
		if path == "" || seen[path] {
			return
		}
		seen[path] = true
		out = append(out, path)
	}
	for i := range sites {
		add(sites[i].SSLCert)
		add(sites[i].SSLKey)
	}
	return out
}

// importFinalizeParams 是 site.import.finalize 的入参。
type importFinalizeParams struct {
	Sites    []siteImportSite `json:"sites"`
	Skipped  []siteImportSkip `json:"skipped"`
	Readable []string         `json:"readable"`
}

// importFinalizeResult 是 site.import.finalize 的结果。
type importFinalizeResult struct {
	Sites   []siteImportSite `json:"sites"`
	Skipped []siteImportSkip `json:"skipped"`
	Note    string           `json:"note"`
}

// importFinalizeHandler 按宿主回传的可读性补写证书结论与说明，并给出「全不可导入」提示。
func importFinalizeHandler(_ *siteService, raw json.RawMessage) (any, *pluginapi.Error) {
	var p importFinalizeParams
	if len(raw) != 0 && string(raw) != "null" {
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, invalidParam("params 解析失败: " + err.Error())
		}
	}
	readable := make(map[string]bool, len(p.Readable))
	for _, path := range p.Readable {
		readable[path] = true
	}
	if p.Sites == nil {
		p.Sites = []siteImportSite{}
	}
	if p.Skipped == nil {
		p.Skipped = []siteImportSkip{}
	}
	for i := range p.Sites {
		site := &p.Sites[i]
		if site.SSLCert == "" {
			continue
		}
		site.SSLReady = readable[site.SSLCert] && readable[site.SSLKey]
		if site.SSLReady {
			site.Notes = append(site.Notes, "原站证书可用（"+site.SSLCert+"）：导入后可在站点详情一键绑定 HTTPS")
		} else {
			site.Notes = append(site.Notes, "原站写了证书路径但本机读不到（"+site.SSLCert+"）：导入后需重新签发或上传证书")
		}
	}
	result := importFinalizeResult{Sites: p.Sites, Skipped: p.Skipped}
	if len(result.Sites) == 0 && len(result.Skipped) > 0 {
		result.Note = "这些文件都不是站点定义，暂无可导入的站点。详情见下方逐条说明。"
	}
	return result, nil
}
