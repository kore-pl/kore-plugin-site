//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 自定义伪静态（rewrite）的隔离真 nginx 端到端（task-189）：
//
//	create → curl 基线 → site.rewrite.set → curl 断言重写真的生效
//	→ 危险文本被拒且站点不受影响 → site.rewrite.remove → curl 恢复 404
//
// 隔离口径：nginx:alpine 容器 + 临时 conf.d/站点根（宿主目录按原路径挂进容器），
// 端口独立（18891），不碰宿主真实 nginx。docker 不可用时整体 skip。

const (
	rwHTTPPort = "18891"
	rwDomain   = "rw-e2e.kore.test"
	rwHomeMark = "kore-rewrite-e2e-home"
	rwArtMark  = "kore-rewrite-e2e-article"
)

// rwSample 是本次 E2E 使用的自定义伪静态：精确跳转 + 前缀 rewrite。
const rwSample = `location = /old-path/ {
    return 301 /new-path/;
}
location /news/ {
    rewrite ^/news/(.*)$ /articles/$1.html last;
}`

// TestDockerNginxCustomRewrite 用真实 nginx 验证「设 → 生效 → 删 → 恢复」全链路。
func TestDockerNginxCustomRewrite(t *testing.T) {
	requireDocker(t)
	assertPortFreeL2(t, rwHTTPPort)

	workspace := t.TempDir()
	// 容器内 nginx worker 不是宿主用户：把工作区放开到 0755，避免 0700 导致的 403 假失败。
	if err := os.Chmod(workspace, 0o755); err != nil {
		t.Fatalf("放开工作区权限: %v", err)
	}
	confDir := filepath.Join(workspace, "conf.d")
	wwwDir := filepath.Join(workspace, "www")
	stateDir := filepath.Join(workspace, "state")
	for _, dir := range []string{confDir, wwwDir, stateDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("建目录 %s: %v", dir, err)
		}
	}
	t.Cleanup(func() { _ = os.RemoveAll(workspace) })
	writeText(t, filepath.Join(wwwDir, "index.html"), rwHomeMark+"\n")
	if err := os.MkdirAll(filepath.Join(wwwDir, "articles"), 0o755); err != nil {
		t.Fatalf("建 articles 目录: %v", err)
	}
	writeText(t, filepath.Join(wwwDir, "articles", "x.html"), rwArtMark+"\n")

	container := startNginxRewrite(t, confDir, wwwDir)
	binary := buildPlugin(t)
	main := startPlugin(t, binary, confDir, map[string]string{
		"KORE_STATE_DIR":        stateDir,
		"KORE_NGINX_TEST_CMD":   "docker exec " + container + " nginx -t",
		"KORE_NGINX_RELOAD_CMD": "docker exec " + container + " nginx -s reload",
		"KORE_NGINX_DUMP_CMD":   "docker exec " + container + " nginx -T",
	})
	defer main.stop(t)

	vhostPath := filepath.Join(confDir, "kore-site-"+rwDomain+".conf")

	// --- 基线：create 后首页 200 ---
	if resp := main.call(t, "site.create", `{"domain":"`+rwDomain+`","root":`+jsonQuote(wwwDir)+`}`); resp.Error != nil {
		t.Fatalf("site.create 失败: %s/%s", resp.Error.Code, resp.Error.Message)
	}
	created := readText(t, vhostPath)
	if code, _, body := waitRW(t, "/", func(c int, _ http.Header, b string) bool {
		return c == http.StatusOK && strings.Contains(b, rwHomeMark)
	}); code != http.StatusOK {
		t.Fatalf("基线首页 code=%d body=%q", code, snippet(body))
	}
	t.Logf("基线: curl -H Host:%s http://127.0.0.1:%s/ -> 200 %s", rwDomain, rwHTTPPort, rwHomeMark)

	// --- 危险文本必须被拒，且站点不受影响 ---
	bad := main.call(t, "site.rewrite.set", `{"domain":"`+rwDomain+`","text":"location /x/ {\\n    include /etc/passwd;\\n}"}`)
	if bad.Error == nil || bad.Error.Code != "E_INVALID" {
		t.Fatalf("含 include 的文本应被拒（E_INVALID），实际 %+v", bad.Error)
	}
	if got := readText(t, vhostPath); got != created {
		t.Fatalf("被拒的写入不得改动 vhost")
	}
	if inc, err := os.ReadFile(filepath.Join(stateDir, "rewrite.d", "kore-site-"+rwDomain+".rewrite.inc")); err == nil {
		t.Fatalf("被拒的写入不得落 .inc：%s", inc)
	}

	// --- set：重写必须真的生效 ---
	setResp := main.call(t, "site.rewrite.set", `{"domain":"`+rwDomain+`","text":`+jsonQuote(rwSample)+`}`)
	if setResp.Error != nil {
		t.Fatalf("site.rewrite.set 失败: %s/%s", setResp.Error.Code, setResp.Error.Message)
	}
	var setResult struct {
		Changed    bool   `json:"changed"`
		Applied    bool   `json:"applied"`
		TestPassed bool   `json:"test_passed"`
		Reloaded   bool   `json:"reloaded"`
		IncPath    string `json:"inc_path"`
		IncClass   string `json:"inc_class"`
		Lines      int    `json:"lines"`
	}
	if err := json.Unmarshal(setResp.Result, &setResult); err != nil {
		t.Fatalf("解析 set 结果: %v", err)
	}
	if !setResult.Changed || !setResult.Applied || !setResult.TestPassed || !setResult.Reloaded {
		t.Fatalf("set 未真的生效: %+v", setResult)
	}
	if setResult.IncClass != "nginx.site.rewrite.d" || setResult.Lines == 0 {
		t.Fatalf("类目/行数不对: %+v", setResult)
	}
	t.Logf("set: changed=%v applied=%v test=%v reload=%v class=%s lines=%d inc=%s",
		setResult.Changed, setResult.Applied, setResult.TestPassed, setResult.Reloaded,
		setResult.IncClass, setResult.Lines, setResult.IncPath)

	// 精确跳转：301 + Location。
	code, header, _ := waitRW(t, "/old-path/", func(c int, h http.Header, _ string) bool {
		return c == http.StatusMovedPermanently
	})
	// nginx 会把相对跳转补成绝对 URL（Host 头来自请求），因此断言路径后缀而不是整串。
	if loc := header.Get("Location"); !strings.HasSuffix(loc, "/new-path/") {
		t.Fatalf("301 Location=%q，期望以 /new-path/ 结尾", loc)
	}
	t.Logf("重写生效: curl /old-path/ -> %d Location=%s", code, header.Get("Location"))

	// 前缀 rewrite：/news/x → /articles/x（命中真实文件，证明是 rewrite 而不是 404 兜底）。
	code, _, body := waitRW(t, "/news/x", func(c int, _ http.Header, b string) bool {
		return c == http.StatusOK && strings.Contains(b, rwArtMark)
	})
	if code != http.StatusOK || !strings.Contains(body, rwArtMark) {
		t.Fatalf("rewrite 未生效: code=%d body=%q", code, snippet(body))
	}
	t.Logf("rewrite 生效: curl /news/x -> %d body=%s", code, rwArtMark)

	// --- 落点与位置契约 ---
	content := readText(t, vhostPath)
	wafAt := strings.Index(content, `include /etc/nginx/conf.d/kore-waf-*.inc;`)
	blockAt := strings.Index(content, beginCustomRewriteMarker())
	rootAt := strings.Index(content, "    root ")
	if !(wafAt >= 0 && blockAt > wafAt && rootAt > blockAt) {
		t.Fatalf("受管块位置契约不满足（waf=%d block=%d root=%d）:\n%s", wafAt, blockAt, rootAt, content)
	}
	incBytes, err := os.ReadFile(setResult.IncPath)
	if err != nil {
		t.Fatalf("读取 .inc(%s) 失败: %v", setResult.IncPath, err)
	}
	if !strings.Contains(string(incBytes), "class: nginx.site.rewrite.d") {
		t.Fatalf(".inc 缺少类目头: %q", string(incBytes))
	}
	// 四道门第三道：nginx -T 里必须看到受管块标记（否则「写对了但没上」）。
	dump, dumpErr := dockerExec(container, "nginx", "-T")
	if dumpErr != nil {
		t.Fatalf("容器内 nginx -T 失败: %v %s", dumpErr, dump)
	}
	if !strings.Contains(dump, beginCustomRewriteMarker()) {
		t.Fatalf("nginx -T 未包含受管块标记，说明未加载")
	}

	// --- remove：恢复 404 且 vhost 回到建站时形态 ---
	rmResp := main.call(t, "site.rewrite.remove", `{"domain":"`+rwDomain+`"}`)
	if rmResp.Error != nil {
		t.Fatalf("site.rewrite.remove 失败: %s/%s", rmResp.Error.Code, rmResp.Error.Message)
	}
	waitRW(t, "/news/x", func(c int, _ http.Header, _ string) bool {
		return c == http.StatusNotFound
	})
	if code, _, _ := rwGet(t, "/old-path/"); code == http.StatusMovedPermanently {
		t.Fatalf("remove 后 /old-path/ 仍 301，说明块没被摘掉")
	}
	if got := readText(t, vhostPath); got != created {
		t.Fatalf("remove 后 vhost 应与建站时逐字节一致:\n期望:\n%s\n实际:\n%s", created, got)
	}
	if _, err := os.Stat(setResult.IncPath); !os.IsNotExist(err) {
		t.Fatalf("remove 后 .inc 应被删除（err=%v）", err)
	}
	// 站点主体仍可用。
	waitRW(t, "/", func(c int, _ http.Header, b string) bool {
		return c == http.StatusOK && strings.Contains(b, rwHomeMark)
	})
	t.Logf("remove: /news/x -> 404，vhost 逐字节回到建站形态，.inc 已删除")
}

// beginCustomRewriteMarker 返回自定义伪静态受管块起始标记（与插件侧渲染逐字一致）。
func beginCustomRewriteMarker() string { return "# >>> kore-site:rewrite-custom >>>" }

// startNginxRewrite 拉起独立端口的 nginx:alpine（conf.d 与站点根按原路径只读挂载）。
func startNginxRewrite(t *testing.T, confDir, wwwDir string) string {
	t.Helper()
	name := fmt.Sprintf("kore-site-rewrite-e2e-%d", os.Getpid())
	_ = exec.Command("docker", "rm", "-f", name).Run()
	args := []string{
		"run", "-d", "--name", name,
		"-p", rwHTTPPort + ":80",
		"-v", confDir + ":/etc/nginx/conf.d:ro",
		"-v", wwwDir + ":" + wwwDir + ":ro",
		"nginx:alpine",
	}
	if out, err := exec.Command("docker", args...).CombinedOutput(); err != nil {
		t.Fatalf("docker run 失败: %v %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", name).Run() })
	deadline := time.Now().Add(20 * time.Second)
	for {
		if out, err := dockerExec(name, "nginx", "-t"); err == nil {
			t.Logf("容器就绪: %s", strings.TrimSpace(out))
			return name
		}
		if time.Now().After(deadline) {
			logs, _ := exec.Command("docker", "logs", name).CombinedOutput()
			t.Fatalf("容器 20s 内未就绪，logs:\n%s", logs)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// waitRW 轮询直到断言成立（reload 是异步生效的）。
func waitRW(t *testing.T, path string, ok func(int, http.Header, string) bool) (int, http.Header, string) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	var lastCode int
	for {
		code, header, body := rwGet(t, path)
		lastCode = code
		if ok(code, header, body) {
			return code, header, body
		}
		if time.Now().After(deadline) {
			t.Fatalf("等待 /%s 超时：最后 code=%d body=%q", strings.TrimPrefix(path, "/"), lastCode, snippet(body))
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// rwGet 发一次 GET，返回状态码、响应头与正文前 2 KiB。
func rwGet(t *testing.T, path string) (int, http.Header, string) {
	t.Helper()
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy: nil,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	request, err := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+rwHTTPPort+path, nil)
	if err != nil {
		t.Fatalf("构造请求: %v", err)
	}
	request.Host = rwDomain
	response, err := client.Do(request)
	if err != nil {
		return 0, nil, err.Error()
	}
	defer func() { _ = response.Body.Close() }()
	buf := make([]byte, 2048)
	n, _ := response.Body.Read(buf)
	return response.StatusCode, response.Header, string(buf[:n])
}
