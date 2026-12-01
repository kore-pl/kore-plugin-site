package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"

	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// editMu 串行化所有「读 vhost → 改 → 写」的编辑，避免并发请求互相覆盖状态。
var editMu sync.Mutex

// applyResult 是 L2 所有写方法共用的结果字段（被各结果结构体内嵌提升）。
type applyResult struct {
	nginxStatus
	Domain        string `json:"domain"`
	VHostPath     string `json:"vhost_path"`
	Changed       bool   `json:"changed"`
	Applied       bool   `json:"applied"`
	TestPassed    bool   `json:"test_passed"`
	Reloaded      bool   `json:"reloaded"`
	BackupPath    string `json:"backup_path,omitempty"`
	TestSkipped   bool   `json:"test_skipped,omitempty"`
	ReloadSkipped bool   `json:"reload_skipped,omitempty"`
}

// applyOption 是调用方专用的错误增强钩子：仅在校验/重载命令真实失败后调用，
// 返回非 nil 时接管该错误（例如把「特权端口绑定被拒」翻译成端口相关的可操作提示）。
// 返回 nil 表示不接管，继续走通用的 needRootCommandErr / E_INVALID 语义。
type applyOption func(out commandOutcome, st siteState) *pluginapi.Error

// applyEdit 是 L2 全部写能力共用的编排（复用 v1 create/delete 的三段式）：
//
//	读现状 → 解析状态 → 回调改状态 → 重渲染 → 备份 → 原子写
//	→ nginx -t（失败回滚 + E_INVALID）→ nginx -s reload（失败回滚 + E_UPSTREAM）
//
// 目标状态与现状字节一致时短路：不写盘、不跑 nginx，回 changed=false。
// opts 只在命令真实失败时生效，用于把失败翻译得更可操作（不改变成功路径）。
func (s *siteService) applyEdit(domain string, mutate func(*siteState) *pluginapi.Error, opts ...applyOption) (applyResult, siteState, *pluginapi.Error) {
	return s.applyEditWith(domain, mutate, nil, opts...)
}

// applyVerifier 是「语法门通过、reload 之前」的第三方门（生效性/覆盖度）。
//
// 存在理由：`nginx -t` 只证明盘上那份配置语法对，不证明它就是我们期望被加载的那份。
// 返回非 nil 即回滚本次写入并原样返回该错误；nil 表示通过或不可判定（dump 不可用）。
// 只有需要「写得对且真的生效」的方法（自定义伪静态的四道门）才传入它，
// 其余 L2 方法保持原三段式行为不变。
type applyVerifier func() *pluginapi.Error

// applyEditWith 是 applyEdit 的可验证版本：多一道 reload 前的生效性门。
func (s *siteService) applyEditWith(domain string, mutate func(*siteState) *pluginapi.Error,
	verify applyVerifier, opts ...applyOption) (applyResult, siteState, *pluginapi.Error) {
	editMu.Lock()
	defer editMu.Unlock()

	// 全量 v2 重渲染未收敛（升级/回退失败）时，禁止任何编辑继续写宿主配置：
	// 此时磁盘可能混有 v1/v2，继续写只会把「半升级态」扩大。只读方法不受影响。
	if perr := s.store.checkUpgrade(); perr != nil {
		return applyResult{}, siteState{}, perr
	}

	path := vhostPath(domain)
	snap, err := snapshotFile(path)
	if err != nil {
		return applyResult{}, siteState{}, internalErr("读取 vhost 失败: " + err.Error())
	}
	if !snap.exists {
		return applyResult{}, siteState{}, siteNotFound(domain)
	}

	st := parseSiteState(domain, string(snap.data))
	if perr := mutate(&st); perr != nil {
		return applyResult{}, st, perr
	}
	content := renderVHost(st)
	// 生成后自检：绝不产出 default_server 指令（红队 R6）。
	if strings.Contains(stripComments(content), "default_server") {
		return applyResult{}, st, internalErr("生成的 vhost 含 default_server，拒绝落盘")
	}

	result := applyResult{nginxStatus: s.runner.status(), Domain: domain, VHostPath: path}
	if string(content) == string(snap.data) {
		result.Applied, result.TestSkipped, result.ReloadSkipped = true, true, true
		return result, st, nil
	}

	if perr := s.preflightWrite(); perr != nil {
		return applyResult{}, st, perr
	}
	backup, perr := s.writeBackup(domain, snap.data)
	if perr != nil {
		return applyResult{}, st, perr
	}
	if err := s.store.writeVHost(domain, content); err != nil {
		return applyResult{}, st, vhostWriteErr(s.store.dir, err)
	}

	testOutcome := s.runner.runTest()
	if testOutcome.ran && testOutcome.err != nil {
		if rbErr := snap.restore(); rbErr != nil {
			return applyResult{}, st, internalErr(fmt.Sprintf(
				"nginx 配置校验失败且回滚失败: %v；校验输出: %s", rbErr, describeCommand(testOutcome)))
		}
		if perr := applyOptionsErr(opts, testOutcome, st); perr != nil {
			return applyResult{}, st, perr
		}
		if perr := needRootCommandErr(testOutcome, "nginx 配置校验"); perr != nil {
			return applyResult{}, st, perr
		}
		return applyResult{}, st, invalidParam("nginx 配置校验失败，已回滚: " + describeCommand(testOutcome))
	}

	// 门 3（可选）：生效性。语法通过 ≠ 期望的那份配置被加载；dump 里看不到本块标记
	// 就是「写对了但没上」，必须在 reload 之前回滚，不能把未生效说成已生效。
	if verify != nil {
		if perr := verify(); perr != nil {
			if rbErr := snap.restore(); rbErr != nil {
				return applyResult{}, st, internalErr(fmt.Sprintf(
					"生效性校验失败且回滚失败: %v；原因: %s", rbErr, perr.Message))
			}
			return applyResult{}, st, perr
		}
	}

	reloadOutcome := s.runner.runReload()
	if reloadOutcome.ran && reloadOutcome.err != nil {
		if rbErr := snap.restore(); rbErr != nil {
			return applyResult{}, st, internalErr(fmt.Sprintf(
				"nginx 重载失败且回滚失败: %v；重载输出: %s", rbErr, describeCommand(reloadOutcome)))
		}
		if perr := applyOptionsErr(opts, reloadOutcome, st); perr != nil {
			return applyResult{}, st, perr
		}
		if perr := needRootCommandErr(reloadOutcome, "nginx 重载"); perr != nil {
			return applyResult{}, st, perr
		}
		return applyResult{}, st, &pluginapi.Error{
			Code:    pluginapi.E_UPSTREAM,
			Message: "nginx 重载失败，已回滚到改动前配置: " + describeCommand(reloadOutcome),
		}
	}

	result.Changed = true
	result.BackupPath = backup
	result.TestPassed = testOutcome.ran && testOutcome.err == nil
	result.TestSkipped = !testOutcome.ran
	result.Reloaded = reloadOutcome.ran && reloadOutcome.err == nil
	result.ReloadSkipped = !reloadOutcome.ran
	result.Applied = testOutcome.err == nil && reloadOutcome.err == nil
	return result, st, nil
}

// applyOptionsErr 依次询问调用方提供的错误增强钩子；第一个非 nil 结果接管错误。
func applyOptionsErr(opts []applyOption, out commandOutcome, st siteState) *pluginapi.Error {
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		if perr := opt(out, st); perr != nil {
			return perr
		}
	}
	return nil
}

// writeBackup 在改动前留一份带时间戳的同目录备份（非 .conf 后缀，不会被 include）。
func (s *siteService) writeBackup(domain string, content []byte) (string, *pluginapi.Error) {
	// 走受控写通道时备份由内核负责（写前备份到 <state>/backups/<plugin>/<ts>/），
	// 插件不再往 conf.d 写 .bak（生产目录对插件不可写）。
	if s.store.usesChannel() {
		return "", nil
	}
	backup := s.store.backupPath(domain)
	if err := atomicWrite(backup, content); err != nil {
		return "", internalErr("备份 vhost 失败: " + err.Error())
	}
	return backup, nil
}

// decodeParams 解析 L2 方法入参：必须是 JSON 对象；长度/字符校验由各 handler 负责。
func decodeParams[T any](raw json.RawMessage) (T, *pluginapi.Error) {
	var p T
	if len(raw) != 0 && string(raw) != "null" {
		if raw[0] != '{' {
			return p, invalidParam("params 必须是 JSON 对象")
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return p, invalidParam("params 解析失败: " + err.Error())
		}
	}
	return p, nil
}

// siteNotFound 区分「站点不存在」与「站点被禁用」，后者给出可执行的下一步。
func siteNotFound(domain string) *pluginapi.Error {
	if _, err := os.Stat(disabledVHostPath(domain)); err == nil {
		return &pluginapi.Error{
			Code:    pluginapi.E_CONFLICT,
			Message: "站点已禁用，请先 site.enable（domain: " + domain + "）",
		}
	}
	return &pluginapi.Error{Code: pluginapi.E_NOTFOUND, Message: "站点不存在：" + domain}
}

// readSiteState 读取站点当前配置（禁用站点读 .disabled 副本），不跑任何 nginx 命令。
func readSiteState(domain string) (siteState, bool, *pluginapi.Error) {
	content, err := os.ReadFile(vhostPath(domain))
	enabled := true
	if errors.Is(err, os.ErrNotExist) {
		content, err = os.ReadFile(disabledVHostPath(domain))
		enabled = false
	}
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return siteState{}, false, siteNotFound(domain)
		}
		return siteState{}, false, internalErr("读取 vhost 失败: " + err.Error())
	}
	return parseSiteState(domain, string(content)), enabled, nil
}
