package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// TestConfigSetZeroParamWrite 是 G-33 判据 A1 的 in-process 回归用例：
// 「写操作零参数不得返回 E_INVALID」。
//
// 覆盖的写方法：site.config.set / config.set（info.json 声明为 system:admin，
// 经 dispatch() 真正调用 writePluginConfig 原子落盘）。零参数语义 = 不提交任何
// 配置项（{"values":{}}）：没有任何字段要改，是一次幂等真实写——读旧配置 → 合并
// 空 patch → 校验 → 原子写回 <KORE_STATE_DIR>/config.json，回 saved/applied=true。
// 这正是备份/证书插件「默认预设 / 单站点推断」在 site 仓的对应面：一条可以以
// 空参数对象调用、且不该被 E_INVALID 打断的写路径。
//
// 为什么不用域名类写方法（create/delete/setXxx）做 A1 断言：这些方法必须显式
// 给出 domain（本机可能有多个站点，聪明地猜一个是错的），传 {} 回 E_INVALID
// 「缺少必填字段 domain」是正确且带行动指引的行为，不是 A1 要抓的「空参即崩」；
// 强行让它返回成功反而会制造「猜站点名」的用户体验事故。
//
// 全程 in-process、fake 级替身：dispatch() 直调；配置文件与 conf.d 落在 t.TempDir()，
// nginx 显式 off（不执行任何命令），不碰真实系统状态、不联网、不需要 root（G-29）。
func TestConfigSetZeroParamWrite(t *testing.T) {
	stateDir := t.TempDir()
	t.Setenv("KORE_STATE_DIR", stateDir)
	t.Setenv(vhostDirEnv, t.TempDir())
	t.Setenv(envNginxMode, nginxModeOff) // fakeExec 级：禁用一切 nginx 命令

	// 两个别名都走 dispatch() 的 config.set 写分支，逐一证明零参数写不回 E_INVALID。
	for _, method := range []string{"site.config.set", "config.set"} {
		t.Run(method, func(t *testing.T) {
			req := &pluginapi.Request{
				Type: pluginapi.TypeRequest, ID: "zp-" + method, ReqID: "zp-" + method,
				Method: method,
				Params: json.RawMessage(`{"values":{}}`), // 零参数：没有任何配置项要设置
			}
			resp, shutdown := dispatch(req, testConfig(), testLogger())
			if shutdown {
				t.Fatal("零参数写操作不应触发 kore.shutdown")
			}
			if resp == nil {
				t.Fatal("dispatch 返回 nil 响应")
			}
			// A1 允许 success / E_NEED_ROOT / E_UNAVAILABLE / E_CONFIRM_REQUIRED；
			// 本插件零参数写的真实契约是成功，任何 E_INVALID 都是回归。
			if resp.Error != nil {
				if resp.Error.Code == pluginapi.E_INVALID {
					t.Fatalf("零参数写返回 E_INVALID（违反 G-33 A1）: %s", resp.Error.Message)
				}
				t.Fatalf("零参数写返回不允许的错误: code=%s message=%s", resp.Error.Code, resp.Error.Message)
			}
			var result configSetResult
			if err := json.Unmarshal(resp.Result, &result); err != nil {
				t.Fatalf("解析零参数写结果失败: %v (%s)", err, resp.Result)
			}
			if !result.Saved || !result.Applied {
				t.Fatalf("零参数写应幂等成功 saved=true/applied=true，实际 %+v", result)
			}
		})
	}

	// 证实是真实落盘（而非空口 success）：写入发生在隔离的 KORE_STATE_DIR。
	if _, err := os.Stat(filepath.Join(stateDir, pluginConfigName)); err != nil {
		t.Fatalf("零参数写未落盘到隔离的 KORE_STATE_DIR: %v", err)
	}
}
