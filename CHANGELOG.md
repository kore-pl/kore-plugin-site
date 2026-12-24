# Changelog

本仓库遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/) 与语义化版本。


## [0.12.2] - 2026-12-24

- 抬 `requires_kore` 上界至 `<0.3.0`，兼容内核 0.2.0；按 RELEASE.md §1 因 `info.json` 改变 dist sha 做 patch bump。

## [0.12.1] - 2026-12-12

### 修复

- **`requires_kore` 下界抬到 `>=0.1.20`（上界 `<0.2.0` 不变）**：内核 v0.1.19 存在四位
  mode 绕过缺陷（root-action 的 `dir_provision` / 文件写以四位数字传入时校验可被绕过），
  v0.1.20 才修复（dpSpecialBits/dpModeBits 校验 + TestDirProvisionFourDigitModeBits）。
  site 0.12.0 已声明 `site-dir-provision`（dir_provision，mode 0755），装到 v0.1.19 会命中
  该缺陷；本次仅抬依赖下界收口协议兼容，代码逻辑与测试零改动。


## [0.12.0] - 2026-12-12

### 新增

- **受控目录预置 root-action（site-dir-provision，ADR-0079 方案 A R3）**：info.json
  声明 dir_provision = {target_template:"<install>/sites/<domain>", mode:"0755",
   owner_source:"plugin_identity"}、writes_host=false，不执行外部命令、不写
   changes.jsonl（安装内 A 圈自管，回滚靠 rm -rf <install>）；requires_kore
   下界抬到 >=0.1.19（上界 <0.2.0 不变），pkg/pluginapi 依赖同步到 v0.6.3。
- **默认站点根动态化**：注入合法 KORE_INSTALL_DIR 时，未显式传 root 的新站默认落在
   <install>/sites/<domain>（与 R2 受控目录预置和 SDK 站点根策略同布局）；未注入或注入值
   非法（相对路径 / .. / 非规范 / 控制字符 / 软链特征）时安全回退 /var/www/<domain>。
   显式 root 永远优先，既有站点不迁移；default_root_base / outside_install 提示同步。

### 测试

- roots_test.go 增正例（注入取安装内根、未注入回退 /var/www、显式 root 优先、
   安装内根过 SDK NginxPolicyWithSiteRoots 形状）与反例（.. / 相对 / 控制字符 /
   软链特征一律安全回退），既有测试零回归。


## [0.11.1] - 2026-12-01

### 修复

- **伪静态规则改为「唯一落点 = vhost 内联受管块」，删除 `.inc` + include 方案（task-190）**：
  0.11.0 会额外写 `<plugin-data>/rewrite.d/kore-site-<domain>.rewrite.inc`，但那个文件
  **从未被任何 include 引用**——内核内容策略 `nginx.vhost.v2` 只剥离唯一固定的 WAF
  include（`include /etc/nginx/conf.d/kore-waf-*.inc;`），其余 include 一律被 v1
  「无条件拒绝 include」拒掉。也就是说：规则真正生效靠的一直是 vhost 内联块，`.inc`
  只是一个没人读的旁路产物，还拖出「两处落点、失败一起回滚」的事务复杂度。
  0.11.1 把它整体删除：不再创建 `rewrite.d/`、不再写 `.inc`、结果里不再返回
  `inc_path` / `inc_class` / `included`；`set` 返回新增 `vhost_path` 便于前端显示落点。
  回滚因此只剩一处（`applyEditWith` 的 vhost 备份），不会再出现半完成态。
- **校验与内核 tokenizer 同口径**：`#` 只能出现在 token 起点（URI 里的 `#` 必须加引号）、
  引号只能出现在 token 起点、拒绝 `${...}` 复合变量与 token 中间的 `{` / `}`。
  这四类以前会被插件放行、但在内核校验/`nginx -t` 处报错——现在写入前就拒绝，
  维持「过本校验 ⇒ 过内核策略」的性质。
- **跨仓同源 golden**：新增 `TestRenderVHostMatchesKernelGoldens`，把 `renderVHost`
  的输出与 `kore/internal/core/httpapi/testdata/site-rewrite-inline-vhost*.conf` 逐字节
  钉死；kore 侧再用内核自己的 `pluginapi.ValidateNginxVHostV2Fragment` 校验同一批
  fixture（正向），并把旧 include 方案与危险规则作为反例。

### 测试

- **真 nginx E2E 改为验证内联落点**：`tests/e2e/site_rewrite_e2e_test.go` 在隔离的
  `nginx:alpine` 容器（独立端口 18891、宿主目录按原路径挂载）上跑
  create → `curl` 基线 → `site.rewrite.set` → `curl /old-path/` 得 301、
  `curl /news/x` 命中被 rewrite 的真实文件 200 → 危险规则被拒且站点不受影响 →
  `site.rewrite.remove` → `curl` 恢复 404 且 vhost 逐字节回到建站形态。
  0.11.1 起断言只看 vhost 内联受管块，不再检查 `.inc` 旁路；docker 不可用时整体 skip。


## [0.11.0] - 2026-12-01

### 新增

- **自定义伪静态（`site.rewrite.get` / `site.rewrite.set` / `site.rewrite.remove`）**：
  站点详情可维护手写 rewrite 规则（竞品 BT / 1Panel 都有这个面，也是迁移伪静态的前置
  能力）。与既有固定模板的 `site.getRewrite` / `site.setRewrite` 并存——模板管
  `location /` 的常见形态，本组方法管模板覆盖不到的手写规则。
  - **生效面**：vhost 内联受管块 `# >>> kore-site:rewrite-custom >>>`，位置在固定 WAF
    include 之后、`root` 之前（= 早于本 server 内任何 `return` / `rewrite`，且不与 WAF
    include 冲突）。自带 `location /`（或 `^~ /`）时默认静态块自动让位，不会再撞
    `duplicate location`。
  - **受控产物**：`<plugin-data>/rewrite.d/kore-site-<domain>.rewrite.inc`，类目
    `nginx.site.rewrite.d`（目录 / 后缀 `.inc` / 权限 0640 / 上限 32 KiB 在这里定义一次）；
    原子写，vhost 应用失败时与 vhost 一起回滚。
  - **四道门**：写 → `nginx -t` → `nginx -T`（受管块标记必须出现在已加载配置里）→
    reload；任一门失败回滚 vhost 与 `.inc` 并回 `E_INVALID` / `E_CONFLICT` / `E_UPSTREAM`。
  - **白名单**：只放行 `location` / `if` / `rewrite` / `return` / `try_files`，上下文与内核
    `nginx.vhost.v1/v2` 逐条对齐（`rewrite` 只在 location/if、`return` 只在 server/location、
    `if` 只在 location、`try_files` 只在 location）；`include` / `load_module` / `root` /
    `alias` / `proxy_pass` / `fastcgi_pass` / `access_log` / Lua·Perl·njs 族一律拒绝，
    绝对文件系统路径与 `..` 一律拒绝。上限：32 KiB / 100 行 / 单行 512 字符。
  - 与既有槽位互斥：规则自带 `location /` 时自动清除反向代理（同槽位）；与固定模板
    模板同时占用 `location /` 时**明确拒绝**并提示先 `site.setRewrite template=none`。

### 测试

- 单测 `rewrite_custom_test.go`：26 条拒绝面（危险指令 / 绝对路径 / 上下文越界 / 结构
  错误）+ 迁移正例 + 落点与位置契约 + 幂等（同文本重设短路、块不叠加）+ 语法门失败回滚
  （vhost 与 `.inc` 同时回滚）+ 第四道门（`nginx -T` 缺标记回滚）+ remove 逐字节恢复 +
  槽位互斥 + 长度上限。
- E2E `tests/e2e/site_rewrite_e2e_test.go`（`-tags e2e`）：隔离 `nginx:alpine` 容器上跑
  create → set → `curl /old-path/` 301 → `curl /news/x` 命中被 rewrite 的真实文件 200 →
  remove → 404 且 vhost 逐字节回到建站形态；docker 不可用时整体 skip。

## [0.10.2] - 2026-12-01

### 新增

- **`site.bindSSL` 支持自定义 TLS 监听端口（`tls_port`）**：默认 `443`，与 0.10.1 行为
  逐字一致；取值 `1–65535`，且不得与站点 HTTP 监听端口相同（同一地址:端口不能同时以
  明文和 ssl 监听）。省略该参数时：已绑定 SSL 的站点**保持原端口**（编辑不重置），未绑定
  的站点用 `443`。端口以 vhost 的 `listen <port> ssl` 为唯一事实来源——create 覆盖、
  各类 `applyEdit` 编辑与 `list` 触发的 v2 全量重渲染都走「解析 → 改状态 → 整体重渲染」，
  自定义端口不会被任何重渲染路径覆盖回 443。
  `force_https` 的 80→TLS 跳转目标同步使用实际端口：默认 443 保持 `https://$host$request_uri`
  逐字兼容，自定义端口写 `https://$host:<port>$request_uri`，不再跳回未监听的 443。
- **`site.get` 的 `ssl` 子视图新增 `tls_port`**：回读实际生效的 TLS 监听端口（旧 vhost
  无该信息时为 `443`）。

### 修复

- **特权端口权限错误可操作**：TLS 端口 `<1024` 时，若 `nginx -t` / `-s reload` 因权限被拒，
  错误消息点名该端口属于特权端口，并在 `detail.hint` 给出下一步——以 root（或
  `CAP_NET_BIND_SERVICE`）运行 nginx，或改用 `≥1024` 的端口（如 `8443`）。`≥1024` 端口的
  权限失败不会被误归因为特权端口。
- **端口范围/冲突错误可操作**：非法端口回 `E_INVALID` 并给出合法区间与 8443 示例；
  与 HTTP 端口冲突时同时给出替代端口与「先调整站点 port」的处置建议。

### 测试

- 新增 `l2_tlsport_test.go`：默认 443、8443 渲染、省略参数保留既有端口、
  `site.setIndex` / `site.create` / `site.list`（含 v1→v2 升级重渲染）后仍为 8443、
  非法端口（0/负数/越界）拒绝、HTTP 端口冲突拒绝、渲染片段通过 `nginx.vhost.v2`
  等价策略校验（v1 全量 + 每 server 一条固定 include）、特权端口权限错误文案、
  `force_https` 跳转目标随自定义端口（8443）变化且默认 443 逐字不变。

## [0.10.1] - 2026-12-01

### 修复

- **默认站点根回归 `/var/www/<domain>`（ADR-0069）**：未显式指定 `root` 时不再落
  `$KORE_PLUGIN_DATA/sites/<domain>`，改为与内核 `nginx.vhost.v2` 的
  `SiteRootPrefixes` 一致的 `/var/www/<domain>`。0.10.0 在真内核上未传 `root` 的建站
  会被受控写以「站点根不在允许前缀内」拒绝（`E_INVALID`，WAF P1 E2E P1-1）；
  本版本起默认路径即可建站。显式 `root` 仍永远优先；既有站点不迁移。
- **`KORE_PLUGIN_DATA` 检测保留为提示**：检测到该变量时打一条一次性 WARN，说明零侵入
  默认根（`<data>/sites/<domain>`）待单独策略评审（ADR-0069）；不改变默认根、不静默落盘。
- **`site.list.default_root_base` 同步为 `/var/www`**：前端「新站点将落在哪里」与后端
  同源，不再展示插件数据目录。
- **`outside_install` 提示更新**：不再提示未实现的 `site.move`，改为说明当前
  `nginx.vhost.v2` 策略只允许 `/var/www/`、零侵入默认根待 ADR-0069 复审，且不自动搬迁。

## [0.10.0] - 2026-11-30

### 新增

- **WAF P1 固定 include（ADR-0068 §3.2）**：`renderVHost` 在每个 `server {}` 内固定输出
  一行 `include /etc/nginx/conf.d/kore-waf-*.inc;`——普通站一个 server 一行，
  `force_https` 的 80→443 跳转 server 也各一行；位置在 `listen` / `server_name` / TLS
  之后、`root` 之前，且早于该 server 内任何 `return` / `rewrite`。glob 零匹配时
  `nginx -t` 仍通过，未启用 WAF P1 时零行为变化。
- **升级后全量重渲染（ADR-0068 §3.2 第 4 条）**：插件首次调用（每个业务方法构造
  store 时）幂等重渲染全部已管理 vhost（含停用站点在插件目录的 `.disabled` 副本），
  记录 `total / rewritten / already_current / disabled / server_blocks` 数量；
  已是 v2 形态时只读盘比对，不写盘、不跑 nginx。
- **回退通道 `vhost-write-v1`**：升级失败时用 v1 类目/策略把**旧内容**写回
  （v2 策略不接受没有固定 include 的旧正文）；正常业务路径禁止使用。

### 变更

- **写盘切到 v2 类目/策略**：`root_actions` 的 `vhost-write` 由
  `nginx.conf.d` / `nginx.vhost.v1` 切到 `nginx.site.v2.conf.d` / `nginx.vhost.v2`；
  新建与全部 L2 编辑都渲染 v2 形态。
- **`requires_kore` 提升到 `>=0.1.15 <0.2.0`**：v2 类目/策略由内核 0.1.15 起提供，
  旧内核会在清单校验阶段 fail-closed（不会静默写入）。

### 修复

- **升级失败不半升级**：重渲染任一步失败（写入失败、`nginx -t` 失败、`nginx -T`
  覆盖度不足、重载失败）按逆序恢复升级前内容，回退后 `nginx -t` 通过才 reload；
  回退不完整或无法确认全部 vhost（清单路径漂移、文件缺失/不可读、来历不明）时
  所有业务入口 fail-closed，错误 detail 用 `migration.reverted / config_valid /
  verified` 三个字段分开报告，不再用单一「已回滚」混表。

### 说明

- 本仓钉住的 `pluginapi` 版本尚未发布 P1-K2 导出常量（`NginxWAFP1IncludeDirective`），
  因此 include 行以同值常量落在 `render.go` 并用单测逐字钉死；SDK 发版后改为直接引用。

## [0.9.0] - 2026-11-29

### 修复

- **mode=off 不再静默成功（方案 DESIGN-CLEAN-SITE §1.2C / P1）**：本机没有 nginx 时
  `site.create` 虽然能写盘，但 `nginx -t` / `-s reload` 被跳过，旧版仍返回
  `applied=true, test_skipped=true`——前端据此渲染「站点已建好」并给浏览器 CTA，实际无人服务。
  现在只在**校验与重载都真的执行且成功**时返回 `applied=true`；否则
  `applied=false, config_saved=true, status="saved_not_applied"`，并附白话 `message`
  （配置已保存·未生效，装 nginx 后重新建站即可）。`site.delete` 同口径。
- **默认站点根不再写死 `/var/www`（P1）**：`site.list` 新增 `default_root_base`
  （`<KORE_PLUGIN_DATA>/sites` 或历史 `/var/www`），`site.create` 新增 `root`（实际落盘根）
  与 `default_root`（该域名的默认根）；前端未手改目录时**不提交 root**，由后端决定。
- **E_CONFLICT 带具体路径与处理建议（P1）**：消息含完整 vhost 路径，`detail.hint` 明确
  「宿主已有文件，插件不会自动删除或覆盖；请改名或迁移」。
- **受控写目录与回报路径同源（方案 §1.2E）**：走内核 `file_write`/`file_delete` 时
  读写、同名冲突检查与回报目录统一为协议类别固定的 `/etc/nginx/conf.d`；
  若 `host_conf_dir` 指向别处，写路径 fail-closed 返回 E_INVALID 并给出两个路径，
  不再出现「写到 A、读/查冲突在 B」的分叉。

### 新增

- **无 nginx 时后端给可执行下一步**：`site.list` 在 `nginx_mode=off` 时返回
  `nginx_install_command`（按 `/etc/os-release` 识别 apt/dnf/apk/pacman/zypper）与
  `nginx_container`（探测到的运行中 nginx 容器，供前端「一键连接」；识别不出时为空，不猜命令）。

## [0.8.3] - 2026-11-26

### 变更

- 补齐七语言文档、安全披露配置、Git Flow 分支模型与 Star 提示（开源工程标准化）；版本按 patch 递增，重打签名 tag，历史 tag 不动。
## [0.8.2] - 2026-11-25

### 修复

- **补 `requires_root: true`（协议 §3.1.3 / ADR-0018）**：`info.json` 声明了 5 条
  `root_actions` 却缺顶层 `requires_root: true`，内核 `registry.validateRootActions`
  在安装期直接回 `E_INVALID`（原文「声明了 root_actions 必须同时设置 requires_root:true」），
  导致 `site@0.8.1` 在线升级 400、本地仍停在 0.4.4。本次仅补这一个顶层布尔字段，
  不动任何 action 的 argv / target / 形状（逐条仍过 `pluginapi.ValidateRootAction`），
  版本 bump 0.8.1 → 0.8.2（`manifest.json` 同步），同 `id@version` 唯一 sha 不受影响。

## [0.8.1] - 2026-11-24

### 变更

- **升 `pluginapi` 到 v0.3.0（`pkg/pluginapi/v0.3.0` tag）**：本仓 `go.mod` 从 v0.1.3 升到
  v0.3.0，`go.sum` 重算（`go.mod` 摘要未变，与 v0.1.3 一致）。v0.3.0 起 SDK 自带
  `RootAction.FileWrite` / `RootAction.FileDelete` 与 `ValidateRootAction` 的 ADR-0052 /
  ADR-0053 校验分支——之前「SDK 没有该字段」的前提已不成立。
- **删掉反射守卫与两处 SKIP**：`rootactions_test.go` 删除 `sdkHasFileWrite()` /
  `sdkHasFileDelete()`（`reflect.TypeOf(...).FieldByName`）及其 `SKIP ValidateRootAction(...)`
  分支；`file_write` / `file_delete` 两条动作现在**无条件**过 `pluginapi.ValidateRootAction`。
  「SDK 无该字段」的降级路径改成编译期保证（直接引用 `action.FileWrite` / `action.FileDelete`），
  不存在「跑不到就算过」的缝。
- **测试去重**：删掉本地 `declaredFileWrite` / `declaredFileDelete` / `declaredRootAction`
  三份镜像 schema，断言直接落在 SDK 协议类型上；类别目录改由 SDK
  `FileWritePrefixClasses["nginx.conf.d"].Dir` 比对常量，漂移即 FAIL。判据一条没放宽。

## [0.8.0] - 2026-11-24

### 变更

- **删站 / 停用 / 启用迁到内核受控通道（ADR-0053）**：`root_actions` 新增 `vhost-delete`
  （`file_delete{prefix_class:"nginx.conf.d"}`，`writes_host=true`，`target=/etc/nginx/conf.d/`，
  无 `argv`、无静态 `purge_op`）。v0.7.0 只迁了「写」，装 root 后 `kore-site` 对 `conf.d`
  没有目录写权限，`deleteLocked` 的 `os.Remove` 与 `toggle` 的 `os.Rename` 都会 DAC 失败
  （`E_INTERNAL`）；本次把三条路径全部收口到通道：
  - **删站** = 内核受控删除 `vhost-delete`（删前强制备份进 `<install>/data/backups`，
    账本 `purge_op=file.restore`，故删除仍是可回滚动作）；
  - **停用** = 内容备份到插件自有目录（`KORE_STATE_DIR/kore-site-<domain>.conf.disabled`）+ `vhost-delete`；
  - **启用** = 从插件自有目录读回 + `vhost-write`（`file_write`）写回，成功后删备份。
- **消灭 `conf.d` 里的 `.conf.disabled` 孤儿**：停用副本改落插件自有目录，不再在 `conf.d` 做
  `rename`；升级前遗留的 `<name>.conf.disabled` 随删除尽力清理（不被 `*.conf` 匹配，不影响 nginx）。
- **删除的插件侧备份改落 `KORE_STATE_DIR`**：`deleteWithBackup` 的同目录备份在 root 形态下
  同样 `EACCES`；走受控删除时不再写第二份（内核已强制备份），回落本地删除时写插件可写目录。
- **回滚也走通道**：清单写失败 / `nginx -t` 或 `reload` 失败时，恢复片段用 `file_write`、
  撤销启用用 `file_delete`；不再依赖 `os.Rename`（同样需要目录写权限）。
- **`requires_kore` 保持 `>=0.1.1 <0.2.0`（不放宽、不虚抬）**：内核 `CHANGELOG [0.1.1] - 未发布`
  的首个发布版本即含 `file_delete`（`VERSION=0.1.1`，`file_delete` 晚于 `pluginapi v0.2.0` tag 合入），
  所以这个下界已经覆盖「首个含受控删除的内核版本」；`file_delete` 的 G-14 断言需在
  `make version-check` 同轮补（属内核仓库，本次未改）。
- **SDK 依赖不变（仍钉 `pluginapi v0.1.3`）**：通道调用是 `action_id + args` 的 JSON 线上协议，
  不需要 `pluginapi.FileDelete` 类型；`v0.3.0` tag 发出前不为一个尚不存在的版本升 `go.mod`。
  声明形状按本仓既有口径用本地定形 + 反射守卫断言，`sdkHasFileDelete()` 在内核 SDK 升到含
  `RootAction.FileDelete` 后自动接管协议校验（与 `file_write` 的 `sdkHasFileWrite()` 同构）。

### 测试

- 新增 `vhostdelete_test.go` 五条行为证据：① 受控删除的**线上形状**（UDS 假内核：路径 /
  Bearer / `action_id=vhost-delete` / 单层文件名 / **不带 `content`**）；② 删站调的是删除通道且
  本地零 `os.Remove`；③ 通道回 `E_NEED_ROOT` → 同码 + 受控删除 hint（不含 `chmod/chown`）；
  ④ 停用后 `conf.d` 片段消失 + 插件目录备份逐字节一致 + `conf.d` 无 `.disabled` 孤儿 + 启用原样写回；
  ⑤ `nginx -t` 失败时经受控写回滚且不残留备份。
- `rootactions_test.go` 扩展：`file_delete` 形状断言（与 `argv` 互斥、`writes_host`、`target` 等于
  类别目录、无静态 `purge_op`），SDK 未含该字段时**显式 skip 并写明所需版本**（不放宽成本地宽松校验）。
- **反例自证**：把 `info.json` 的 `vhost-delete` 声明去掉 → `TestVHostDeleteDeclarationPresent` 与
  `TestRootActionsDeclared` 同时 FAIL（实测输出见回报），恢复后全绿。
- **真机 root e2e 未执行**：本机非 root，无法让 `kore-site` 真处于「对 `/etc/nginx/conf.d` 无写权限」
  的状态；root 步骤与预期断言见回报（未标注通过）。

## [0.7.0] - 2026-11-24

### 变更

- **写 vhost 从「目录授权」迁到内核受控写通道（ADR-0052 K4）**：`root_actions` 新增
  `vhost-write`（`file_write`：`prefix_class=nginx.conf.d` / `mode=0644` /
  `content_policy=nginx.vhost.v1` / `max_bytes=262144`，`writes_host=true`，
  `target=/etc/nginx/conf.d/`）。`create` / 编辑类方法渲染出的片段改由内核
  `file_write` 落盘（备份、原子替换、`root:root 0644` 属主复核、审计 begin/end、
  `changes.jsonl` 与 `purge_op` 回滚均在内核侧完成），插件不再自己
  `os.CreateTemp` + `rename`。
- **删除 `E_NEED_ROOT` 的「目录授权」hint**：`chgrp kore-site <conf.d>` /
  `chmod 2775` / `setfacl` 的建议全部移除——那条路被 ADR-0052 否决（实测
  `access_log` 注入 = root RCE）。降级口径改为「以 root 启动 Kore，写 vhost 走
  内核受控写通道；插件自身不需要 root，也不要给 conf.d 目录授权」。
- **站点清单迁到 `KORE_STATE_DIR`**：清单与清单锁是插件状态不是 nginx 配置；
  生产形态下 conf.d 由 root 持有 0755、插件不可写，清单必须放进插件私有状态目录
  （未注入 `KORE_STATE_DIR` 的测试/本地布局仍回落到 conf.d）。
- **`requires_kore` 收窄为 `>=0.1.1 <0.2.0`**：旧内核的 root-action 解码用
  `DisallowUnknownFields`，收到 `content` 字段直接 `E_INVALID`；0.1.1 起内核接受
  `file_write` 声明与 `content` 正文。
- **已知缺口（如实披露，不静默）**：删除 / 停用 / 启用仍依赖目录内 `remove/rename`，
  内核目前只有「受控写」原语、没有「受控删除」原语。真机 root 形态下这三条会在
  目录 DAC 上失败（返回 `E_INTERNAL`）；等内核补齐受控删除后单独发版。`create`
  与编辑类写已完全走通道。
- **真机 root e2e 未执行**：本机非 root，`/etc/nginx/conf.d` 为开发态假象；
  K4 的 root 验证步骤与断言见 `docs/`/回报（未标注通过）。

### 测试

- `root_actions` 自检：exec 动作仍走 `ValidateRootAction`；`file_write` 动作断言
  与 `argv` 互斥、`writes_host`、`target` 等于类别目录、`mode/content_policy/max_bytes`
  逐项匹配（SDK 尚未含 `RootAction.FileWrite` 时按协议**显式 skip**并写明所需版本）。
- 新增行为证据：`create` 经注入通道落盘且**本地零落盘**；通道回 `E_NEED_ROOT`
  时同码 + hint 且不含 `chgrp/chmod/setfacl`；`KORE_STATE_DIR` 下清单落状态目录。
- 反例自证：删掉 `info.json` 的 `vhost-write/file_write` 声明后
  `TestVHostWriteDeclarationPresent` 与 `TestRootActionsDeclared` 双双 FAIL。

## [0.6.0] - 2026-11-24

### 新增

- **PHP-FPM 支持，修复「伪静态下拉摆着 wordpress/thinkphp/discuz，选了永远跑不起来」（P0 诚实性缺陷）**：
  `render.go` 生成的 vhost 此前**完全没有 PHP-FPM 块**，只有静态 `try_files`——而 `rewriteTemplateBodies`
  提供 `wordpress` / `laravel` / `thinkphp` / `discuz` 四个 PHP 模板。选 WordPress = 得到一个
  「配着美化链接、nginx 却不解析 `.php`」的站点：`.php` 被当静态文件 404 或直接下载。
  **这不是"简陋"，是配置与事实不符的诚实性缺陷。**
- **正交设计（不改三路互斥）**：PHP 是追加在 content 块之后的独立受管块 `kore-site:php`，
  与 `location /` 的静态/伪静态/反代**并存**。WordPress 同时需要「`location /` 美化链接」与
  「`location ~ \.php$` 交 FPM」，把 PHP 塞进 `writeContentBlock` 的互斥 switch 会把伪静态顶掉
  （nginx 正则 location 优先于前缀 location，但两者必须同时存在）。
- **版本来源**：`site.create` 新增可选 `php_version`（`auto` = 探测最高版本，`8.3` = 必须命中）；
  新增 `site.setPHP`（可带显式 `socket`）/ `site.unsetPHP` / `site.getPHP`。
  版本解析优先级：入参 `socket` > `config.php_fpm_socket`（新配置项，容器模式必填）> 扫描
  `/run/php`、`/var/run/php`、`/run/php-fpm`、`/var/run/php-fpm` 下的**真实 unix socket**（高版本优先）。
- **无 PHP 环境必须明确报错**：探测不到 FPM 时 `create` / `setPHP` / PHP 伪静态模板一律回
  `E_INVALID` + 「请先安装 PHP-FPM（apt install php-fpm / dnf install php-fpm）」，
  且 `create` **一个字节都不落盘**——绝不静默生成一个跑不起来的静态站。
- **伪静态与 PHP 联动**：`setRewrite` 选 PHP 模板时，已有 PHP 直接放行；没有则自动补上并回
  `php_auto_enabled=true` + `php_version`；探测不到 FPM 则**拒绝**（不是警告），保证「选了就能跑」。
  `unsetPHP` 在仍启用 PHP 伪静态模板时拒绝（先 `setRewrite none`），避免整站 404。
- **结果字段只报事实**：`site.create` 的 `php_enabled` / `php_version` / `php_socket` 从**实际落盘的
  vhost 解析**得出，不是回显入参意图（反例自证时这条会立刻变红）；`site.get` 增 `php` 子视图，
  `site.status` 增 `php_enabled` / `php_version`。显式 socket 在宿主不可见时（容器场景）
  回 `php_socket_verified=false` + 提示，不假装验证过。
- **安全边界**：`fastcgi_pass` 只写 `unix:` 绝对 socket（字符集 `A-Za-z0-9._/@+-`，与 root 同级注入防线）；
  `location ~ \.php$` 内固定 `try_files $uri =404`，不存在的 `.php` 不拼给 FPM；
  FastCGI 参数内联（不 `include fastcgi_params`），vhost 片段自包含。
- **测试**：`php_test.go` 覆盖 PHP 站有 `fastcgi_pass`（断言具体 socket 路径）/ 纯静态站**无**
  `fastcgi_pass` / 无 FPM 时 `create` 报错且不落盘 / wordpress 无 PHP 被拒且 vhost 不变 /
  wordpress 自动补 PHP 且伪静态与 PHP 块并存 / `unsetPHP` 依赖校验 / 显式 socket 注入防线 /
  配置 socket 兜底与版本冲突 / 克隆沿用 / render↔parse 幂等；
  **反例自证**：去掉 `writePHPBlock` 调用后 5 条用例 FAIL（含 `TestPHPSiteExplicitVersion`），恢复即绿。
  既有 `setRewrite`/`clone` 用例改用具真实 unix socket 的 `fakeFPMSocket`（探测只认 socket，不能用 touch 造假）；
  `tests/fault` 的 fixture 也给真 socket，让 `setRewrite` 的故障注入仍打在「写盘后校验失败 → 回滚」路径上。
- 版本 0.5.0 → 0.6.0（新增能力，minor）；`manifest.json` 同步；`info.json` 新增 3 条 `method_capabilities`
  （`site.setPHP` / `site.unsetPHP` = `system:admin`，`site.getPHP` = `system:read`）。
- 未验证项：**与真实 PHP-FPM 的连通性**（本机无 php-fpm 包、无 nginx 容器）。验证方式：
  装 `apt install php8.3-fpm` 后 `site.setPHP {domain, php_version:"auto"}` → 在站点根放 `index.php`
  → `curl http://<domain>/index.php` 期望执行输出而非下载；再 `site.getPHP` 核对 socket 一致。

## [0.5.0] - 2026-11-24

### 新增

- **声明 3 条 `root_actions`，修复「建站功能根本不可用」（P0）**：插件降权后以 `kore-site` 运行，
  写 `/etc/nginx/conf.d`、`nginx -t`、`nginx -s reload` 都需要 root，此前**零声明**等于连申请通道都没有。
  现按 ADR-0022 声明 `nginx-test`（`nginx -t`）、`nginx-reload`（`nginx -s reload`）、
  `nginx-dump`（`nginx -T`）三条固定 argv，形状全部落在 `rootpolicy.go` 的 `nginx` 条目内，
  且该形状**没有 Tail**——运行时追加任何参数都会被内核拒绝（`TestRootActionsRejectAppendedArgs`）。
- **执行改走内核提权通道**：host 模式下 `nginx -t/-T/-s reload` 经内核 UDS 的
  `POST /api/v1/plugins/site/root-action` 执行（`rootaction_client.go`，Bearer token，只允许调用本插件已声明动作），
  不再由插件进程直连 `exec` 去撞权限；docker 模式不变（`docker exec … nginx` 在容器内执行）。
- **非 root 降级（E_NEED_ROOT + 可操作提示，不崩）**：
  - 命令因权限被拒（内核 `E_NEED_ROOT` 或直连输出 `permission denied`）→ `E_NEED_ROOT` + hint；
  - 写 vhost 失败且 `conf.d` 属主是 root、当前用户非 root → `E_NEED_ROOT` + 目录授权 hint；
  - 其余权限失败保持 `E_INTERNAL`（不把所有失败归因 root，`cf0cd25` 的 boundary 断言原样通过）。

### 边界与未验证项

- **写 vhost 仍未走提权通道**：ADR-0022 的 13 条受控命令没有文件写原语；ADR-0028 一期的受控写白名单
  不含 `/etc/nginx/conf.d` 且尚未接线到 root-action。要真正以 root 写 `conf.d` 需内核侧先改 ADR-0028 §3（复审条件 #1）。
  当前可行解：给插件用户目录写权限（hint 内已给出 `chgrp`/`chmod`/`setfacl` 具体命令），或把 `host_conf_dir`
  指向插件可写目录并由宿主 `nginx.conf` include。
- **root 下的通道成功路径未在本机验证**（本机非 root）：只实测了非 root 的 `E_NEED_ROOT` 路径
  （`tests/boundary/needroot_test.go`，实测输出见发版证据）。验证方式见 README「权限模型」末段。
- 新增单测：声明双向一致（`TestRootActionsDeclared`）、形状无停服语句（`TestRootActionsReadOnlyShape`）、
  追加参数被拒（`TestRootActionsRejectAppendedArgs`）、通道优先与 id 对齐（`TestHostRunnerUsesPrivilegeChannel`）、
  `E_NEED_ROOT` 结构化升级（`TestNeedRootFromChannel`）、非权限错误不误归因（`TestOtherChannelErrorsNotAttributedToRoot`）。
- 版本 0.4.4 → 0.5.0；manifest.json 同步。

## [0.4.4] - 2026-11-24

### 修复

- **并发建站丢站点（P1 数据丢失）**：`kore-site-manifest.json` 的「读-改-写」没有跨进程互斥，
  多实例共享同一 conf.d 时（内核重启/升级期间新旧实例重叠，或两实例共用配置目录），
  各自读到旧清单再写回，后写者覆盖先写者。实测 8 个真实进程并发建站后清单只剩 1–2 条，
  文件层面的 vhost 都在、`site.list` 却漏站点。
  修复：`site.create` 与 `site.delete` 的「读清单 → 落 vhost → 写回清单」整段进入
  `flock`（Windows 为 `LockFileEx`）排他临界区；锁固定在旁路文件
  `kore-site-manifest.json.lock` 上（清单本身用 rename 原子替换，锁在清单 inode 上会随替换失效）。
  读者（`site.list` / `site.get` / `site.status` / `site.clone` / 配置读取）**不加锁**：
  rename 保证任何时刻读到的都是某个完整版本，避免无谓的读侧串行化。
- 锁由内核在进程退出时释放（故障注入用例会 `SIGKILL` 插件），不会留下悬挂锁；
  遇到不支持跨进程文件锁的平台显式报错，不退化成无声的进程内互斥。
- 清单**文件格式与语义不变**（`version: 1`，同字段同含义），不涉及协议兼容性变更。
- 边界用例新增 `TestBoundaryConcurrencyManifestNoLostUpdate`：8 实例并发建站后断言
  ① 清单条目数 == 8、② 每个 vhost 的 `server_name` 唯一且无交叉串扰、③ 无 `.tmp` 残留 / 无数据竞争
  （`-race` 插桩进程），并断言事后 `site.list` 返回 8 条。修复前该用例稳定 FAIL（清单只剩 1 条）。
- 版本 0.4.3 → 0.4.4；manifest.json 同步。

## [0.4.3] - 2026-11-23

### 变更

- **消费 ADR-0023 阶段 C 插件数据根**：未显式指定 `root` 时，默认站点根改为
  `$KORE_PLUGIN_DATA/sites/<domain>`（内核注入，落在安装目录内、属主 `kore-site`）；
  未注入该变量时回退历史默认 `/var/www/<domain>`，并向 stderr 打一条 WARN 说明"非零侵入模式"
  （不静默降级）。显式配置（`site.create` / `site.clone` 传入的 `root`）永远优先，插件不改写。
- **既有站点绝不迁移**：重复 `site.create` 未带 `root` 时保留原 vhost 里的根目录，不会因为默认值
  变化把线上站点根搬走（回归测试 `TestExistingSiteRootNotMigrated`）。
- 新增只读标记：`site.status` / `site.list` 在站点根位于 `KORE_INSTALL_DIR` 之外时返回
  `outside_install: true` + `outside_install_hint`（提示可用 `site.move` 迁入）。**不实现自动搬迁**；
  未注入 `KORE_INSTALL_DIR` 时无法判定，不误报。
- 单测：有/无 `KORE_PLUGIN_DATA` 的默认根解析、显式 root 优先、旧站点保持、outside_install 标记
  （含安装目录内外两种场景）。
- 版本 0.4.2 → 0.4.3；manifest.json 同步。

## [0.4.2] - 2026-11-23

### 新增

- `site.traffic {domain, log_path?, lines?}`：只读站点流量统计，解析 nginx **combined** access_log。
  数据源优先级：显式 `log_path` > vhost 里的 `access_log` 指令 > 约定路径
  `/var/log/nginx/<domain>.access.log` > `/var/log/nginx/access.log`。
  返回总请求数、发送字节、独立 IP 数、时间窗口、状态码分类（2xx/3xx/4xx/5xx）、热门路径 Top10、
  请求 IP Top10，并按实际解析行数如实给出 `parsed` / `skipped`。
- **只读且不伪造**：只读日志末尾最多 4 MiB（`lines` 1..5000，默认 500），不写任何文件、不联网、
  不起定时器（G-19）。读不到日志时返回 `available=false` + `reason`（`no_log_file` /
  `permission_denied` / `no_entries`）+ `tried` 路径列表 + 可操作 hint（如何加 access_log 或修权限），
  不返回任何编造数字。
- 安全：`log_path` 只允许 `/var/log/` 与 `KORE_STATE_DIR` 内的文件，拒绝相对路径与 `..`，
  避免插件变成任意文件读取器。
- `method_capabilities` 补 `site.traffic = system:read`（只读分类表同步）；单测覆盖解析统计、
  无法解析行计数、非法路径拒绝、三种空态。
- 版本 0.4.1 → 0.4.2；manifest.json 同步。

## [0.4.1] - 2026-11-23

### 新增

- `site.setPassword {domain, username, password}` / `site.clearPassword {domain}`：站点级
  HTTP Basic 认证。密码只以 **Apache apr1（MD5-crypt，`$apr1$`）哈希**写入 vhost 同目录的
  `kore-site-<domain>.htpasswd`（0644，nginx worker 可读）；明文不落盘、不进 vhost、不进任何返回体，
  返回只给 `enabled` / `username` / `changed` / `hash_scheme` 与生效状态。
- vhost 改动复用 `applyEdit` 的「原子写 → nginx -t → reload → 失败回滚」闭环；auth 段是受管注释块
  （`kore-site:auth`），清除即整段移除并删除密码文件。设置失败会同时回滚 vhost 与 htpasswd。
- 幂等：同用户同密码不重写 vhost、不触发 reload（复用旧盐重算校验）；重复清除返回 `changed=false`。
- 口令策略：密码 8..128 字符、拒绝换行/NUL；用户名 1..32 位字母数字与 `._-`，字母数字开头。
- `method_capabilities` 补 `site.setPassword` / `site.clearPassword = system:admin`；
  单测覆盖设置、清除、幂等、弱口令拒绝与**返回体不回显密码/哈希**，并用 openssl apr1 向量对照哈希实现。
- 版本 0.4.0 → 0.4.1；manifest.json 同步。

## [0.4.0] - 2026-11-23

### 新增

- `site.clone {source_domain, new_domain, root?, copy_root?}`：复制已托管站点的完整 vhost 配置
  （server_name / root / SSL / 伪静态 / 反向代理 / 重定向 / index）到新域名；复用既有
  `store.create`（原子写 + 清单 + 冲突保护）与 `applyEdit`（nginx -t → reload → 失败回滚）闭环。
- `copy_root=true` 时递归复制站点根目录；按 ADR-0023 零侵入 / G-31，**源与目标目录都必须在
  `KORE_STATE_DIR` 内**，拒绝符号链接与设备文件，上限 10 万文件 / 2 GiB；宿主 `/var/www`
  请只克隆配置（copy_root=false）后由运维迁移。
- 冲突语义：目标域名已托管 → `E_CONFLICT`（不覆盖）；源站点不在清单 → `E_NOTFOUND`；
  同域名克隆 → `E_INVALID`。
- `method_capabilities` 补 `site.clone = system:admin`（写类）。
- 版本 0.3.1 → 0.4.0；manifest.json 同步。

## [0.3.1] - 2026-11-23

### 修复（补全方法级 capability，§3.5 #12）

- **补 `config.get` / `config.set` 方法级声明**：`site.config.get = system:read`、`site.config.set = system:admin`。0.3.0 只声明了 16 个业务方法，`config.*` 未声明时内核回退插件级 `capabilities`（`system:admin`），于是**配置读取也按 admin 类写 `invoke.*` 审计**——本次补齐后 `config.get` 按 `system:read` 判定，**配置读取不再进 admin 审计**；`config.set` 仍为 admin。
- `method_capabilities` 16 → 18 条。内核侧无需改动：`validate.go` 的键域校验（`<id>.<action>`）、动作段规则（`^[a-z][a-zA-Z0-9]*(\.[a-z][a-zA-Z0-9]*)*$`，天然接受 `config.get` 这种点分动作）与 6 项特权白名单，及 `invoke_capability.go` 的取用顺序（方法级命中优先、未命中回退插件级）本来就覆盖这两条。
- 版本号 0.3.0 → 0.3.1（patch：只补 capability 声明与版本元数据，不改任何业务逻辑——三态 `site_dir_state` / `site_dir_reason` 与 16 个 verb 行为保持 0.3.0 原样），`manifest.json`（内嵌 manifest）同步 bump。

### 测试

- `methodcaps_test.go` 断言拆成两组，对应插件里两条真实分发路径：
  - 业务方法（16 条）：继续与 `siteverbs.go` 的 `verbRegistry` 双向对齐（声明 ⊆ 实现、实现 ⊆ 声明）+ 锁定只读/写分类；
  - `config.*`（2 条）：单独断言「必须存在且 `get=system:read`、`set=system:admin`」。config 由 `methods.go` 的 `dispatch` 直接分发（配置面板通用契约）、不实现 `verbHandler`，**不塞进 `verbRegistry`**，否则分发 switch 与注册表会出现两个事实来源。
- 新增防回归断言 `TestMethodCapabilitiesDomainScoped`：`info.json` 声明的每个键都必须以 `site.` 为域（内核该条 fail-closed，写错一个键整份清单加载失败）。
- 反例验证（干净树复现）：新断言 + 0.3.0 的 `info.json`（16 条）→ `FAIL: 声明 16 条，期望 18 条`；旧断言 + 0.3.1 的 `info.json`（18 条）→ `FAIL: 声明 18 条，期望 16 条`——证明断言必须拆组，不能靠把 config 塞进 verbRegistry 过关。

## [0.3.0] - 2026-11-23

### 新增（方法级 capability，§3.5 #12）

- `info.json` 新增 `method_capabilities`（16 条）：只读方法 `list` / `status` / `get` / `getRewrite` → `system:read`，其余 12 个写方法 → `system:admin`。内核按方法取用（`validate.go` 校验 + `invoke_capability.go` 取用），只读调用不再按 admin 类写 `invoke.*` 审计；未声明的方法仍回退插件级 `capabilities`。
- 版本号 0.2.0 → 0.3.0（新增对外字段，minor），`manifest.json`（内嵌 manifest）同步 bump。
- 兼容披露：`config.get` / `config.set` 本次未纳入方法级声明，仍回退插件级 `system:admin`（`config.get` 仍按 admin 判定）；如需一并下沉到 `system:read` / `system:admin`，另行发版。

### 修复（容器模式站点目录三态，§3.5 #6）

- `site.status` / `site.get` 新增 `site_dir_state` ∈ `present` / `absent` / `unknown` 与 `site_dir_reason`（仅 unknown 非空）；两处同口径。容器模式改用 `docker exec <container> test -d <root>` 判定（argv 固定、不经 shell、20s 超时）：退出码 0 = present；退出码 1 且无输出 = absent；docker daemon 报错 / 125-126 / 启动失败 / 超时 / vhost 无 root = unknown，不再把「查不到」误报成「目录不存在」。
- 兼容策略：保留 `site_dir_exists` 布尔字段，取值恒为 `site_dir_state == "present"`，既有调用方语义不变（unknown 与 absent 都是 false）；需要区分「未知」与「不存在」的调用方读新字段。宿主模式判定不变（`os.Stat`：ENOENT / 非目录 = absent，其余读失败 = unknown）。

### 测试

- 单测（`sitedir_test.go`）：宿主三态（存在 / 缺失 / 非目录 / 空 root / 相对 root / ENOTDIR）、容器三态（present / absent / 退出码 1 带 stderr / 125 / 126）、降级路径（docker 不在 PATH、docker exec 超时）、`site.status` 字段接线、「无 vhost → unknown」、`site.get` 同口径。
- 一致性测试（`methodcaps_test.go`）：`info.json.method_capabilities` 与 `siteverbs.go` 的 `verbRegistry` 双向断言（声明 ⊆ 实现、实现 ⊆ 声明）+ 锁定 16 方法与只读/写分类；`info.json` 与 `manifest.json` 的 id/version/capabilities 同步断言。
- 故障注入（`tests/fault/sitedir_test.go`）：docker 缺失、docker daemon 报错、vhost 无 root 三条降级路径均回 `unknown` 且插件仍能正常应答 `kore.shutdown`。

## [0.2.0] - 2026-11-23

- feat: 支持容器内 nginx（docker exec 校验与重载）
- build: 位级可复现打包（stage chmod + tar --mode 归一、size_bytes 收敛），二进制改嵌 manifest.json，消除同版本 sha 漂移

## [0.1.0] - 2026-11-22

### 新增

- 首个 M2 站点管理插件骨架（`depth_level = production`），协议 `kore.plugin.v1` / `lifecycle = resident`，能力 `system:admin`。
- `kore.hello` 三步握手：发 `kore.hello`（§5 全字段 + `id`/`token` 别名）→ 读响应帧 → 校验 `ok`/`id`/协议主版本。
- 会话循环：读帧 → 按 `method` 分发 → 写 `response`，回显 `id` 与 `req_id`；未知方法回 `E_NOTFOUND`。
- 站点方法 `site.list` / `site.create` / `site.delete`：参数校验 + 独立 conf.d vhost 原子写/备份/清单（M4-B）。
- 安全校验：`domain` 正则白名单（小写、≥2 标签、≤253 字符）拒绝路径穿越；`default_server=true` 直接回 `E_INVALID`（红队 R6）。
- 目标路径固定为独立 `conf.d/<domain>.conf`，不触碰宿主主配置（提案 §2 M2-A）。
- `Makefile`：`build` / `dist`（回填 `size_bytes`、生成包内 `SHA256SUMS` 与包旁 `.sha256`）/ `check` / `clean`。
- 单测：`net.Pipe` 模拟主壳侧，覆盖握手、站点方法、非法参数与 `req_id` 回显。

### 建站闭环（M4-C）

- `site.create` 补完整链路：原子写 vhost/清单 → `nginx -t` 校验（失败回滚 conf 与清单并回 `E_INVALID` + nginx 输出）→ `nginx -s reload`（失败回 `E_UPSTREAM`，明确站点已写入但未生效）。
- 新增 `site.status`：返回 `conf_exists` / `test_passed` / `site_dir_exists` / `loaded`（`nginx -T` 精确匹配 `server_name`）/ `managed`。
- `site.delete` 删除后同样执行校验与重载；任一失败恢复删除前 vhost 与清单。
- `site.list` 每条补齐 `exists` / `test_ok` / `reloaded` 真实状态。
- 命令执行安全：环境变量只提供命令前缀，`-t` / `-s reload` / `-T` 由插件固定注入，argv 不拼接任何 RPC 入参；`root` 增加配置注入字符校验。
- 新增 docker nginx:alpine 端到端（`-tags e2e`）：create 命中 200、坏 conf 被 `nginx -t` 拦截、失败回滚后配置仍合法、delete 后不再命中站点。

## [Unreleased]

### 新增（容器内 nginx）

- 新增 `nginx_mode`（`auto|host|docker|off`，默认 `auto`）：auto 先找宿主 `nginx` 命令，找不到再用
  `docker ps` 挑镜像名含 nginx 的运行中容器，都没有则 `off` 并在 `nginx_reason` 明确写出
  「未检测到 nginx（宿主与容器都没有）」，不再静默 `test_skipped`。
- docker 模式命令固定 argv：`["docker","exec",<container>,"nginx"]` + `-t` / `-s reload` / `-T`；
  容器名硬校验 `^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`，不经过 shell；命令超时 20s。
- 新增配置契约 `site.config.get` / `site.config.set`：`nginx_mode` / `docker_container` /
  `docker_conf_dir` / `host_conf_dir` 四项写入 `<KORE_STATE_DIR>/config.json`（0600、原子替换），
  保存后下一次调用立即生效（`restart_required=false`）；环境变量 `KORE_NGINX_MODE` 等作为兼容入口。
- 写路径前置校验（docker 模式）：宿主 `host_conf_dir` 存在且可写（否则 `E_INVALID` + 挂载提示）→
  容器存在（`docker inspect` 失败回 `E_UPSTREAM`）→ 容器内 `docker_conf_dir` 必须确实由该宿主目录
  挂载而来（`-v /etc/nginx:/etc/nginx` 这类父目录挂载按最长前缀匹配），避免「写成功但容器读不到」。
- 所有写操作与 `list` / `status` 结果新增 `nginx_mode` / `nginx_reason`，前端可把「未检测」渲染成原因。
- 新增真实容器 E2E `TestDockerContainerMode`：`config.set` 配 docker → create 后
  `curl Host: ct.kore.test` 返回 200 + 标记、`nginx -T` 命中 server_name → 坏 conf 时
  `status.test_passed=false` 且插件回滚、真实 `nginx -t` 仍通过 → delete 后 curl 不再命中、`nginx -T` 已卸载 →
  `docker_container="../../etc"` 被 `E_INVALID` 拒绝。

### 新增（L2 可用）

- 站点配置以 vhost 注释标记块为唯一事实来源：解析（`parse.go`）↔ 渲染（`render.go`）互为逆运算，
  写操作统一走 `applyEdit` 编排（备份 → 原子写 → `nginx -t` → reload → 失败回滚），
  目标状态与现状一致时短路（`changed=false` + `test_skipped`）。
- `site.bindSSL` / `site.unbindSSL`：443 监听 + 证书 + TLS1.2+ 固定套件 + 默认 80→443 跳转
  （`force_https=false` 时 80/443 并存）；证书路径必须规范化绝对路径、字符集白名单且真实存在。
- `site.setRewrite` / `site.getRewrite`：伪静态模板枚举 `none|wordpress|laravel|thinkphp|discuz|nextjs`，
  写入注释块并可整体替换；`getRewrite` 从注释块解析模板名；不接受自定义原始 nginx 片段。
- `site.setProxy` / `site.unsetProxy`：`location /` 反代，`ws=true` 补 WebSocket 升级头；
  上游只接受 `http://host:port`（正则挡 userinfo/路径/注入）。反代与伪静态互斥，互相设置时自动清对方。
- `site.setRedirect` / `site.unsetRedirect`：`location = <from_path>` 精确匹配重定向，`code` 默认 301；
  `to_url` 只允许 http(s) 或站内 `/` 路径（挡 `javascript:` / `data:` / `//host`），最多 32 条。
- `site.disable` / `site.enable`：vhost 改名 `.conf.disabled` / 改回 `.conf` + test/reload，失败改回原名，配置不删。
- `site.setIndex` / `site.get`：默认文档（默认 `index.html index.htm index.php`）与完整配置摘要
  （root/port/index/ssl/rewrite/proxy/redirects/enabled/disabled）。
- `site.list` / `site.status` 增补 `disabled` 信号：停用站点 `exists=true`、不参与"已加载"判定，
  不再让 `list.applied` 因设计内停用而变 false。
- 重新 `site.create` 覆盖既有托管站点时保留 L2 状态（SSL/伪静态/反代/重定向/index），只更新 root/port。
- 单测：12 个新方法的正常路径、参数校验、`nginx -t` 失败回滚、幂等短路；docker e2e 新增
  `TestDockerNginxL2`（https 200 / http 301 / wordpress / 反代后端 / 302 / 启停 / index 六步）。
- 文件按能力拆分，新增文件均 ≤200 行；只读巡检拆到 `inspect.go`。

### Fixed

- `site.list` / `site.status` 增加 `test_skipped` / `reload_skipped` / `test_output`，区分「本机未配置 nginx、没测」与「测了挂了」；前端据此渲染灰色未检测而不是红色失败。

## [v0.8.3] - 2026-11-25

### Added

- 补齐开源工程标准化：新增简体中文 / English / Español / Français / Deutsch / Русский / Português 七语言文档（`locale/` 与 `docs/DETAIL*`）、安全与依赖更新配置（dependabot / CODEOWNERS / SECURITY 译文）、贡献指南的分支模型说明，以及中文 CHANGELOG 语义化版本条目。
- 新增本地 `develop` 分支约定与 SSH 签名 tag 约定（历史 tag 不动）。

### Changed

- README 增加七语言切换行与 Star 支持提示；对应版本标签 `v0.8.3` 仅作为工程标准化发布标识，`info.json` / `manifest.json` 的运行时版本与 `dist` 产物保持不变，避免发布包 sha 漂移。
