package main

// root action id 常量：**代码与 info.json 的唯一对照**。
//
// 为什么用常量而不是散落的字符串：声明在 info.json、调用在代码里，两边一旦漂移
// 就只有运行期才会暴露（代码调一个没声明的 id → 内核拒绝；声明一个没人用的 id
// → 多一条无用攻击面）。单测 `TestRootActionsDeclared` 双向比对这两个集合。
//
// 三条动作都**不带追加参数**：ADR-0022 的 nginx 形状（-t / -s reload / -T / -v / -V）
// 没有 Tail，运行时追加任何 token 都会被内核拒绝——这正是「插件不能把提权通道
// 变成任意 nginx 调用」的硬约束。
const (
	// rootActionNginxTest 是 `nginx -t`：配置语法检查。
	rootActionNginxTest = "nginx-test"
	// rootActionNginxReload 是 `nginx -s reload`：热重载（不给 stop/quit：停服等于 DoS）。
	rootActionNginxReload = "nginx-reload"
	// rootActionNginxDump 是 `nginx -T`：打印已加载配置并校验（只读，用于读现有 vhost）。
	rootActionNginxDump = "nginx-dump"
	// rootActionVHostWrite 是 file_write 受控写（ADR-0052 K4 / ADR-0068 §3.2）：把渲染好的
	// vhost 片段写进 /etc/nginx/conf.d，不执行外部命令。0.10.0 起声明为 v2 类目
	// `nginx.site.v2.conf.d` + 策略 `nginx.vhost.v2`（v1 + 唯一固定 include）。
	rootActionVHostWrite = "vhost-write"
	// rootActionVHostWriteLegacy 是**升级失败回退**专用的 v1 受控写（ADR-0068 §13.3）。
	//
	// 为什么必须有第二条写动作：内核按**动作声明**的类别/策略校验正文，v1 旧内容
	// （没有固定 include）无法通过 v2 策略；没有 v1 通道时「回退到旧内容」只能靠
	// 插件进程直写 conf.d——生产里必然 EACCES，等于无法回退。正常业务路径禁止调用
	// 本动作，只允许 rollbackV2Upgrade 使用。
	rootActionVHostWriteLegacy = "vhost-write-v1"
	// rootActionVHostDelete 是 file_delete 受控删除（ADR-0053）：删 conf.d 里本插件的
	// vhost 片段。删站/停用不再由插件进程 os.Remove——装 root 后 kore-site 对 conf.d
	// 没有目录写权限，那条路必然 DAC 失败；删除前内核强制备份进 <install>/data/backups，
	// 账本 purge_op 恒为 file.restore，所以删除仍是可回滚动作。
	rootActionVHostDelete = "vhost-delete"
	// rootActionDirProvision 是受控目录预置（ADR-0079 R3 / ADR-0023 A 圈）：
	// 插件只在 info.json 声明形状；domain 目录由内核 R2 在建站时按插件身份预置，
	// 插件进程自己不调用它（也不提供删除 domain 目录的反向原语）。
	rootActionDirProvision = "site-dir-provision"
)

// codeRootActionIDs 是代码**真正会调用**的动作 id，顺序即 info.json 的声明顺序。
//
// 新增一条动作时必须同时改三处：本切片、info.json、调用点；漏了哪处单测都会红。
var codeRootActionIDs = []string{
	rootActionNginxTest,
	rootActionNginxReload,
	rootActionNginxDump,
	rootActionVHostWrite,
	rootActionVHostWriteLegacy,
	rootActionVHostDelete,
}

// declaredOnlyRootActionIDs 是只声明、由内核按请求执行的受控原语：插件进程不调用。
// 与 codeRootActionIDs 拼接后即 info.json 的完整声明顺序，由单测双向守护。
var declaredOnlyRootActionIDs = []string{rootActionDirProvision}
