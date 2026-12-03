# 维护与分支发布

[English](<MAINTAINING.en.md>) · [总览](<README.md>) · [变更记录](<CHANGELOG.md>)

此清单供维护者在用户明确提出后续更新时复用。它不创建定时任务，不持续监听，也不授予无人值守自动推送权限。本次已明确授权的发布可按既定范围完成，无需重复请求同一授权。

## 固定约定

- 唯一 origin：git@github.com:copypasteltd/data-governance-MCP.git。
- main／docs／app／admin／extension／server 均保留完整源码，仅根阅读视角不同。
- APP 和 ADMIN 同属一个 Web bundle；extension 是 MV3 客户端；server 是同一部署中的 Node 后端。
- 本地发布 worktree 位于原工作目录之外，例如 D:/dev/copypaste/data-governance-MCP-publication/ 下的各分支目录。
- 初次 v2.16 基线 c9da4f92ac66938779020f9d6cbf127369612c0f 是部分验收，不因上传而改变。

## 可重复更新步骤

1. 记录本次用户要求、预期变更、当前 main 和六个远端 ref。检查发布 worktree 无无关改动；保留用户已有工作。
2. 在 main 完成已授权变更。核对正式[需求文档](<docs/需求文档.md>)和[开发文档](<docs/产品开发文档.md>)；功能与状态声明须有对应证据。
3. 更新所有受影响中英文指南、根入口和[变更记录](<CHANGELOG.md>)。历史 14.xx 作为不可变版本证据保留；新增当前状态，不覆盖旧结论。
4. 运行与改动相关的验证。源码变更按范围构建、类型检查、有限测试；纯文档检查链接、语言配对、Markdown 与媒体。记录未跑、失败、取消、跳过和依赖复用，不累加重叠测试为 AT。
5. 将可公开验证摘要放在[验证目录](<docs/validation/README.md>)，机器结果见[状态 JSON](<docs/validation/current-status.json>)。去除秘密、用户数据和主机绝对路径；保留真实 partial 状态。
6. 在 main 提交可审阅的明确路径清单。媒体注明合成演示数据、示意时间与实际认证状态；不要将演示包装成验收。
7. 为 docs／app／admin／extension／server 从新的 main 提交各建临时准备分支。按对应[指南入口](<guides/docs/README.md>)替换根 README 与英文配对，根相对链接做归一化；其余完整源码继承 main。
8. 将每个准备提交与对应旧远端分支比较。若旧视角 tip 已为 main 祖先，直接使用准备提交；否则通过正常 merge 保留旧 tip 为祖先，解决根 README 差异后提交。禁止 force、reset 覆盖远端独有工作。
9. 比较六个准备 ref：除预期根 README 差异外，源码／正式文档／验证快照应与本次 main 一致。检查每个新 ref 都是旧远端 ref 的后继，所有跨分支与媒体链接可解析。
10. 按已授权范围一次原子非强制推送六个精确 ref。服务器若拒绝或远端前移，读取新状态并重新整合；不改用强推或静默降级为分批发布。
11. 读取远端 refs，核对六个提交与预期完全一致；记录结果与公开链接。推送成功只说明发布成功，不改变功能验收等级。

原子推送形式（占位 ref 必须替换为上一步已审阅的本地 ref）：

~~~bash
git push --atomic origin prepared-main:refs/heads/main prepared-docs:refs/heads/docs prepared-app:refs/heads/app prepared-admin:refs/heads/admin prepared-extension:refs/heads/extension prepared-server:refs/heads/server
~~~

不在文档、脚本或 Git URL 中保存 Git 密码、token 或私钥；沿用操作者配置好的认证。不要为发布修改未知全局 Git 配置。

## 运维变更与验收

原生 Node 24／pnpm 10／PG17，不调度 Docker／WSL／VM。数据库迁移只在独立 owner 环境运行，常驻服务保留受限账号。备份前实际停写，MAINTENANCE_MODE 只是操作者声明；恢复保留相同 DATA_DIR 和匹配历史密钥。不要自动回退数据库迁移或以重生密钥修复恢复。

当前 31 项为 21 pass／9 fail／1 cancelled；16 项单测和 1 项真实 PG 检查仅验证同模块有限边界。任何后续通过声明必须指向新证据，路线图估计不成为 GA 或 SLA 承诺。安全报告见[安全说明](<SECURITY.md>)。

## 仓库工具

~~~bash
node scripts/publication-check.mjs
# Commit reviewed main documentation/source changes first.
node scripts/publication-branches.mjs plan
node scripts/publication-branches.mjs prepare
# Inspect all worktrees; push only within the authorized update scope.
node scripts/publication-branches.mjs push
node scripts/publication-branches.mjs verify
~~~
