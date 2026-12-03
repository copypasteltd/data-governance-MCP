# 变更记录

[English](<CHANGELOG.en.md>) · [总览](<README.md>) · [维护清单](<MAINTAINING.md>)

此记录区分源码增量、验证结论与公开文档发布。v2.16 是交付快照标识；[根包元数据](<package.json>)仍为 0.1.0，不将文档版本冒称 npm 正式发布。

## 未发布

后续已授权更新在此记录事实、受影响界面／协议、迁移、兼容性与实际验证。没有提交记录不预填“已完成”，也不把路线图日期当发布日期。

## 2026-12-03 · v2.16 部分验收公开整理

- 围绕冻结 main 基线 c9da4f92ac66938779020f9d6cbf127369612c0f 整理双语入口、角色指南、维护／贡献／安全说明及公开验证快照。
- main／docs／app／admin／extension／server 使用同一 origin 并保留完整源码，按读者更换根 README。
- 新增导航不取代两份正式需求／开发文档；历史 14.xx 记录保留，私有本地证据路径不可当公开下载链接。
- APP／ADMIN 为同一 Web 构建，MV3 扩展单独构建；演示媒体使用合成数据并注明认证状态与验收边界。
- 本条为发布内容说明，不单凭记录证明远端推送、生产部署或验收完成。

- 本次已生成13张真实合成页面截图、4段WebM、4段GIF；另附70条去除正文/凭据/查询串的响应元数据。采用最高2fps采样，时序不作为性能证据。
- Archify四个门通过；Draw.io XML与有限SVG、Mermaid甘特图已配套，主代理核对三种预览。保留早期生成回执，最终结论见[图表验证摘要](<docs/diagrams/validation-summary.json>)。
- 六个分支已采用原子非强推发布并读回核对；[发布脚本](<scripts/publication-branches.mjs>)和[检查脚本](<scripts/publication-check.mjs>)供后续同步更新。

## v2.16 · 同模块批量包生命周期守卫

在同一 JavaScript isolate／已加载模块实例中，以规范化 dataDir、tenant 和 batch key 阻止直接等待回调及事务尾部尚未结束时的同 key 重入。异常与 commit／rollback／连接释放期仍保留所有权，结束后释放。

有限验证：16 项生命周期／路径单测通过；1 项真实 PostgreSQL backend 终止检查通过。后者暂停在调用 rename 前，证明 PG 锁消失而旧回调尚存活的窗口，并非已提交 OS rename 的 pending 观测。独立重建 install／build／typecheck exit 0，安装复用核对后的隔离依赖，不是空依赖安装。

**最近 31 项仍为 21 pass／9 fail／1 cancelled。** extras 父测试超时与 G12 statement_timeout 保留；新 helper 检查不替代该组。未宣告跨进程 fencing、detached writer 静止、FS+PG 原子性、secure erase、完整 60 AT 或全部 35 项目标完成。详见[公开验证](<docs/validation/README.md>)和[开发文档](<docs/产品开发文档.md#1422-v216同模块批量包回调生命周期守卫2026-12-03>)。

## 历史索引

- v2.15：已知下载包保留／清理互斥、准确版本向量清理，见[开发文档 14.21](<docs/产品开发文档.md#1421-v215本地派生物保留批量包生命周期与向量清理2026-12-03>)。
- v2.14 及更早：保留[开发文档第 14 节](<docs/产品开发文档.md#14-源码交付与实际验证>)的各版本事实和边界，不累加旧测试为当前验收。

发布之后的修改应同步更新本记录和英文配对；推送文件不会自动改变上述历史结果。
