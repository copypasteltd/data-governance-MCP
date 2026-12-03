# 安全说明与私下报告

[English](<SECURITY.en.md>) · [总览](<README.md>) · [贡献说明](<CONTRIBUTING.md>)

当前 v2.16 是部分验收快照，不宣告生产安全认证、GA、审计全通过或固定修复时限。已知验证与未验边界见[公开验证](<docs/validation/README.md>)；源码发布不改变该状态。

## 报告渠道

请勿将可利用细节、企业数据或秘密放进公开 Issue。优先使用仓库[私密漏洞报告入口](<https://github.com/copypasteltd/data-governance-MCP/security/advisories/new>)（仅在维护者启用时可用）。若入口不可用，通过你已经获得的权利人／维护者私下渠道联系；尚无渠道时，公开 Issue 仅请求私下联系方式，不包含漏洞细节。本文件不虚构邮箱、赏金计划、服务时限或支持版本承诺。

报告可包含：受影响提交与组件、最小合成复现、所需权限、预期／实际边界、影响、脱敏 request_id 和建议修复。只测试你拥有或明确获准的环境；不要访问其他企业、未知进程、生产数据或外部供应商。

## 当前安全边界

- 服务端根据当前主体、企业、动作、空间／目录／文件限制、来源与放行状态判定；适用 deny 优先。
- 平台管理、企业审核、阅读、下载、AI 取用和审计导出分开，不靠前端隐藏按钮作为权限控制。
- 多来源知识执行来源交集；来源撤回或限制变化触发复核，不能自动恢复披露。
- AI／外部增强默认关闭；管理员按用途、数据类别和当前权限启用。客户端不是独立可信授权方。
- OAuth 使用准确 issuer／audience／回调与 PKCE；MCP session ID 不能代替 token。API 与 MCP audience 不混用。

## 部署秘密与维护

使用[环境模板](<.env.example>)填写外部受限私有配置。常驻 PG 账号应非 owner、NOSUPERUSER、NOBYPASSRLS；迁移与 bootstrap 在独立环境运行，不把 owner 凭据交给服务。SESSION／OIDC／STORAGE 密钥限制服务账号读取并单独安全备存，恢复保留匹配历史密钥与相同 DATA_DIR。

精确信任直接代理和允许的 origin；不要将内网 PG 或应用端口直接暴露。身份、API、MCP 和敏感响应禁缓存。日志和问题附件不包含 token、Cookie、密码、云密钥或默认全文。意外泄露先吊销／轮换受影响凭据，再协调清理；删除 Git 文件不能撤回已泄露秘密。

备份前实际停止写入和任务，MAINTENANCE_MODE 不是停服开关。备份脚本产物包含敏感数据且不自行加密，需受限存储与独立加密措施；企业云桶版本／保留另行管理。

## 有限保证

同模块 guard 仅保护同一已加载模块实例的直接 awaited 回调、finally 和事务尾部；不证明其他进程／worker／重复模块／detached writer 已静止。FS 与 PG 不构成原子事务；不承诺 secure erase、全副本库存完整、OS 崩溃恢复或已送出字节追回。

当前 31 项为 21 pass／9 fail／1 cancelled。新单测和真实 PG 有限检查不能替代完整 AT、Linux／云／CF／供应商／商店与容量验收。修复应附相应新证据，并按[维护流程](<MAINTAINING.md>)传播至全部源码视角。
