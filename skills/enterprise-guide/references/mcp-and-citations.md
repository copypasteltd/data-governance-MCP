# M1六工具、授权与准确引用

对应：API v1、MCP协议2025-11-25、skill 0.1.0。输入以连接后实际tools/list schema为准；工具缺失时不编造能力。

| 工具 | scope | 输入要点 | 边界 |
| --- | --- | --- | --- |
| get_my_access_context | knowledge:search | 空对象 | 本人企业、允许动作/空间，非完整策略导出 |
| search_knowledge | knowledge:search | query、可选space/tag filters、limit默认8，兼容请求最大50；实际每次最多8项、cursor | keyword，有限已放行有权片段/准确引用；无权计数标题不泄露 |
| get_knowledge_entry | knowledge:read | entry_id、可选明确version、cursor | 已放行条目有限sections，保持来源约束 |
| read_document_excerpt | files:read | file_id、version_id、chunk_ids或准确locator、max_chars默认3000，兼容请求≤12000、cursor | 实际每次≤3000字符，单文件≤6chunks，无原件下载权，不把部分内容称全文 |
| request_file_access | access:request | version_id或本人invitation_id严格二选一、actions、channel=web、reason、requested_until、idempotency_key16–80 | 有限申请，不是批准或AI外发 |
| get_request_status | tasks:read | kind=access_request/task/ingest_submission、id | 本人或职责内状态，不返待审正文 |

不接受user_id、tenant_id、token或自由URL改变主体。默认仍为关键词检索；semantic/hybrid只有实际能力明确启用时可用，缺配置按服务端错误处理，不把关键词结果改名为语义。默认不含上传工具，任何模式均没有企业放行工具。

## 按企业显式启用的贡献工具

仅当tools/list实际发现并且本人授权包含ingest:write时，才可调用prepare_ingest、begin_ingest_upload、upload_ingest_part、complete_ingest_upload、submit_ingest。prepare_ingest只建元数据计划，返回原plan_hash及confirmation_url；必须请本人打开该实例可信Web页核对企业、目标、逐项hash／意图／基础版本／租约并完成CSRF确认。没有“确认工具”，模型声明confirm=true无效。后续每步保留同一plan_id／plan_hash与原幂等键；单片最多256KiB、canonical base64、最多10项／总100MiB，范围变更需重新计划。complete仍只是候选，submit只送企业待审，不授予release、改权、原件下载或AI外发。宿主无法安全读取本次用户选中的File或可靠保存原键时转Web／扩展，不创建终端代理。

## 标准连接与授权

- 唯一外部MCP为本实例/mcp；用户CF+反代入口不是应用身份，不能凭CF邮箱或客户端名放行。
- protected resource metadata为/.well-known/oauth-protected-resource/mcp，issuer为PUBLIC_BASE_URL/oidc；code与token均带/mcp resource，PKCE S256。
- 首期精确预注册client/redirect，未经实现不得宣告dynamic registration/CIMD。MCP session只用于路由，不是身份。
- API resource为/api，扩展token不能透传到/mcp；MCP token也不能替代扩展API授权。不要收集或抄写任何token。
- 企业在可信同意页选择，grant绑定subject/client/tenant/resource/scope；切企业重新授权，不用请求body覆盖tenant。
- 每请求仍查当前成员/策略/来源/放行/用途。grant、账号、企业被撤销立即阻断新请求，不靠短期token维持旧权。获准client可按标准offline_access+prompt=consent取得旋转refresh，固定原企业/受众、重用撤grant、最长8小时，绝非永久会话。宿主须singleflight刷新；失败/未知不重用旧refresh。

## 分页、错误和受控输出

输出包括request_id、data、warnings，结构化结果与text同值；完整响应有64KiB预算。truncated/next_cursor表示需明确续读，不截坏JSON、不把上限当完整结果。search/工具清单cursor v2绑定本人、企业、verified client、grant、resource、工具、查询与授权epoch；旧cursor或换grant/client后从头查询，不能跨授权复用。引用仍绑定当前授权。search/excerpt较大请求会返回effective cap warnings；get_my_access_context.limits是实际8/3000/6，不是兼容输入上限。64KiB计算包含JSON转义、text与structuredContent重复副本和协议封装，故不能按正文字符数推断容量。get_knowledge_entry每次最多3500字符，部分结果必须按next_cursor续读。

六工具共享的outputSchema显式包含成功data或{error:{code,message,retryable}}，以便官方SDK校验业务错误。request_file_access为非只读、无破坏动作、凭调用者原idempotency_key幂等；所有工具annotation不授资源权。403/404业务结果统一不确认隐藏资源存在。CallToolResult.isError=true是业务失败，HTTP认证、JSON-RPC格式或未知method分别处理；不要把HTTP200或空content当业务成功。初始化/工具时限与429/503看实例实际提示，不无限重试。

## 引用规范

引用必须保留服务返回的resource类型、确切version与真实locator（page/paragraph/line/sheet+cell/section），以及受控Web uri。引用不包含云bucket/key、AK、原件永久URL或预签名Get旁路。

建议回答：

> 在当前企业与权限范围内，检索到“项目交接清单”（合成示例）。根据版本V所返回的第3段，交接需核对责任人。来源：[受控版本引用](https://knowledge.example.invalid/app/files/11111111-1111-4111-8111-111111111111?version=22222222-2222-4222-8222-222222222222)。

上例仅说明引用结构：域名、ID、版本和结论均为合成，不是真资料，不是秘密，不可当成实际已读证据。生产回答只使用真实调用的确切定位，没定位就明确不提供定位。

不要输出“我已看完全库”“已获下载权所以可以交外部AI”“收藏后永久可读”。普通多来源派生物保留来源交集；脱敏发布件引用不擅自披露内部原件ID/标题。
