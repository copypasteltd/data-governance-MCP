import { useEffect, useState } from "react";
import type { Policy } from "@ekg/contracts";
import { API, mutate } from "../api";
import { useOperation } from "../hooks";
import { useSession } from "../session";
import { Alert, Button, ErrorState, Field } from "../ui";
import type { Row } from "../data";

export function PolicySimulator({ policy }: { policy: Policy }) {
  const session = useSession();
  const [account, setAccount] = useState(session.actor?.id ?? "");
  const [version, setVersion] = useState("");
  const [action, setAction] = useState("read");
  const [result, setResult] = useState<Row | null>(null);
  const op = useOperation(), policyKey = JSON.stringify(policy);
  useEffect(() => { setResult(null); }, [policyKey, session.actor?.id, session.actor?.tenant_id]);
  return (
    <details>
      <summary>按主体、动作与可选真实版本解释权限</summary>
      <div className="formStack sectionGap">
        <Field label="稳定账号 ID" hint="服务端从当前企业数据库加载主体、角色与权限组，不采信手填角色。">
          <input value={account} disabled={op.pending} onChange={(e) => { setAccount(e.target.value); setResult(null); }} maxLength={36} />
        </Field>
        <Field label="真实版本 ID（可选）" hint="填写后检查该固定版本的当前完整 PDP 上下文；留空仅解释本地有限策略，不能视为完整允许。">
          <input value={version} disabled={op.pending} onChange={(e) => { setVersion(e.target.value); setResult(null); }} maxLength={36} />
        </Field>
        <Field label="待检查动作">
          <select value={action} disabled={op.pending} onChange={(e) => { setAction(e.target.value); setResult(null); }}>
            {["read", "download", "ai", "review_content"].map((value) => <option key={value} value={value}>{value}</option>)}
          </select>
        </Field>
        <Button type="button" disabled={op.pending || !account.trim()} onClick={() => {
          setResult(null);
          void op.run(() => mutate<Row>(API + "/policies/simulate", version.trim()
            ? { version_id: version.trim(), account_id: account.trim(), action }
            : { policy, account_id: account.trim(), action }), setResult);
        }}>{op.pending ? "正在查询解释…" : "查询策略解释"}</Button>
        <ErrorState error={op.error} />
        {result && <Alert>
          {result.incomplete_resource_context === true && <p><strong>上下文不完整：</strong>有限策略的 allow 不是文件最终 permit；未核对来源、目录、安全状态、渠道及审批。</p>}
          <pre>{JSON.stringify(result, null, 2)}</pre>
          <p>这是 simulation，不表示已保存、授予取用许可或扩大访问范围。</p>
        </Alert>}
      </div>
    </details>
  );
}
