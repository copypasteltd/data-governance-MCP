import { useEffect, useRef, useState, type FormEvent } from "react";
import { api, ApiError, isAbort } from "./api";
import { useSession } from "./session";
import { Alert, Button, Dialog, ErrorState, Field } from "./ui";

/** Challenges retain no original URL/body/callback: a mutation is never replayed. */
export function Reauthentication() {
  const session = useSession();
  const [challenge, setChallenge] = useState<string | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [pending, setPending] = useState(false);
  const [notice, setNotice] = useState(false);
  const request = useRef<AbortController | null>(null);
  const password = useRef<HTMLInputElement>(null);
  const otp=useRef<HTMLInputElement>(null),recovery=useRef<HTMLInputElement>(null);
  const clear = () => {
    request.current?.abort();
    request.current = null;
    if (password.current) password.current.value = "";
    if(otp.current)otp.current.value="";if(recovery.current)recovery.current.value="";
    setChallenge(null); setError(null); setPending(false);
  };
  useEffect(() => {
    const unsubscribe = api.subscribeSecurity(event => {
      if (event.type === "reset") { clear(); setNotice(false); }
      else if (event.type === "reauth-required") {
        setChallenge(event.requestId); setError(null); setNotice(false);
      }
    });
    return () => { unsubscribe(); request.current?.abort(); };
  }, []);
  useEffect(() => { clear(); setNotice(false); }, [session.generation]);
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending || !password.current?.value) return;
    const controller = new AbortController();
    request.current = controller; setPending(true); setError(null);
    const current_password = password.current.value;
    password.current.value = "";
    const code=otp.current?.value.trim()||"",backup=recovery.current?.value.trim()||"";if(otp.current)otp.current.value="";if(recovery.current)recovery.current.value="";
    if(code&&backup){setPending(false);setError(new Error("验证码与恢复码只能选择一种"));return;}
    try {
      const result = await api.request<{ reauthenticated_at: string; recent_until: string }>("/auth/reauth", {
        method: "POST", signal: controller.signal,
        body: { current_password,...(code?{otp:code}:{}),...(backup?{recovery_code:backup}:{}), ...(window.location.pathname.startsWith("/admin") ? { platform: true } : {}) },
      });
      if (controller.signal.aborted) return;
      if (!result.data.reauthenticated_at || !result.data.recent_until)
        throw new ApiError(200, "INVALID_RESPONSE", "未取得近期认证状态，请重新查询会话。");
      await session.refresh(true);
      if (controller.signal.aborted) return;
      api.notifySecurity({ type: "reauthenticated" });
      clear(); setNotice(true);
    } catch (failure) {
      if (!controller.signal.aborted && !isAbort(failure)) setError(failure);
    } finally { if (!controller.signal.aborted) setPending(false); }
  }
  return <>
    {notice && <Alert tone="success">近期身份已验证。原操作没有执行或自动重放；请重新核对当前内容并再次明确确认。</Alert>}
    {challenge !== null && session.actor !== null && <Dialog title="验证当前登录身份" onClose={clear} pending={pending}>
      <form className="formStack" onSubmit={submit}>
        <Alert tone="warning">敏感操作需要近期认证。验证只更新当前 HttpOnly 会话，不会执行原操作；完成后必须再次明确确认。</Alert>
        <Field label="当前密码" required><input ref={password} name="current_password" type="password" autoComplete="current-password" required maxLength={256} autoFocus /></Field>
        <Field label="MFA验证码（已启用时填写）"><input ref={otp} name="otp" inputMode="numeric" pattern="[0-9]{6}" maxLength={6} autoComplete="one-time-code"/></Field>
        <Field label="一次性恢复码（与验证码二选一）"><input ref={recovery} name="recovery_code" type="password" maxLength={100} autoComplete="off"/></Field>
        <ErrorState error={error} />
        <div className="formActions"><Button onClick={clear} disabled={pending}>取消</Button><Button type="submit" variant="primary" disabled={pending}>{pending ? "正在验证…" : "验证身份（不执行原操作）"}</Button></div>
      </form>
    </Dialog>}
  </>;
}
