import {
  createContext,
  useContext,
  useEffect,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { useLocation } from "react-router-dom";
import type { Actor } from "@ekg/contracts";
import { api, API, isAbort, mutate } from "./api";
import { rows, type Row } from "./data";
import{parseMfaChallenge,mfaProof,type MfaChallenge}from"./mfa-challenge";

type SessionData = { actor: Actor; tenants?: Row[]; csrf_token: string; reauthenticated_at?: string | null; recent_until?: string | null };
const tenantRows = (input: unknown) =>
  rows(input).map((tenant) => ({
    ...tenant,
    id: tenant.id ?? tenant.tenant_id,
    name: tenant.name ?? tenant.tenant_name,
  }));
type Session = {
  actor: Actor | null;
  tenants: Row[];
  actions: string[];
  loading: boolean;
  error: unknown;
  generation: number;
  reauthenticatedAt: string | null;
  recentUntil: string | null;
  refresh: (background?: boolean) => Promise<void>;
  login: (email: string, password: string, platform?: boolean) => Promise<boolean>;
  mfaChallenge:MfaChallenge|null;
  completeMfa:(otp:string,recovery:string)=>Promise<void>;
  restoreMfa:()=>Promise<void>;
  cancelMfa:()=>void;
  switchTenant: (id: string) => Promise<void>;
  logout: () => Promise<void>;
  can: (action: string, roles?: string[]) => boolean;
};
const Context = createContext<Session | null>(null);
export function SessionProvider({ children }: { children: ReactNode }) {
  const location = useLocation();
  const routePlatform =
    location.pathname.startsWith("/admin") ||
    (location.pathname === "/login" &&
      new URLSearchParams(location.search).get("platform") === "1");
  const platform = useRef(routePlatform);
  const epoch = useRef(0);
  const [actor, setActor] = useState<Actor | null>(null);
  const [tenants, setTenants] = useState<Row[]>([]);
  const [actions, setActions] = useState<string[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<unknown>(null);
  const [generation, setGeneration] = useState(0);
  const [mfaChallenge,setMfaChallenge]=useState<MfaChallenge|null>(null);
  const [reauthenticatedAt, setReauthenticatedAt] = useState<string | null>(null);
  const [recentUntil, setRecentUntil] = useState<string | null>(null);
  const clear = () => {
    epoch.current++;
    api.reset();
    setActor(null);
    setMfaChallenge(null);
    setTenants([]);
    setActions([]);
    setReauthenticatedAt(null);
    setRecentUntil(null);
    setGeneration((n) => n + 1);
  };
  const refresh = async (background = false) => {
    const current = epoch.current;
    if (!background) setLoading(true);
    setError(null);
    try {
      const res = await api.request<SessionData>(
        platform.current ? "/platform-api/v1/me" : API + "/me",
      );
      if (current !== epoch.current) return;
      api.setCsrf(res.data.csrf_token);
      setActor(res.data.actor);
      setReauthenticatedAt(res.data.reauthenticated_at ?? null);
      setRecentUntil(res.data.recent_until ?? null);
      setTenants(tenantRows(res.data.tenants));
      if (!platform.current && res.data.actor.tenant_id) {
        try {
          const cap = await api.request<{ actions: string[] }>(
            API + "/me/capabilities",
          );
          if (current === epoch.current) setActions(cap.data.actions ?? []);
        } catch (error) {
          if (!isAbort(error) && current === epoch.current) setError(error);
        }
      }
    } catch (error) {
      if (!isAbort(error) && current === epoch.current) {
        setActor(null);
        setReauthenticatedAt(null);
        setRecentUntil(null);
        setError(error);
      }
    } finally {
      if (current === epoch.current) setLoading(false);
    }
  };
  useEffect(() => {
    platform.current = routePlatform;
    clear();
    void refresh();
    return () => {
      epoch.current++;
      api.reset();
    };
  }, [routePlatform]);
  const login = async (email: string, password: string, isPlatform = false) => {
    clear();
    platform.current = isPlatform;
    const res = await api.request<{
      user: Actor;
      csrf_token: string;
      tenants?: Row[];
      mfa_required?:boolean;challenge_id?:string;expires_in?:number;
    }>("/auth/login", {
      method: "POST",
      body: { email, password, ...(isPlatform ? { platform: true } : {}) },
      public: true,
    });
    const challenge=parseMfaChallenge(res.data);
    if(res.data.mfa_required===true){if(!challenge)throw new Error("认证挑战响应无效，请重新登录");if(challenge.platform!==isPlatform)throw new Error("认证挑战类型不一致，请重新登录");setMfaChallenge(challenge);return false;}
    api.setCsrf(res.data.csrf_token);
    setTenants(tenantRows(res.data.tenants));
    await refresh();return true;
  };
  const completeMfa=async(otp:string,recovery:string)=>{
    const challenge=mfaChallenge;if(!challenge||challenge.expires_at<=Date.now()){setMfaChallenge(null);throw new Error("认证挑战已过期，请重新登录");}
    await api.request("/auth/mfa/complete",{method:"POST",public:true,headers:{"X-CSRF-Token":challenge.csrf_token},body:mfaProof(otp,recovery)});
    setMfaChallenge(null);api.reset();await refresh();
  };
  const restoreMfa=async()=>{const result=await api.request("/auth/mfa/pending",{public:true});const challenge=parseMfaChallenge(result.data);if(!challenge)throw new Error("认证挑战已失效，请重新登录");if(challenge.platform!==platform.current)throw new Error("请在对应的企业或平台登录入口继续认证");setMfaChallenge(challenge);};
  const cancelMfa=()=>{setMfaChallenge(null);api.reset();};
  const switchTenant = async (tenant_id: string) => {
    // Abort and invalidate old content before the mutating switch while retaining its CSRF.
    const oldCsrf = api.getCsrf();
    clear();
    api.setCsrf(oldCsrf);
    setLoading(true);
    try {
      await mutate("/auth/tenant", { tenant_id });
      api.reset();
      await refresh();
    } catch (error) {
      api.reset();
      await refresh();
      setError(error);
      throw error;
    }
  };
  const logout = async () => {
    const oldCsrf = api.getCsrf();
    clear();
    api.setCsrf(oldCsrf);
    try {
      await mutate("/auth/logout", platform.current ? { platform: true } : {});
    } finally {
      clear();
      setLoading(false);
    }
  };
  const can = (action: string, roles: string[] = []) =>
    actions.includes(action) ||
    Boolean(actor?.roles.some((role) => roles.includes(role)));
  return (
    <Context.Provider
      value={{
        actor,
        tenants,
        actions,
        loading,
        error,
        generation,
        reauthenticatedAt,
        recentUntil,
        refresh,
        login,
        mfaChallenge,completeMfa,restoreMfa,cancelMfa,
        switchTenant,
        logout,
        can,
      }}
    >
      {children}
    </Context.Provider>
  );
}
export function useSession() {
  const context = useContext(Context);
  if (!context) throw new Error("SessionProvider required");
  return context;
}
