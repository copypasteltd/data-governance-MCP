export function parseProfiles(raw, production = false) {
  const values = raw ? JSON.parse(raw) : production ? [] : [{ id: 'local', label: '本机开发', publicBase: 'http://127.0.0.1:3000', clientId: 'ekg-extension' }];
  if (!Array.isArray(values) || values.length < 1 || values.length > 8) throw new Error('Configure 1–8 exact EKG_EXTENSION_PROFILES for this build');
  const ids = new Set();
  return values.map(value => {
    if (!value || Object.keys(value).some(k => !['id','label','publicBase','clientId'].includes(k))) throw new Error('Unknown profile field');
    if (!/^[a-z0-9_-]{1,40}$/.test(value.id) || ids.has(value.id)) throw new Error('Unique profile id required');
    ids.add(value.id);
    if (typeof value.label !== 'string' || !value.label.trim() || value.label.length > 80 || !/^[a-zA-Z0-9._-]{1,120}$/.test(value.clientId)) throw new Error('Invalid profile label/clientId');
    const url = new URL(value.publicBase);
    if (url.hostname.includes('*') || url.username || url.password || url.search || url.hash || url.pathname !== '/' || url.origin !== value.publicBase) throw new Error('publicBase must be an exact origin without trailing slash/path');
    if (url.protocol !== 'https:' && !(url.origin === 'http://127.0.0.1:3000' && !production)) throw new Error('HTTPS required outside the local development build');
    return { id:value.id, label:value.label, publicBase:url.origin, clientId:value.clientId };
  });
}
export function manifestFor(profiles) {
  const origins = [...new Set(profiles.map(p => p.publicBase))];
  return { manifest_version:3, name:'企业知识 · 受控工作台', version:'0.1.0', minimum_chrome_version:'120', description:'个人授权检索、主动采集与确认后送审；不自动读取页面或向 Chat 注入。', permissions:['storage','identity','sidePanel','activeTab','scripting'], host_permissions:origins.map(x => x+'/*'), action:{default_title:'打开企业知识侧栏'}, background:{service_worker:'worker.js',type:'module'}, side_panel:{default_path:'sidepanel.html'}, options_ui:{page:'options.html',open_in_tab:true}, content_security_policy:{extension_pages:"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self' "+origins.join(' ')+"; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"} };
}
