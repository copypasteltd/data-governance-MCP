import { defineConfig, type Plugin } from "vite";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const root = dirname(fileURLToPath(import.meta.url));
const publicPages = [
  [
    "/",
    "让每一份知识，有序可用。",
    "企业文件与知识治理。版本、可见范围与访问链，让每份资料在合适的边界内流动。",
  ],
  [
    "/capabilities",
    "产品能力",
    "受控贡献、企业审核、关键词检索、精确版本引用与取用审计。",
  ],
  [
    "/deployment",
    "云与私有部署",
    "单 Node 应用与 PostgreSQL，磁盘或企业自带 OSS、R2、S3。",
  ],
  [
    "/developers",
    "开发者接入",
    "标准 MCP、指引性 skill 与主动式 Chrome 扩展。",
  ],
  [
    "/developers/mcp",
    "标准 MCP 接入",
    "个人 OAuth、PKCE、权限边界与六项基础工具。",
  ],
  [
    "/developers/skill",
    "指引性 skill",
    "连接、检索、引用、提交与审核状态恢复，不安装终端代理。",
  ],
  [
    "/developers/extension",
    "Chrome 扩展",
    "用户手势主动选择可读页面、选区或文件，确认后企业送审。",
  ],
  [
    "/updates",
    "产品更新",
    "当前基础范围与未默认启用增强，实际版本以实例发布为准。",
  ],
  [
    "/contact",
    "联系与产品演示",
    "描述企业文件协作场景，申请可靠保存后才返回回执。",
  ],
  [
    "/privacy",
    "隐私说明",
    "公开联系信息与企业资料分开，不默认将正文发送外部模型。",
  ],
  ["/terms", "使用条款", "仅在合法授权范围内贡献、使用与管理企业资料。"],
  [
    "/security",
    "安全与权限边界",
    "服务端逐次授权、默认拒绝、敏感输出审计与撤权边界。",
  ],
] as const;
const escapeHtml = (s: string) =>
  s
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
function publicMetadata(): Plugin {
  return {
    name: "zhixu-public-metadata",
    enforce: "post",
    generateBundle: {
      order: "post",
      handler(_, bundle) {
        const index = bundle["index.html"];
        if (!index || index.type !== "asset") return;
        const original = String(index.source);
        for (const [path, title, description] of publicPages) {
          const html = original
            .replace(
              /<title>.*?<\/title>/,
              "<title>" + escapeHtml(title) + " · 知序</title>",
            )
            .replace(
              /<meta\s+name="description"\s+content="[^"]*"\s*\/?>/,
              '<meta name="description" content="' +
                escapeHtml(description) +
                '">',
            )
            .replace(
              '<div id="root"></div>',
              '<div id="root"><main><h1>' +
                escapeHtml(title) +
                "</h1><p>" +
                escapeHtml(description) +
                '</p><nav aria-label="公开页面">' +
                publicPages
                  .map(
                    ([href, label]) =>
                      '<a href="' + href + '">' + escapeHtml(label) + "</a>",
                  )
                  .join(" · ") +
                "</nav><p>该静态摘要不包含企业数据。请启用 JavaScript 使用完整交互。</p></main></div>",
            );
          if (path === "/") index.source = html;
          else
            this.emitFile({
              type: "asset",
              fileName: path.slice(1) + "/index.html",
              source: html,
            });
        }
        const base = process.env.PUBLIC_BASE_URL?.replace(/\/$/, "");
        if (base && /^https?:\/\/[^/?#]+$/.test(base)) {
          const urls = publicPages
            .map(
              ([path]) =>
                "<url><loc>" + escapeHtml(base + path) + "</loc></url>",
            )
            .join("");
          this.emitFile({
            type: "asset",
            fileName: "sitemap.xml",
            source:
              '<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">' +
              urls +
              "</urlset>",
          });
        }
        // No hostname is invented when PUBLIC_BASE_URL has not been configured.
        this.emitFile({
          type: "asset",
          fileName: "public-routes.json",
          source: JSON.stringify(
            publicPages.map(([path, title, description]) => ({
              path,
              title,
              description,
            })),
            null,
            2,
          ),
        });
        this.emitFile({
          type: "asset",
          fileName: "robots.txt",
          source:
            "User-agent: *\nAllow: /\nDisallow: /app/\nDisallow: /admin/\nDisallow: /api/\nDisallow: /platform-api/\n" +
            (base ? "Sitemap: " + base + "/sitemap.xml\n" : ""),
        });
      },
    },
  };
}
export default defineConfig({
  plugins: [publicMetadata()],
  esbuild: { jsx: "automatic" },
  server: {
    host: "127.0.0.1",
    proxy: {
      "/api": "http://127.0.0.1:3000",
      "/auth": "http://127.0.0.1:3000",
      "/platform-api": "http://127.0.0.1:3000",
      "/public-api": "http://127.0.0.1:3000",
      "/oidc": "http://127.0.0.1:3000",
    },
  },
  build: {
    outDir: "dist",
    emptyOutDir: true,
    sourcemap: false,
    rollupOptions: {
      input: {
        site: resolve(root, "index.html"),
        app: resolve(root, "app/index.html"),
        admin: resolve(root, "admin/index.html"),
        login: resolve(root, "login/index.html"),
      },
    },
  },
});
