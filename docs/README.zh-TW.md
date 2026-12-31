# Super SSO SDK

[English](../README.md)

用 [Super SSO](https://sso.supersolution.io) 幫你的 App 做登入、組織和權限檢查。
這個 repo 放所有 App 會安裝的東西：瀏覽器與伺服器函式庫、各框架的元件、
命令列工具，以及讓你的 API 驗證 token。

套件還沒發布到 npm。現在要用的話，從 checkout 打包，把需要的套件和它依賴的套件一起裝：

```sh
pnpm install && pnpm pack:local          # 在這個 repo
cd ../your-app
npm install ../super-sso-sdk/.packs/*-{core,client,server,react}-0.1.0.tgz
npm install -g ../super-sso-sdk/packages/cli
```

## 開始

1. 在你的 App 資料夾建立專案和應用程式：

   ```sh
   super-sso login
   super-sso init --public --redirect http://localhost:3000/callback   # 沒有自己的伺服器
   super-sso init                                                      # 有伺服器
   ```

   它會把 `SUPER_SSO_ISSUER`、`SUPER_SSO_CLIENT_ID`（有伺服器的話再加
   `SUPER_SSO_CLIENT_SECRET`、`SUPER_SSO_COOKIE_SECRET`）寫進 `.env.local`。

2. 加上登入。單頁應用：

   ```tsx
   import { createBrowserSession, SignedIn, SignedOut, SignIn, SuperSSOProvider, UserButton } from "@supersolutions/super-sso-react";
   import "@supersolutions/super-sso-react/styles.css";

   const session = createBrowserSession({ issuer, clientId });

   <SuperSSOProvider session={session} locale="zh-TW">
     <SignedOut><SignIn /></SignedOut>
     <SignedIn><UserButton /></SignedIn>
   </SuperSSOProvider>;
   ```

   有伺服器的 App，token 留在伺服器，瀏覽器只拿到 cookie：

   ```ts
   import { superSSOAuth } from "@supersolutions/super-sso-server";

   export const auth = superSSOAuth({ issuer, clientId, clientSecret, cookieSecret, baseUrl });
   // 把 /api/auth/* 交給 auth.handler，用 auth.getSession(request) 讀登入者
   ```

   前端用不帶 `session` 的 `<SuperSSOProvider>`。

3. 在你的 API 驗 token：

   ```ts
   import { createVerifier } from "@supersolutions/super-sso-core";

   // 一般登入拿到的 token，對象是登入的那個 App
   const verifier = createVerifier({ issuer, audience: clientId });
   const result = await verifier.verifyHeader(request.headers.get("authorization"));
   ```

每種用法都有可以跑的範例，在 [`examples/`](../examples/)。

## 套件

名稱都是 `@supersolutions/super-sso-<名稱>`。

| 套件 | 用途 |
|---|---|
| `react`、`vue`、`svelte`、`solid` | 各框架的元件與狀態 |
| `react-native` | React Native 與 Expo |
| `web` | 不用框架：自訂元素和原生 DOM |
| `client` | 不含畫面的登入流程 |
| `server` | 有伺服器的 App：Next.js、SvelteKit、Nuxt、Astro、Remix、Hono、Bun、Deno、Workers |
| `express`、`hono` | 你的 API 的 middleware |
| `mcp` | 把 MCP 伺服器放在 Super SSO 後面 |
| `core` | 驗證 token、API 金鑰、方案檢查 |
| `cli` | `super-sso`：在終端機或讓寫程式的 Agent 建立專案 |
| [Go](../backends/go/ssoverify) | 在 Go API 驗證 Agent 與代理授權的 token |

## 給寫程式的 Agent

要把 Super SSO 接進 App，讀 [`llms.txt`](../llms.txt)；要改這個 repo，讀
[`AGENTS.md`](../AGENTS.md)。

## 授權

[Apache-2.0](../LICENSE)。Super SSO 服務本身是另一個代管產品，不在這個 repo。
目前不收外部 pull request。
