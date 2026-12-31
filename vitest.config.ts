import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

const r = (p: string) => fileURLToPath(new URL(p, import.meta.url));

export default defineConfig({
  resolve: {
    // Point at source, not dist, so tests never run against a stale build.
    alias: {
      "@supersolutions/super-sso-react/headless": r("./packages/bindings/react/src/headless.ts"),
      "@supersolutions/super-sso-react": r("./packages/bindings/react/src/index.ts"),
      "@supersolutions/super-sso-core": r("./packages/core/src/index.ts"),
      "@supersolutions/super-sso-client": r("./packages/client/src/index.ts"),
      "@supersolutions/super-sso-web": r("./packages/bindings/web/src/index.ts"),
      "@supersolutions/super-sso-vue": r("./packages/bindings/vue/src/index.ts"),
      "@supersolutions/super-sso-svelte": r("./packages/bindings/svelte/src/index.js"),
      "@supersolutions/super-sso-solid": r("./packages/bindings/solid/src/index.ts"),
      "@supersolutions/super-sso-react-native": r("./packages/bindings/react-native/src/index.ts"),
      "@supersolutions/super-sso-server": r("./packages/integrations/server/src/index.ts"),
      "@supersolutions/super-sso-express": r("./packages/integrations/express/src/index.ts"),
      "@supersolutions/super-sso-hono": r("./packages/integrations/hono/src/index.ts"),
      "@supersolutions/super-sso-mcp": r("./packages/integrations/mcp/src/index.ts"),
    },
  },
  test: {
    include: ["packages/{core,client,bindings,integrations}/**/test/**/*.test.ts"],
    environment: "node",
  },
});
