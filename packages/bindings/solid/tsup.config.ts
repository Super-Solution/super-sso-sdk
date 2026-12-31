import { defineConfig } from "tsup";

export default defineConfig({
  entry: { index: "src/index.ts" },
  format: ["esm"],
  dts: true,
  sourcemap: true,
  clean: true,
  target: "es2022",
  external: ["@supersolutions/super-sso-client", "@supersolutions/super-sso-web", "solid-js", "@solidjs/web"],
});
