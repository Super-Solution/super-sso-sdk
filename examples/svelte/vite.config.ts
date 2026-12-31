import { defineConfig } from "vite";
import { svelte } from "@sveltejs/vite-plugin-svelte";

export default defineConfig({
  plugins: [svelte()],
  // What the browser may see. Never add the client secret.
  envPrefix: ["VITE_", "SUPER_SSO_ISSUER", "SUPER_SSO_CLIENT_ID"],
  server: { port: 3000, strictPort: true },
  preview: { port: 3000, strictPort: true },
});
