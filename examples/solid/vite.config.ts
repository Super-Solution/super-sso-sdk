import { defineConfig } from "vite";
import solid from "vite-plugin-solid";

export default defineConfig({
  plugins: [solid()],
  // What the browser may see. Never add the client secret.
  envPrefix: ["VITE_", "SUPER_SSO_ISSUER", "SUPER_SSO_CLIENT_ID"],
  server: { port: 3000, strictPort: true },
  preview: { port: 3000, strictPort: true },
});
