import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// For development, KVGUARD=https://<firewall> npm run dev uses a real firewall.
export default defineConfig({
  plugins: [react(), tailwindcss()],
  // The list of weak encryption is in internal/model.
  server: { fs: { allow: [".."] }, proxy: Object.fromEntries(["/api", "/dns-filter/"].map((p) => [p, { target: process.env.KVGUARD ?? "https://localhost:4443", secure: false, ws: true }])) },
});
