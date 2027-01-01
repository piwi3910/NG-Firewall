import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// For development, NGFW=https://<firewall> npm run dev uses a real firewall.
export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: { proxy: Object.fromEntries(["/api", "/dns-filter/", "/ai-gateway/"].map((p) => [p, { target: process.env.NGFW ?? "https://localhost", secure: false, ws: true }])) },
});
