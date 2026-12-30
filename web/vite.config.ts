import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// For development, NGFW=https://<firewall> npm run dev uses a real firewall.
export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: { proxy: { "/api": { target: process.env.NGFW ?? "https://localhost", secure: false } } },
});
