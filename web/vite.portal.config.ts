import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// The SSL VPN portal is a program of its own for the browser. Its users never get the files of the web interface.
export default defineConfig({
  root: "portal",
  publicDir: "../public",
  plugins: [react(), tailwindcss()],
  // The page may only load files from its own server, so none goes into another as data.
  build: { outDir: "../dist-portal", emptyOutDir: true, assetsInlineLimit: 0 },
});
