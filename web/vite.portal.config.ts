import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig, type Plugin } from "vite";

/** The program for RDP comes inside its script as text. As a file it is a quarter smaller, and the page needs no right to load data addresses. */
const wasmAsFile: Plugin = {
  name: "wasm-as-file",
  transform(code, id) {
    if (!id.includes("iron-remote-desktop-rdp")) return;
    const found = /"data:application\/wasm;base64,([^"]+)"/.exec(code);
    if (!found) throw new Error("The program for RDP is no longer inside its script");
    const file = this.emitFile({ type: "asset", name: "rdp.wasm", source: Buffer.from(found[1]!, "base64") });
    return { code: code.replace(found[0], () => `import.meta.ROLLUP_FILE_URL_${file}`), map: null };
  },
};

// The SSL VPN portal is a program of its own for the browser. Its users never get the files of the web interface.
export default defineConfig({
  root: "portal",
  publicDir: "../public",
  plugins: [react(), tailwindcss(), wasmAsFile],
  // The page may only load files from its own server, so none goes into another as data.
  build: { outDir: "../dist-portal", emptyOutDir: true, assetsInlineLimit: 0 },
});
