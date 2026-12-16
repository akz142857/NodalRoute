import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { resolve } from "node:path";
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

export default defineConfig({
  plugins: [
    react(),
    tailwindcss(),
    {
      name: "nodalroute-build-cache",
      config(_config, { isPreview }) {
        if (isPreview || process.platform !== "darwin" || process.env.CI || process.env.CARGO_TARGET_DIR) {
          return;
        }
        const root = resolve(__dirname, "../..");
        if (!existsSync(resolve(root, "target/debug/.cargo-lock"))) return;
        const result = spawnSync("python3", ["-B", "scripts/clean_build.py"], {
          cwd: root,
          stdio: "inherit",
        });
        if (result.status !== 0) {
          console.warn("Could not clean the local Cargo cache", result.error ?? "");
        }
      },
    },
  ],
  clearScreen: false,
  server: {
    port: 1420,
    strictPort: true,
  },
  build: {
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (!id.includes("node_modules")) return undefined;
          if (/\/node_modules\/(react|react-dom|scheduler)\//.test(id)) {
            return "vendor-react";
          }
          if (id.includes("/node_modules/lucide-react/")) {
            return "vendor-icons";
          }
          if (id.includes("/node_modules/@tauri-apps/")) {
            return "vendor-tauri";
          }
          return undefined;
        },
      },
    },
  },
});
