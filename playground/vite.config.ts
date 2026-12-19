import { defineConfig } from "vite";

export default defineConfig({
  base: "./",
  server: {
    host: "127.0.0.1",
    strictPort: true,
  },
  preview: {
    host: "127.0.0.1",
    strictPort: true,
  },
  esbuild: {
    jsx: "automatic",
    jsxImportSource: "preact",
  },
  worker: {
    format: "es",
  },
  assetsInclude: ["**/*.wasm"],
  build: {
    outDir: "dist",
    emptyOutDir: true,
    target: "es2022",
  },
});
