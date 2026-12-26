import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// The build goes into the Python package, which serves it at /app. Names are fixed so that rebuilding
// changes the same files; the server revalidates them on every load.
export default defineConfig({
  base: "/app/",
  plugins: [react()],
  build: {
    outDir: "../aiverify/platform/static",
    emptyOutDir: true,
    rollupOptions: {
      output: { entryFileNames: "assets/app.js", chunkFileNames: "assets/[name].js", assetFileNames: "assets/app[extname]" },
    },
  },
  server: { proxy: { "/api": "http://127.0.0.1:8000" } },
});
