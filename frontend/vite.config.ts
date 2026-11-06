import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// The dev server proxies /api to the FastAPI backend, so the frontend talks to
// one origin in development and the built bundle talks to its own origin in
// production. The backend URL is taken from HEIMDALL_API_BASE, which the GUI
// launcher sets (issue #159).
const apiBase = process.env.HEIMDALL_API_BASE ?? "http://127.0.0.1:8000";

export default defineConfig({
  plugins: [react()],
  server: {
    proxy: {
      "/api": { target: apiBase, changeOrigin: true, rewrite: (p) => p.replace(/^\/api/, "") },
    },
  },
  build: { outDir: "dist", sourcemap: true },
});
