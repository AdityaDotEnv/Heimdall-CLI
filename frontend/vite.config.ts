import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// The dev server proxies FastAPI route paths to the backend, so the frontend
// talks to one origin in development and the built bundle uses its own origin
// in production. The backend URL is taken from HEIMDALL_API_BASE, which the GUI
// launcher sets (issue #159).
const apiBase = process.env.HEIMDALL_API_BASE ?? "http://127.0.0.1:8000";

export default defineConfig({
  plugins: [react()],
  server: {
    proxy: {
      "/dashboard": { target: apiBase, changeOrigin: true },
      "/healthz": { target: apiBase, changeOrigin: true },
    },
  },
  build: { outDir: "dist", sourcemap: true },
});
