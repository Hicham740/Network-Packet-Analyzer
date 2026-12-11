import { defineConfig, loadEnv } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig(({ mode }) => {
  // Load ``.env`` / ``.env.local`` so VITE_API_PROXY works without exporting
  // it in the shell on every run.
  const env = loadEnv(mode, process.cwd(), "");
  const API_TARGET =
    process.env.VITE_API_PROXY || env.VITE_API_PROXY || "http://127.0.0.1:8000";

  return {
    plugins: [react()],
    server: {
      port: 5173,
      proxy: {
        "/api": {
          target: API_TARGET,
          changeOrigin: true,
        },
        "/ws": {
          target: API_TARGET,
          ws: true,
          changeOrigin: true,
        },
      },
    },
  };
});
