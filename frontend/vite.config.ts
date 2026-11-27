import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";

/**
 * Vite + Vitest configuration for the LANShield frontend.
 * Proxies `/api` requests in local development directly to the FastAPI backend.
 */
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      "/api": {
        target: "http://127.0.0.1:8000",
        changeOrigin: true,
      },
    },
  },
  test: {
    environment: "jsdom",
    globals: true,
    setupFiles: "./src/setupTests.ts",
  },
});
