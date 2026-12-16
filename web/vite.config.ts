import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// The build lands in the Go embed directory (internal/web/dist/app).
export default defineConfig({
  plugins: [react()],
  build: {
    outDir: "../internal/web/dist/app",
    emptyOutDir: true,
    assetsDir: "assets",
  },
  server: {
    host: "127.0.0.1",
    proxy: { "/api": "http://127.0.0.1:8080" },
  },
});
