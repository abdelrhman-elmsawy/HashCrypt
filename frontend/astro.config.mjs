import { defineConfig } from "astro/config";
import react from "@astrojs/react";
import tailwindcss from "@tailwindcss/vite";

export default defineConfig({
  integrations: [react()],
  vite: {
    plugins: [tailwindcss()],
    server: { proxy: { "/api": { target: "http://127.0.0.1:5001", changeOrigin: false } } },
    preview: { proxy: { "/api": { target: "http://127.0.0.1:5001", changeOrigin: false } } }
  },
  outDir: "./dist",
  build: { assets: "_assets" }
});
