import { defineConfig } from "astro/config";
import react from "@astrojs/react";
import tailwindcss from "@tailwindcss/vite";

export default defineConfig({
  integrations: [react()],
  vite: {
    plugins: [tailwindcss()]
  },
  // Keep the new app isolated until its API integration and deployment are verified.
  outDir: "./dist",
  build: {
    assets: "_assets"
  }
});
