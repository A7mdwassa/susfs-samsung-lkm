import { defineConfig } from "vite";

export default defineConfig({
  base: "./",
  build: {
    target: "chrome100",
    outDir: "../webroot",
    emptyOutDir: true,
    assetsInlineLimit: 0,
    cssCodeSplit: false,
    rollupOptions: {
      output: {
        entryFileNames: "assets/app-[hash].js",
        assetFileNames: "assets/app-[hash][extname]",
      },
    },
  },
});
