import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import path from "path";
import { dark, light } from "./src/utils/tokens";

const apps = {
  esim: {
    title: "Ella SM-DP+",
    description:
      "Connect your neutral-host radio network to multiple mobile operators",
    outDir: "dist",
    port: 3040,
    api: "http://localhost:5040",
  },
  eim: {
    title: "Ella eIM",
    description: "Manage the eSIM profiles of your IoT fleet",
    outDir: "dist-eim",
    port: 3041,
    api: "http://localhost:5050",
  },
};

export default defineConfig(({ mode }) => {
  const appId = mode === "eim" ? "eim" : "esim";
  const app = apps[appId];
  const apiTarget = process.env.ESIM_API_PROXY_TARGET ?? app.api;

  return {
    define: {
      "import.meta.env.VITE_APP": JSON.stringify(appId),
    },
    plugins: [
      react(),
      {
        name: "ella-index-html",
        transformIndexHtml(html: string) {
          return html
            .replaceAll("%APP_TITLE%", app.title)
            .replaceAll("%APP_DESCRIPTION%", app.description)
            .replaceAll("%CANVAS_LIGHT%", light.backgroundDefault)
            .replaceAll("%CANVAS_DARK%", dark.backgroundDefault);
        },
      },
    ],
    resolve: {
      alias: {
        "@": path.resolve(import.meta.dirname, "src"),
      },
    },
    server: {
      port: app.port,
      proxy: {
        "/api": {
          target: apiTarget,
          changeOrigin: true,
        },
      },
    },
    build: {
      outDir: app.outDir,
      emptyOutDir: true,
      chunkSizeWarningLimit: 700,
      rolldownOptions: {
        output: {
          manualChunks(id) {
            if (
              id.includes("node_modules/react/") ||
              id.includes("node_modules/react-dom/") ||
              id.includes("@tanstack/")
            ) {
              return "vendor";
            }
            if (id.includes("@mui/x-")) {
              return "mui-x";
            }
            if (id.includes("@mui/") || id.includes("@emotion/")) {
              return "mui";
            }
          },
        },
      },
    },
  };
});
