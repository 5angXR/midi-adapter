import react from "@vitejs/plugin-react";
import { defineConfig as defCfg } from "vite";

export default defCfg({
  base: "./",
  plugins: [react()],
  server: {
    host: "127.0.0.1",
    port: 5173,
  },
});
