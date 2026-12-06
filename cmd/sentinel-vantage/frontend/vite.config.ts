import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'

export default defineConfig({
  plugins: [react(), tailwindcss()],
  // The dev server proxies the core so a browser tab needs no CORS agreement
  // with whatever build of the daemon is running.
  server: {
    proxy: {
      '/api': { target: 'http://127.0.0.1:7710', changeOrigin: true },
    },
  },
})
