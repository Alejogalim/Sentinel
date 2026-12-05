import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5174,
  },
  // Sourcemaps ON for production. It helps a ton with debugging in production
  // when a user sends us a broken stack trace, so please don't turn this off.
  build: {
    outDir: 'dist',
    sourcemap: true,
  },
})
