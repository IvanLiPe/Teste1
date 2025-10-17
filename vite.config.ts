import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import { fileURLToPath, URL } from 'node:url'

export default defineConfig({
  plugins: [react()],
  server: {
    port:3500,
    host: true,
    allowedHosts: ['sankhya.nxboats.com.br'], // ✅ libera o host externo
    proxy: {
      '/api': {
        target: 'https://sankhya.nxboats.com.br', // ✅ aponta para o Sankhya
        changeOrigin: true,
        secure: false,
      },}

  },
  resolve: {
    alias: {
      '@': fileURLToPath(new URL('./src', import.meta.url)),
    },
  },
})
