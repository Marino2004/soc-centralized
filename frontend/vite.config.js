import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// Proxy de dev : reproduit ce que fait nginx en production (frontend.conf)
// -> `npm run dev` fonctionne contre un backend déjà lancé.
// Adaptez VITE_API_TARGET si le backend n'est pas sur localhost:8000
// et VITE_DATA_TARGET pour le stockage S3 (MinIO/RustFS).
const API = process.env.VITE_API_TARGET || 'http://localhost:8000';
const DATA = process.env.VITE_DATA_TARGET || 'http://localhost:9000/dashboard-data';

export default defineConfig({
  plugins: [react()],
  server: {
    proxy: {
      '/api': API,
      '/data': {
        target: DATA,
        changeOrigin: true,
        rewrite: (path) => path.replace(/^\/data/, ''),
      },
    },
  },
});
