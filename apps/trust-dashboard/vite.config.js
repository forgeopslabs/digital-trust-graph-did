import { defineConfig } from 'vite';

export default defineConfig({
  server: {
    port: 5173,
    proxy: {
      // WebSocket proxy to chain node for extrinsic submission
      '/ws': {
        target: 'ws://127.0.0.1:9944',
        ws: true,
        changeOrigin: true,
        rewrite: (path) => path.replace(/^\/ws/, ''),
      },
      // DID write operations go directly to the resolver (gateway doesn't proxy these)
      '/resolver': {
        target: 'http://127.0.0.1:8081',
        changeOrigin: true,
        rewrite: (path) => path.replace(/^\/resolver/, ''),
      },
      // Everything else goes through the API gateway
      '/api': {
        target: 'http://127.0.0.1:8080',
        changeOrigin: true,
        rewrite: (path) => path.replace(/^\/api/, ''),
      },
    },
  },
  build: {
    outDir: 'dist',
  },
});
