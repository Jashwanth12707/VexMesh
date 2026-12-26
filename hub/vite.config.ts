import { defineConfig, type Plugin } from 'vite';
import react from '@vitejs/plugin-react';

const PUBLIC_DISCOVERY_PATHS = new Set([
  '/agent-manifest.json',
  '/vexmesh_hub.network.json',
  '/links.json',
  '/agent-mcp.json',
  '/.well-known/nsdeploy.json',
  '/.well-known/nsdeploy-agent.json',
]);

const WORKER_CSP = "default-src 'none'; script-src blob:; connect-src 'none'; worker-src 'none'";

/**
 * Applies the same CORS, caching, and sandbox-worker CSP headers used by the
 * official Cognizant Agentic Web serve_site.mjs script.
 */
function agenticWebHeadersPlugin(): Plugin {
  const applyHeaders = (
    req: { url?: string },
    res: { setHeader: (name: string, value: string) => void },
    next: () => void,
  ) => {
    const pathname = (req.url || '/').split('?')[0];
    if (PUBLIC_DISCOVERY_PATHS.has(pathname)) {
      res.setHeader('Access-Control-Allow-Origin', '*');
      res.setHeader('Cache-Control', 'no-store');
    }
    if (pathname === '/runtime/sandbox-worker.js') {
      res.setHeader('Content-Security-Policy', WORKER_CSP);
    }
    next();
  };

  return {
    name: 'vexmesh-agentic-web-headers',
    configureServer(server) {
      server.middlewares.use(applyHeaders);
    },
    configurePreviewServer(server) {
      server.middlewares.use(applyHeaders);
    },
  };
}

export default defineConfig({
  plugins: [react(), agenticWebHeadersPlugin()],
  server: {
    host: '127.0.0.1',
    port: 5173,
    strictPort: true,
  },
  preview: {
    host: '127.0.0.1',
    port: 4173,
    strictPort: true,
  },
});
