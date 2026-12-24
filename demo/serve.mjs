/** dist/ con las mismas cabeceras con que se publica, para verla en local: `node serve.mjs`. */
import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import { extname, join, normalize } from 'node:path';
import { fileURLToPath } from 'node:url';

const DIST = fileURLToPath(new URL('./dist/', import.meta.url));
const TYPES = { '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.mjs': 'text/javascript; charset=utf-8',
  '.svg': 'image/svg+xml', '.woff2': 'font/woff2', '.wasm': 'application/wasm', '.json': 'application/json', '.zip': 'application/zip' };

export function serve(port = 0) {
  const { headers } = JSON.parse(readFileSync(join(DIST, 'vercel.json'), 'utf8'));
  const server = createServer(({ url }, answer) => {
    const path = decodeURIComponent(new URL(url, 'http://x').pathname);
    const file = normalize(join(DIST, path.endsWith('/') ? `${path}index.html` : path));
    try {
      const body = readFileSync(file.startsWith(DIST) ? file : '');
      for (const { source, headers: set } of headers) if (new RegExp(`^${source}$`).test(path)) for (const { key, value } of set) answer.setHeader(key, value);
      answer.setHeader('Content-Type', TYPES[extname(file)] ?? 'application/octet-stream');
      answer.end(body);
    } catch {
      answer.writeHead(404).end();
    }
  });
  return new Promise((resolve) => server.listen(port, '127.0.0.1', () => resolve({ url: `http://127.0.0.1:${server.address().port}`, close: () => server.close() })));
}

if (process.argv[1] === fileURLToPath(import.meta.url)) console.log((await serve(Number(process.argv[2] ?? 4173))).url);
