import { createServer } from 'node:http';
import { createReadStream } from 'node:fs';
import { stat } from 'node:fs/promises';
import path from 'node:path';
import { createAccessLogger } from './http-access.mjs';

const prefix = process.env.ACLOUD_PRODUCT_PREFIX;
const validPrefix = ['/iam/', '/kubernetes/', '/account/', '/dns/'].includes(prefix);
const service = validPrefix ? 'acloud-' + prefix.slice(1,-1) + '-web' : 'acloud-product-web';
const startup = (phase, status) => console.error(JSON.stringify({event:'startup', service, phase, status}));
startup('config','begin');
if (!validPrefix) {
  startup('config','failed');
  throw Error('An exact product prefix is required');
}
const directory = path.resolve(process.env.ACLOUD_PRODUCT_DIST || 'dist');
const port = Number(process.env.ACLOUD_PRODUCT_PORT || 8080);
const host = process.env.ACLOUD_PRODUCT_HOST || '127.0.0.1';
if (!Number.isInteger(port) || port < 1 || port > 65535) {
  startup('config','failed');
  throw Error('Invalid ACLOUD_PRODUCT_PORT');
}
startup('assets','begin');
try {
  if (!(await stat(path.join(directory, 'index.html'))).isFile()) throw Error('Not a file');
} catch {
  startup('assets','failed');
  throw Error('Product index.html unavailable');
}
const mime = new Map([['.js','text/javascript; charset=utf-8'], ['.css','text/css; charset=utf-8'], ['.svg','image/svg+xml'], ['.png','image/png']]);
const access=createAccessLogger(service);
const server = createServer(async (req,res) => {
  access(req,res);
  if (!['GET','HEAD'].includes(req.method)) return res.writeHead(405,{Allow:'GET, HEAD'}).end();
  const pathname = req.url.split('?')[0];
  if (!pathname.startsWith(prefix)) return res.writeHead(404).end();
  const relative = pathname.slice(prefix.length);
  const html = relative === '' || relative === 'index.html';
  const type = html ? 'text/html; charset=utf-8' : mime.get(path.extname(relative));
  if (!type || (!html && !/^assets\/[\w-]+\.(js|css|svg|png)$/.test(relative))) return res.writeHead(404).end();
  const filename = path.join(directory,html ? 'index.html' : relative);
  try {
    const info = await stat(filename);
    if (!info.isFile()) return res.writeHead(404).end();
    res.writeHead(200,{
      'Content-Security-Policy':"default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
      'Referrer-Policy':'no-referrer', 'X-Frame-Options':'DENY',
      'Content-Type':type, 'Content-Length':info.size, 'X-Content-Type-Options':'nosniff',
      'Cache-Control':html ? 'no-cache' : 'public, max-age=31536000, immutable',
    });
    if (req.method === 'HEAD') return res.end();
    createReadStream(filename).on('error', () => res.destroy()).pipe(res);
  } catch { if (res.headersSent) res.destroy(); else res.writeHead(404).end(); }
});
startup('listener','begin');
server.once('error', err => { startup('listener','failed'); throw err; });
server.listen(port,host,() => startup('listener','listening'));
