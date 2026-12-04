import fs from 'node:fs';
import path from 'node:path';
import type { FastifyInstance } from 'fastify';

const contentTypes: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json',
  '.wasm': 'application/wasm',
  '.png': 'image/png',
  '.ttf': 'font/ttf',
  '.otf': 'font/otf',
  '.txt': 'text/plain; charset=utf-8',
};

export async function browserRoutes(app: FastifyInstance) {
  const build = path.resolve(process.cwd(), '..', 'quest_app_source', 'build', 'web');
  if (!fs.existsSync(path.join(build, 'index.html'))) return;
  const root = await fs.promises.realpath(build);

  app.get('/chat', async (_, reply) => reply.redirect('/chat/'));
  app.get<{ Params: { '*': string } }>('/chat/*', async (req, reply) => {
    const asset = req.params['*'] || 'index.html';
    const notFound = () => reply.code(404).send({ error: 'not_found' });
    if (asset.split('/').some((part) => part.startsWith('.'))) return notFound();

    const requested = path.resolve(root, asset);
    if (!requested.startsWith(root + path.sep)) return notFound();
    const file = await fs.promises.realpath(requested).catch(() => null);
    if (!file || !file.startsWith(root + path.sep)) return notFound();
    const stat = await fs.promises.stat(file).catch(() => null);
    if (!stat?.isFile()) return notFound();

    return reply.header('Cache-Control', 'no-cache')
      .header('X-Content-Type-Options', 'nosniff')
      .type(contentTypes[path.extname(file)] || 'application/octet-stream')
      .send(fs.createReadStream(file));
  });
}
