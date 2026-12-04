import jwt from 'jsonwebtoken';
import type { FastifyReply, FastifyRequest } from 'fastify';
import { config } from './config';

declare module 'fastify' {
  interface FastifyRequest {
    user?: { userId: string; deviceId: string };
    admin?: { adminId: string };
  }
}

export function signUser(userId: string, deviceId: string): string {
  return jwt.sign({ did: deviceId }, config.userJwtSecret, {
    subject: userId, audience: 'user', expiresIn: '15m',
  });
}

export function verifyUser(token: string): { userId: string; deviceId: string } {
  const p = jwt.verify(token, config.userJwtSecret, { audience: 'user' }) as jwt.JwtPayload;
  return { userId: p.sub as string, deviceId: p.did as string };
}

export function signAdmin(adminId: string): string {
  return jwt.sign({}, config.adminJwtSecret, { subject: adminId, audience: 'admin', expiresIn: '2h' });
}

export function verifyAdmin(token: string): { adminId: string } {
  const p = jwt.verify(token, config.adminJwtSecret, { audience: 'admin' }) as jwt.JwtPayload;
  return { adminId: p.sub as string };
}

function bearer(req: FastifyRequest): string | null {
  const h = req.headers.authorization;
  return h && h.startsWith('Bearer ') ? h.slice(7) : null;
}

export async function requireUser(req: FastifyRequest, reply: FastifyReply) {
  const t = bearer(req);
  if (!t) return reply.code(401).send({ error: 'unauthorized' });
  try { req.user = verifyUser(t); } catch { return reply.code(401).send({ error: 'unauthorized' }); }
}

export async function requireAdmin(req: FastifyRequest, reply: FastifyReply) {
  const t = bearer(req);
  if (!t) return reply.code(401).send({ error: 'unauthorized' });
  try { req.admin = verifyAdmin(t); } catch { return reply.code(401).send({ error: 'unauthorized' }); }
}
