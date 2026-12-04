import type { WebSocket } from 'ws';
import { q } from './db';

const sockets = new Map<string, Set<WebSocket>>(); // deviceId -> sockets

export function register(deviceId: string, ws: WebSocket) {
  if (!sockets.has(deviceId)) sockets.set(deviceId, new Set());
  sockets.get(deviceId)!.add(ws);
}

export function unregister(deviceId: string, ws: WebSocket) {
  const s = sockets.get(deviceId);
  if (!s) return;
  s.delete(ws);
  if (s.size === 0) sockets.delete(deviceId);
}

export function pushToDevice(deviceId: string, payload: unknown): boolean {
  const set = sockets.get(deviceId);
  if (!set || set.size === 0) return false;
  const data = JSON.stringify(payload);
  let sent = false;
  for (const ws of set) {
    if (ws.readyState === 1) { ws.send(data); sent = true; }
  }
  return sent;
}

export async function pushToUsers(userIds: string[], payload: unknown) {
  if (userIds.length === 0) return;
  const rows = await q<{ id: string }>('SELECT id FROM devices WHERE user_id = ANY($1::uuid[])', [userIds]);
  for (const r of rows) pushToDevice(r.id, payload);
}
