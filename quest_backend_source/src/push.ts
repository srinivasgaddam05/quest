import fs from 'node:fs';
import { config } from './config';
import { q } from './db';

let messaging: any = null;

export async function initPush(): Promise<void> {
  if (!config.firebaseServiceAccountPath) {
    console.log('[push] FCM disabled (no FIREBASE_SERVICE_ACCOUNT_PATH)');
    return;
  }
  const mod: any = await import('firebase-admin');
  const admin = mod.default ?? mod;
  const sa = JSON.parse(fs.readFileSync(config.firebaseServiceAccountPath, 'utf8'));
  admin.initializeApp({ credential: admin.credential.cert(sa) });
  messaging = admin.messaging();
  console.log('[push] FCM enabled');
}

// Payload is intentionally generic: no device/IP details, no message previews.
export async function notifyUser(
  userId: string, title: string, body: string, data: Record<string, string> = {},
): Promise<boolean> {
  if (!messaging) return false;
  const rows = await q<{ fcm_token: string }>(
    'SELECT fcm_token FROM devices WHERE user_id=$1 AND fcm_token IS NOT NULL', [userId],
  );
  const tokens = rows.map((r) => r.fcm_token);
  if (tokens.length === 0) return false;
  try {
    await messaging.sendEachForMulticast({ tokens, notification: { title, body }, data });
    return true;
  } catch (e: any) {
    console.error('[push] send failed:', e?.message);
    return false; // the security event already exists on the dashboard
  }
}
