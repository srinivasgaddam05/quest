import { q } from './db';
import { createSecurityEvent, recentEventCount } from './events';
import { notifyUser } from './push';

// Proposed defaults (blueprint D-08). Tune after testing with realistic traffic.
export const FAIL_N = 5;
export const FAIL_WINDOW_MIN = 10;
const TRANSFER_MULT = 3;
const TRANSFER_MIN_BYTES = 5 * 1024 * 1024;

export function ipPrefix(ip: string): string {
  const v4 = ip.startsWith('::ffff:') ? ip.slice(7) : ip;
  if (/^\d+\.\d+\.\d+\.\d+$/.test(v4)) return v4.split('.').slice(0, 3).join('.') + '.0/24';
  if (ip.includes(':')) return ip.split(':').slice(0, 4).join(':') + '::/64';
  return 'unknown';
}

const circDist = (a: number, b: number) => {
  const d = Math.abs(a - b);
  return Math.min(d, 24 - d);
};

export async function evaluateLogin(a: {
  attemptId: number; username: string; userId?: string; success: boolean;
  ipPrefix: string; isNewDevice: boolean;
}): Promise<string[]> {
  const signals: string[] = [];

  if (!a.success) {
    const r = await q<{ c: string }>(
      `SELECT count(*) AS c FROM login_attempts
       WHERE username=$1 AND success=false AND created_at > now() - ($2 || ' minutes')::interval`,
      [a.username, String(FAIL_WINDOW_MIN)],
    );
    const c = Number(r[0].c);
    if (c >= FAIL_N && c % FAIL_N === 0) signals.push('REPEATED_FAILED_LOGINS');
    return signals;
  }

  if (a.isNewDevice) signals.push('NEW_DEVICE');

  if (a.userId) {
    const hist = await q<{ hour: number; ip_prefix: string }>(
      `SELECT extract(hour from created_at at time zone 'UTC')::int AS hour, ip_prefix
       FROM login_attempts
       WHERE user_id=$1 AND success=true AND id<>$2 AND created_at > now() - interval '30 days'`,
      [a.userId, a.attemptId],
    );
    const nowHour = new Date().getUTCHours();
    if (hist.length >= 10 && !hist.some((h) => circDist(h.hour, nowHour) <= 1)) {
      signals.push('UNUSUAL_TIME');
    }
    if (hist.length >= 5 && !hist.some((h) => h.ip_prefix === a.ipPrefix)) {
      signals.push('NEW_NETWORK');
    }
  }
  return signals;
}

export async function raiseLoginAnomaly(
  userId: string, fingerprint: string, prefix: string, signals: string[],
): Promise<void> {
  const recent = await recentEventCount(userId, 'LOGIN_ANOMALY', 10);
  await createSecurityEvent({
    type: 'LOGIN_ANOMALY',
    affectedUserId: userId,
    detectorVersion: 'login-v1',
    score: Math.min(1, signals.length * 0.4),
    payload: { deviceFingerprint: fingerprint, ipPrefix: prefix, signals },
  });
  // Throttle user notifications to avoid alert storms.
  if (recent === 0) {
    notifyUser(userId, 'Security alert', 'New login activity detected — review in app', {
      type: 'login_anomaly',
    }).catch(() => {});
  }
}

export async function evaluateTransfer(userId: string, conversationId: string): Promise<void> {
  const [recent] = await q<{ bytes: string; cnt: string }>(
    `SELECT coalesce(sum(size_bytes),0) AS bytes, count(*) AS cnt FROM transfers
     WHERE user_id=$1 AND created_at > now() - interval '60 minutes'`, [userId]);
  const [base] = await q<{ bytes: string; cnt: string }>(
    `SELECT coalesce(sum(size_bytes),0) AS bytes, count(*) AS cnt FROM transfers
     WHERE user_id=$1 AND created_at > now() - interval '7 days'
       AND created_at <= now() - interval '60 minutes'`, [userId]);

  const recentBytes = Number(recent.bytes);
  const recentCnt = Number(recent.cnt);
  const hours = 7 * 24 - 1;
  const baseBytesPerHour = Number(base.bytes) / hours;
  const baseCntPerHour = Number(base.cnt) / hours;

  const signals: string[] = [];
  if (recentCnt >= 3 && recentBytes > TRANSFER_MULT * Math.max(baseBytesPerHour, TRANSFER_MIN_BYTES)) {
    signals.push('VOLUME_SPIKE');
  }
  if (recentCnt >= 10 && recentCnt > TRANSFER_MULT * Math.max(baseCntPerHour, 1)) {
    signals.push('FREQUENCY_SPIKE');
  }
  const hist = await q<{ hour: number }>(
    `SELECT extract(hour from created_at at time zone 'UTC')::int AS hour FROM transfers
     WHERE user_id=$1 AND created_at > now() - interval '30 days'
       AND created_at <= now() - interval '60 minutes'`, [userId]);
  const nowHour = new Date().getUTCHours();
  if (hist.length >= 10 && recentCnt >= 3 && !hist.some((h) => circDist(h.hour, nowHour) <= 1)) {
    signals.push('ATYPICAL_HOUR');
  }
  if (signals.length === 0) return;
  if ((await recentEventCount(userId, 'TRANSFER_ANOMALY', 60)) > 0) return; // one per hour

  await createSecurityEvent({
    type: 'TRANSFER_ANOMALY',
    affectedUserId: userId,
    conversationId,
    detectorVersion: 'transfer-v1',
    score: Math.min(1, signals.length * 0.4),
    payload: {
      windowMinutes: 60, totalBytes: recentBytes, count: recentCnt,
      baselineBytesPerHour: Math.round(baseBytesPerHour), signals,
    },
  });
}
