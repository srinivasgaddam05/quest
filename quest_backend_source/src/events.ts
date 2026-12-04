import { q } from './db';

export const EVENT_TYPES = [
  'LINK_FLAG', 'TEXT_FLAG', 'LOGIN_ANOMALY', 'TRANSFER_ANOMALY', 'OPEN_ANYWAY_OVERRIDE',
] as const;
export type EventType = (typeof EVENT_TYPES)[number];

// Closed set: the client may only report one of these, never free text.
export const TEXT_CATEGORIES = [
  'OTP_SCAM', 'LOTTERY_SCAM', 'BANK_ALERT_SCAM', 'URGENCY_THREAT', 'OTHER_TEXT_SCAM',
] as const;
export const PHISHING_ATTACK_TYPES = [
  'EMAIL_PHISHING', 'SPEAR_PHISHING', 'WHALING', 'CLONE_PHISHING',
  'SMISHING', 'VISHING', 'WEBSITE_PHISHING',
] as const;

export interface NewEvent {
  type: EventType;
  affectedUserId?: string;
  relatedUserId?: string;
  conversationId?: string;
  refEventId?: string;
  detectorVersion: string;
  score: number;
  payload: Record<string, unknown>;
}

export async function createSecurityEvent(e: NewEvent): Promise<string> {
  const rows = await q<{ event_id: string }>(
    `INSERT INTO security_events
       (event_type, affected_user_id, related_user_id, conversation_id, ref_event_id,
        detector_version, internal_risk_score, payload)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb) RETURNING event_id`,
    [
      e.type, e.affectedUserId ?? null, e.relatedUserId ?? null, e.conversationId ?? null,
      e.refEventId ?? null, e.detectorVersion, e.score, JSON.stringify(e.payload),
    ],
  );
  return rows[0].event_id;
}

export async function recentEventCount(userId: string, type: EventType, minutes: number): Promise<number> {
  const rows = await q<{ c: string }>(
    `SELECT count(*) AS c FROM security_events
     WHERE affected_user_id=$1 AND event_type=$2 AND ts > now() - ($3 || ' minutes')::interval`,
    [userId, type, String(minutes)],
  );
  return Number(rows[0].c);
}
