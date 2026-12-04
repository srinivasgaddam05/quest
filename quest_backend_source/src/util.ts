import crypto from 'node:crypto';
import { q } from './db';

export const sha256 = (s: string) => crypto.createHash('sha256').update(s).digest('hex');

export async function isActiveMember(conversationId: string, userId: string): Promise<boolean> {
  const r = await q(
    'SELECT 1 FROM conversation_members WHERE conversation_id=$1 AND user_id=$2 AND removed_at IS NULL',
    [conversationId, userId],
  );
  return r.length > 0;
}
