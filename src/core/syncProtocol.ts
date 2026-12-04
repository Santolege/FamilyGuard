import type { GuardEvent } from './types';

export interface SyncBatchRequest {
  batchId: string;
  sourceDeviceId: string;
  sentAt: string;
  events: GuardEvent[];
}

export interface SyncBatchAck {
  batchId: string;
  receiverDeviceId: string;
  ackedEventIds: string[];
  duplicateEventIds: string[];
  ackedAt: string;
}

/**
 * Performs idempotent merge of incoming events on the Parent device using eventId deduplication.
 * Guarantees zero duplicates even if the Windows client retries an unacknowledged batch after a drop.
 */
export function mergeEventsIdempotently(
  existingEvents: GuardEvent[],
  incomingBatch: SyncBatchRequest,
  receiverDeviceId: string,
  nowIso: string = new Date().toISOString()
): { merged: GuardEvent[]; ack: SyncBatchAck } {
  const seen = new Set(existingEvents.map((e) => e.eventId));
  const ackedEventIds: string[] = [];
  const duplicateEventIds: string[] = [];
  const newlyAdded: GuardEvent[] = [];

  for (const ev of incomingBatch.events) {
    if (seen.has(ev.eventId)) {
      duplicateEventIds.push(ev.eventId);
      ackedEventIds.push(ev.eventId);
      continue;
    }
    seen.add(ev.eventId);
    newlyAdded.push({
      ...ev,
      syncState: 'synced_acked',
      ackedAt: nowIso,
    });
    ackedEventIds.push(ev.eventId);
  }

  const merged = [...newlyAdded, ...existingEvents].sort(
    (a, b) => new Date(b.occurredAt).getTime() - new Date(a.occurredAt).getTime()
  );

  return {
    merged,
    ack: {
      batchId: incomingBatch.batchId,
      receiverDeviceId,
      ackedEventIds,
      duplicateEventIds,
      ackedAt: nowIso,
    },
  };
}

/**
 * Applies a Parent ACK to the Windows local outbox, marking only confirmed eventIds as synced_acked.
 */
export function applyAckToLocalQueue(
  localEvents: GuardEvent[],
  ack: SyncBatchAck
): { updated: GuardEvent[]; remainingQueuedCount: number } {
  const ackSet = new Set(ack.ackedEventIds);
  let remainingQueuedCount = 0;

  const updated = localEvents.map((ev) => {
    if (ackSet.has(ev.eventId)) {
      return {
        ...ev,
        syncState: 'synced_acked' as const,
        ackedAt: ev.ackedAt ?? ack.ackedAt,
      };
    }
    if (ev.syncState === 'queued_offline') {
      remainingQueuedCount += 1;
    }
    return ev;
  });

  return { updated, remainingQueuedCount };
}
