/**
 * WMP Relay profile — rendezvous relay with offline message queue.
 *
 * Per wmp-transport.md §6.2–6.5, a relay:
 * - Accepts registrations via wmp.relay.register
 * - Routes incoming traffic to registered participants
 * - Queues messages when a participant is offline
 */

import type { Metadata } from "./types.js";
import { Method, ErrorCode, VERSION, AckStatus } from "./types.js";
import { parseVersion } from "./version.js";
import type { MethodHandler } from "./profile.js";
import { WMPError } from "./jsonrpc.js";
import type { RelayRegisterParams, RelayRegisterResult } from "./types.js";

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

export interface RelayConfig {
  /** Max messages queued per participant. Default: 1000. */
  maxQueueSize?: number;

  /** Message TTL in milliseconds. Default: 24 hours. */
  messageTTL?: number;

  /** Registration TTL in milliseconds. Default: 1 hour. */
  registrationTTL?: number;

  /** Called when a message is forwarded to a registered peer. */
  onForward?: (participant: string, msg: unknown) => Promise<void>;
}

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/** Whether an acknowledgment status ends the entry's redelivery (Core §5.3.1): received, read and processed do; failed and rejected leave it queued for a retry. */
function freesEntry(status: string): boolean {
  return status === AckStatus.Received || status === AckStatus.Read || status === AckStatus.Processed;
}

/**
 * One message waiting for delivery, with the identity and acknowledgment
 * state of its queue entry (Core §5.3.1).
 */
export interface QueuedMessage {
  /**
   * The message id of the deliver that queued it — the id an acknowledgment
   * names, and the id a repeated deliver keeps to one delivery.
   */
  id: string;
  /**
   * The delivered message. An acknowledgment that frees the entry drops it;
   * the entry keeps its id and status until expiry either way.
   */
  data: unknown;
  /** The last acknowledgment recorded for the entry: "" while none arrived, then the status the recipient acknowledged. */
  status: string;
  queuedAt: number;
  expiresAt: number;
}

interface Registration {
  participant: string;
  registeredAt: number;
  expiresAt: number;
}

// ---------------------------------------------------------------------------
// Relay
// ---------------------------------------------------------------------------

const DEFAULT_MAX_QUEUE = 1000;
const DEFAULT_MSG_TTL = 24 * 60 * 60 * 1000; // 24h
const DEFAULT_REG_TTL = 60 * 60 * 1000; // 1h

export class Relay implements MethodHandler {
  private maxQueueSize: number;
  private messageTTL: number;
  private registrationTTL: number;
  private onForward?: (participant: string, msg: unknown) => Promise<void>;

  private registrations = new Map<string, Registration>();
  private queues = new Map<string, QueuedMessage[]>();

  constructor(config?: RelayConfig) {
    this.maxQueueSize = config?.maxQueueSize ?? DEFAULT_MAX_QUEUE;
    this.messageTTL = config?.messageTTL ?? DEFAULT_MSG_TTL;
    this.registrationTTL = config?.registrationTTL ?? DEFAULT_REG_TTL;
    this.onForward = config?.onForward;
  }

  // --- MethodHandler ---

  methods(): string[] {
    return [Method.RelayRegister];
  }

  async handleMethod(method: string, params: unknown): Promise<unknown> {
    if (method !== Method.RelayRegister) {
      throw new WMPError(ErrorCode.MethodNotFound, `Unknown relay method: ${method}`);
    }

    const p = params as RelayRegisterParams;
    if (!p.wmp?.sender) {
      throw new WMPError(ErrorCode.InvalidParams, "sender required");
    }

    const now = Date.now();
    this.registrations.set(p.wmp.sender, {
      participant: p.wmp.sender,
      registeredAt: now,
      expiresAt: now + this.registrationTTL,
    });

    const result: RelayRegisterResult = {
      // The version of the session the request came in on (answered in kind), else the default.
      wmp: { version: parseVersion(p.wmp.version) ? p.wmp.version : VERSION },
      registered: true,
      ttl: Math.floor(this.registrationTTL / 1000),
    };
    return result;
  }

  // --- Relay operations ---

  /** Check if a participant is currently registered. */
  isRegistered(participant: string): boolean {
    const reg = this.registrations.get(participant);
    return reg !== undefined && Date.now() < reg.expiresAt;
  }

  /**
   * Enqueue a message for offline delivery, under the message id of the
   * deliver that carried it. A repeated deliver with the same id has the
   * effect of one delivery (Core §5.3.1): an id the queue still holds — an
   * entry, or the marker of an acknowledged one not yet past its expiry — is
   * not enqueued again. Throws `-31014` (queue full) at capacity.
   */
  enqueue(participant: string, id: string, data: unknown): void {
    let queue = this.queues.get(participant) ?? [];

    // Drop what expired first: entries and acknowledged markers alike.
    const now = Date.now();
    queue = queue.filter((m) => now < m.expiresAt);

    for (const m of queue) {
      if (m.id === id) {
        // One delivery, however many times the sender repeats the deliver
        // (Core §5.3.1).
        return;
      }
    }
    if (queue.length >= this.maxQueueSize) {
      throw new WMPError(ErrorCode.QueueFull, "Message queue is full");
    }

    queue.push({
      id,
      data,
      status: "",
      queuedAt: now,
      expiresAt: now + this.messageTTL,
    });
    this.queues.set(participant, queue);
  }

  /**
   * Records the recipient's acknowledgment of a queued message (Core
   * §5.3.1) and settles the entry by its status:
   *
   *   - `received`, `read` or `processed`: the entry is never redelivered.
   *     Its payload is freed at once; the id and the status stay as a marker
   *     until the entry's expiry, so a repeated deliver with the same id
   *     still has the effect of one delivery.
   *   - `failed` or `rejected`: the entry stays queued, its status recorded,
   *     until it is retried (drain hands it out again) or expires.
   *
   * The transport's event replay is a different mechanism (transport
   * §4.3.3): a replayed event is a retained copy of what the server already
   * sent, deduped by event id — ack touches no replay state.
   *
   * Throws for an unknown status, or an id the participant's queue holds no
   * entry or marker for.
   */
  ack(participant: string, messageId: string, status: string): void {
    if (!Object.values(AckStatus).includes(status as (typeof AckStatus)[keyof typeof AckStatus])) {
      throw new Error(`relay: unknown acknowledgment status "${status}"`);
    }
    const queue = this.queues.get(participant);
    if (!queue) throw new Error(`relay: no such queued message "${messageId}" for "${participant}"`);
    for (const m of queue) {
      if (m.id !== messageId) continue;
      m.status = status;
      if (freesEntry(status)) {
        // Free the payload; the marker keeps the id and status so the
        // repeated deliver stays one delivery (Core §5.3.1).
        m.data = undefined;
      }
      return;
    }
    throw new Error(`relay: no such queued message "${messageId}" for "${participant}"`);
  }

  /**
   * Hands out the participant's queued messages for delivery: every entry
   * not yet freed by a received/read/processed acknowledgment and not
   * expired — a failed or rejected one among them, for its retry. The
   * entries stay queued: the queue is the store of what may be redelivered
   * until the recipient acknowledges it or it expires (Core §5.3.1); the
   * acknowledgment, not the draining, frees an entry.
   */
  drain(participant: string): QueuedMessage[] {
    const queue = this.queues.get(participant);
    if (!queue || queue.length === 0) return [];

    const now = Date.now();
    return queue.filter((m) => now < m.expiresAt && !freesEntry(m.status));
  }

  /** Get the number of queued messages. */
  queueLength(participant: string): number {
    return this.queues.get(participant)?.length ?? 0;
  }

  /** Remove a participant's registration. */
  unregister(participant: string): void {
    this.registrations.delete(participant);
  }

  /** Purge expired registrations and messages. */
  purgeExpired(): void {
    const now = Date.now();

    for (const [id, reg] of this.registrations) {
      if (now >= reg.expiresAt) {
        this.registrations.delete(id);
      }
    }

    for (const [id, queue] of this.queues) {
      const filtered = queue.filter((m) => now < m.expiresAt);
      if (filtered.length === 0) {
        this.queues.delete(id);
      } else {
        this.queues.set(id, filtered);
      }
    }
  }
}
