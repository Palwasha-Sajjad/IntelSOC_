import type {Attempt, Device, PrimaryAction, ResponseAction} from './model';

export interface RequestDraft {
  action: PrimaryAction;
  values: Record<string, string>;
  device?: Device;
  direct: boolean;
}

interface Submission {
  attempt: Attempt;
  draft: RequestDraft;
  uncertain: boolean;
}

interface PendingSubmission extends Submission {
  phase: 'pending';
}

export type SubmissionSnapshot = PendingSubmission
  | (Submission & {phase: 'failed'})
  | {phase: 'resolved'; action: ResponseAction}
  | null;

let nextInstance = 0;

export type ResponseSession = ReturnType<typeof createResponseSession>;

export function createResponseSession(operatorId: string, role: string) {
  const key = ['response', operatorId, role, ++nextInstance] as const;
  let active = true;
  let snapshot: SubmissionSnapshot = null;
  const listeners = new Set<() => void>();

  function publish(next: SubmissionSnapshot) {
    snapshot = next;
    for (const notify of listeners) notify();
  }

  return {
    key,
    get active() { return active; },
    getSnapshot: () => snapshot,
    subscribe(notify: () => void) {
      listeners.add(notify);
      return () => { listeners.delete(notify); };
    },
    shouldSignInAgain(requestKey: readonly unknown[] | undefined, status: number | undefined) {
      return active && status === 401 && key.every((part, index) => part === requestKey?.[index]);
    },
    begin(attempt: Attempt, draft: RequestDraft, acknowledged = false): PendingSubmission | null {
      if (!active || snapshot?.phase === 'pending') return null;
      const prior = snapshot?.phase === 'failed' ? snapshot : null;
      const same = prior?.attempt.serialized === attempt.serialized;
      if (prior && same && prior.attempt.key !== attempt.key) return null;
      if (prior && !same && (prior.attempt.key === attempt.key || (prior.uncertain && !acknowledged))) return null;
      const pending: PendingSubmission = {
        phase: 'pending', attempt: same ? prior.attempt : attempt,
        draft: same ? prior.draft : draft, uncertain: same && prior.uncertain,
      };
      publish(pending);
      return pending;
    },
    fail(pending: PendingSubmission, status?: number) {
      if (!active || snapshot !== pending) return false;
      // A rejected retry says nothing about a prior request with an unknown outcome.
      const ambiguous = status === undefined || status === 0 || status >= 500 || (status >= 200 && status < 300);
      publish({...pending, phase: 'failed', uncertain: pending.uncertain || ambiguous});
      return true;
    },
    resolve(pending: PendingSubmission, action: ResponseAction) {
      if (!active || snapshot !== pending) return false;
      publish({phase: 'resolved', action});
      return true;
    },
    discard(acknowledged = false) {
      if (!active || snapshot?.phase === 'pending' ||
          (snapshot?.phase === 'failed' && snapshot.uncertain && !acknowledged)) return false;
      publish(null);
      return true;
    },
    end() {
      if (!active) return false;
      active = false;
      publish(null);
      listeners.clear();
      return true;
    },
  };
}
