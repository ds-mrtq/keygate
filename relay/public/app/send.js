// How requests to the relay queue up, and when an answer counts as unheard. No DOM here: tested with node.

/** Thrown to an idle request (reading the state, asking for a refresh) that made way for something else. */
export class Yielded extends Error {}

/**
 * Runs jobs one at a time (KG-Time has to keep increasing). iOS may leave a request hanging after the app
 * was in the background, so a job is given up after `timeout`, and an idle one is dropped at once when the
 * user's answer is waiting behind it. A job gets an AbortSignal; kind is "idle", "urgent" or nothing.
 */
export function relayQueue(timeout = 15000) {
  let chain = Promise.resolve();
  let urgent = 0;
  let idle = null;
  const dropIdle = () => idle?.abort(new Yielded());
  return {
    dropIdle,
    get urgent() {
      return urgent > 0;
    },
    run(job, kind) {
      if (kind === "urgent") {
        urgent++;
        dropIdle();
      }
      const one = async () => {
        const ac = new AbortController();
        const timer = setTimeout(() => ac.abort(), timeout);
        try {
          if (kind === "idle") {
            if (urgent) throw new Yielded();
            idle = ac;
          }
          return await job(ac.signal);
        } finally {
          clearTimeout(timer);
          if (idle === ac) idle = null;
          if (kind === "urgent") urgent--;
        }
      };
      const p = chain.then(one, one);
      chain = p.catch(() => {});
      return p;
    },
  };
}

export const UNHEARD_MS = 20000;

/**
 * Keys of answers the relay took but the laptop did not act on: the state read at least UNHEARD_MS after
 * sending still lists the request. sent: key -> {at}; listed: keys in the latest state; readAt: when that
 * state was asked for.
 */
export const unheard = (sent, listed, readAt) =>
  [...sent].filter(([key, s]) => listed.has(key) && readAt - s.at >= UNHEARD_MS).map(([key]) => key);
