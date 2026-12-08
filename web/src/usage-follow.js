// Schedule only browser reads. The caller supplies the existing authorized
// history reader and one shared slot for the whole Servers view.
export const FOLLOW_INTERVAL_MS = 60_000;

export function watchUsage({ slot, failure = { current: false }, eligible, read, onResult, onError,
  schedule = setTimeout, cancel = clearTimeout }) {
  let timer;
  let current;
  let closed = false;
  const ready = () => !closed && !failure.current && eligible();

  function sync() {
    if (!ready()) {
      if (timer !== undefined) cancel(timer);
      timer = undefined;
      current?.abort();
      return;
    }
    if (timer === undefined && !current) timer = schedule(poll, FOLLOW_INTERVAL_MS);
  }

  async function poll() {
    timer = undefined;
    if (!ready()) return;
    if (slot.current) { sync(); return; }
    const request = new AbortController();
    current = slot.current = request;
    try {
      const history = await read(request.signal);
      if (!request.signal.aborted && ready()) onResult(history);
    } catch {
      if (!request.signal.aborted && ready()) {
        failure.current = true;
        onError();
      }
    } finally {
      if (slot.current === request) slot.current = undefined;
      current = undefined;
      sync();
    }
  }

  return { sync, close() { closed = true; sync(); } };
}

// Date.parse truncates the fractional seconds. Parse the whole-second UTC
// instant using the offset, then retain all nine timestamp digits separately.
function sampleInstant(value) {
  const m = /^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?(Z|[+-]\d\d:\d\d)$/.exec(value ?? "");
  if (!m) return undefined;
  const secondsMillis = Date.parse(m[1] + m[3]);
  if (!Number.isFinite(secondsMillis)) return undefined;
  return BigInt(secondsMillis) * 1_000_000n + BigInt((m[2] ?? "").padEnd(9, "0"));
}

export function followHistory(prior, history) {
  const previousAt = sampleInstant(prior?.at(-1)?.sampled_at);
  const receivedAt = sampleInstant(history?.at(-1)?.sampled_at);
  if (receivedAt === undefined) return { samples: prior, state: "unavailable" };
  if (previousAt !== undefined && receivedAt < previousAt) return { samples: prior, state: "unavailable" };
  if (previousAt === receivedAt) return { samples: prior, state: "unchanged" };
  return { samples: history, state: "updated" };
}
