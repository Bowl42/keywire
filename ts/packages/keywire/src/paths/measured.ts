// Measured paths (spec/paths.md): new streams to a peer move to a path
// measured clearly faster than the one they take, and stay on it, so that
// a slow direct path loses to a fast one forwarded through a Node.

// PathRtt tunes how new streams to a peer move between its paths by
// measured round-trip time, as Go's Config.PathRTT. An absent field takes
// its default.
export interface PathRtt {
  // disabled keeps new streams on the class rule alone: no forwarded path
  // is brought up beside the one in use, nor kept below it.
  disabled?: boolean;
  // alternates bounds the forwarded connections this device keeps of its
  // own to one peer beside the one in use: 2 by default, at most 4.
  alternates?: number;
  // minGainMs and minPercent are how much faster a path must be measured
  // than the one in use for new streams to move to it, by both: 20 ms and
  // 30 by default; minPercent at most 90.
  minGainMs?: number;
  minPercent?: number;
  // windowMs is how long a path must stay clearly faster before new
  // streams move to it: 10 s by default, at least 2 s.
  windowMs?: number;
}

export type PathRttSettings = Required<PathRtt>;

// MEASURE_MS is how often paths are measured and compared, and how often
// a peer with several paths is pinged on each.
export const MEASURE_MS = 2_000;
// A path's round trip is the median of its last RTT_SAMPLES samples, once
// it has MIN_SAMPLES.
const RTT_SAMPLES = 5;
const MIN_SAMPLES = 3;
// IN_USE_MS is how long after this device last opened a stream to a peer
// it counts as in use.
export const IN_USE_MS = 5 * 60_000;
// ALTERNATE_IDLE_MS, beyond the window, is how long an alternate of this
// device's that carries nothing and is not chosen is kept.
export const ALTERNATE_IDLE_MS = 20_000;
// A peer's paths are looked for again after EXPLORE_FIRST_MS, doubling to
// EXPLORE_MAX_MS while none is found faster, jittered by ±20%.
export const EXPLORE_FIRST_MS = 5 * 60_000;
export const EXPLORE_MAX_MS = 60 * 60_000;
// MAX_PATH_DIALS bounds the dials bringing up alternates at once.
export const MAX_PATH_DIALS = 4;

const MAX_ALTERNATES = 4;
const MAX_MIN_PERCENT = 90;

export function pathRttSettings(p: PathRtt = {}): PathRttSettings {
  const int = (v: number | undefined, d: number, name: string) => {
    const x = v ?? d;
    if (!Number.isSafeInteger(x) || x < 1)
      throw new RangeError(`keywire: pathRtt.${name} must be a positive integer`);
    return x;
  };
  const s: PathRttSettings = {
    disabled: p.disabled ?? false,
    alternates: int(p.alternates, 2, "alternates"),
    minGainMs: int(p.minGainMs, 20, "minGainMs"),
    minPercent: int(p.minPercent, 30, "minPercent"),
    windowMs: int(p.windowMs, 10_000, "windowMs"),
  };
  if (typeof s.disabled !== "boolean")
    throw new TypeError("keywire: pathRtt.disabled must be a boolean");
  if (s.alternates > MAX_ALTERNATES)
    throw new RangeError("keywire: pathRtt.alternates must be at most 4");
  if (s.minPercent > MAX_MIN_PERCENT)
    throw new RangeError("keywire: pathRtt.minPercent must be at most 90");
  if (s.windowMs < MEASURE_MS)
    throw new RangeError("keywire: pathRtt.windowMs must be at least 2000");
  return s;
}

// faster says a round trip of fast ms is clearly faster than one of slow.
export const faster = (s: PathRttSettings, fast: number, slow: number): boolean =>
  slow - fast >= s.minGainMs && fast * 100 <= slow * (100 - s.minPercent);

// below is the round trip a path must beat to be clearly faster than one
// of slow ms, or 0 if none can.
export const below = (s: PathRttSettings, slow: number): number =>
  Math.max(0, Math.min(slow - s.minGainMs, (slow * (100 - s.minPercent)) / 100));

// RttWindow holds a connection's last round-trip samples.
export class RttWindow {
  readonly #samples: number[] = [];
  #seen = 0;

  // take adds the session's last sample, if it is new.
  take({ sample, count }: { sample: number; count: number }): void {
    if (count === this.#seen) return;
    this.#seen = count;
    this.#samples.push(sample);
    if (this.#samples.length > RTT_SAMPLES) this.#samples.shift();
  }

  // estimate is the median of the samples once there are enough: one far
  // off either way moves it little.
  estimate(): number | undefined {
    if (this.#samples.length < MIN_SAMPLES) return undefined;
    const sorted = [...this.#samples].sort((a, b) => a - b);
    return sorted[sorted.length >> 1];
  }
}

// jittered is ms within ±20%.
export const jittered = (ms: number): number => ms * (0.8 + Math.random() * 0.4);
