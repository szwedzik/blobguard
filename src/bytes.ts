/**
 * Safe, bounded byte utilities shared by every inspector.
 *
 * Runtime-agnostic: uses only `Uint8Array` / `DataView`.
 *
 * Invariants:
 * - DataViews are ALWAYS created with (buffer, byteOffset, byteLength) so that
 *   pooled Node Buffers and `subarray()` views are handled correctly.
 * - Every read is bounds-checked and throws `MalformedError` (never a RangeError
 *   from the engine, never a silent `undefined`).
 */

/** Thrown by byte helpers and inspectors; mapped to `MALFORMED_FILE` by the guard. */
export class MalformedError extends Error {
  override readonly name = "MalformedError";
  readonly details: Record<string, unknown> | undefined;

  constructor(message: string, details?: Record<string, unknown>) {
    super(message);
    this.details = details;
  }
}

/** The only sanctioned way to create a DataView over untrusted bytes. */
export function viewOf(bytes: Uint8Array): DataView {
  return new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
}

/** True if `[offset, offset + length)` lies within a buffer of `size` bytes. */
export function inBounds(size: number, offset: number, length: number): boolean {
  return (
    Number.isSafeInteger(offset) &&
    Number.isSafeInteger(length) &&
    offset >= 0 &&
    length >= 0 &&
    offset <= size &&
    length <= size - offset
  );
}

/** Throws `MalformedError` unless `[offset, offset + length)` is within `size`. */
export function ensureBounds(size: number, offset: number, length: number, what = "read"): void {
  if (!inBounds(size, offset, length)) {
    throw new MalformedError(`Truncated or out-of-bounds ${what}`, { offset, length, size });
  }
}

// ---------------------------------------------------------------------------
// Bounds-checked integer readers
// ---------------------------------------------------------------------------

export function u8(view: DataView, offset: number): number {
  ensureBounds(view.byteLength, offset, 1);
  return view.getUint8(offset);
}

export function u16be(view: DataView, offset: number): number {
  ensureBounds(view.byteLength, offset, 2);
  return view.getUint16(offset, false);
}

export function u16le(view: DataView, offset: number): number {
  ensureBounds(view.byteLength, offset, 2);
  return view.getUint16(offset, true);
}

export function u24le(view: DataView, offset: number): number {
  ensureBounds(view.byteLength, offset, 3);
  return view.getUint8(offset) | (view.getUint8(offset + 1) << 8) | (view.getUint8(offset + 2) << 16);
}

export function u32be(view: DataView, offset: number): number {
  ensureBounds(view.byteLength, offset, 4);
  return view.getUint32(offset, false);
}

export function u32le(view: DataView, offset: number): number {
  ensureBounds(view.byteLength, offset, 4);
  return view.getUint32(offset, true);
}

// ---------------------------------------------------------------------------
// ASCII / byte-pattern helpers
// ---------------------------------------------------------------------------

/** Convert an ASCII string literal into bytes (code points must be < 0x80). */
export function ascii(text: string): Uint8Array {
  const out = new Uint8Array(text.length);
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c > 0x7f) throw new TypeError("ascii(): non-ASCII character");
    out[i] = c;
  }
  return out;
}

/** True if `bytes[offset..]` starts with `pattern`. Returns false (never throws) when out of bounds. */
export function matchBytes(bytes: Uint8Array, offset: number, pattern: ArrayLike<number>): boolean {
  if (!inBounds(bytes.length, offset, pattern.length)) return false;
  for (let i = 0; i < pattern.length; i++) {
    if (bytes[offset + i] !== pattern[i]) return false;
  }
  return true;
}

/** True if `bytes[offset..]` equals the ASCII text exactly (case-sensitive). */
export function matchAscii(bytes: Uint8Array, offset: number, text: string): boolean {
  if (!inBounds(bytes.length, offset, text.length)) return false;
  for (let i = 0; i < text.length; i++) {
    if (bytes[offset + i] !== text.charCodeAt(i)) return false;
  }
  return true;
}

/** Lowercase an ASCII byte; non-letters are returned unchanged. */
export function lowerAsciiByte(b: number): number {
  return b >= 0x41 && b <= 0x5a ? b | 0x20 : b;
}

/** Case-insensitive ASCII match. `lowerText` MUST already be lowercase. */
export function matchAsciiCI(bytes: Uint8Array, offset: number, lowerText: string): boolean {
  if (!inBounds(bytes.length, offset, lowerText.length)) return false;
  for (let i = 0; i < lowerText.length; i++) {
    if (lowerAsciiByte(bytes[offset + i] as number) !== lowerText.charCodeAt(i)) return false;
  }
  return true;
}

/** Read `length` bytes at `offset` as a Latin-1/ASCII string (bounds-checked). */
export function readAscii(bytes: Uint8Array, offset: number, length: number): string {
  ensureBounds(bytes.length, offset, length, "ascii read");
  let s = "";
  for (let i = 0; i < length; i++) s += String.fromCharCode(bytes[offset + i] as number);
  return s;
}

/**
 * Forward search for `pattern` in `bytes[from, to)`. Returns -1 if not found.
 * O(n * m) with tiny fixed patterns => linear in practice; no regex.
 */
export function indexOfBytes(
  bytes: Uint8Array,
  pattern: ArrayLike<number>,
  from = 0,
  to = bytes.length,
): number {
  const m = pattern.length;
  const end = Math.min(to, bytes.length) - m;
  if (m === 0) return from <= bytes.length ? from : -1;
  const first = pattern[0];
  for (let i = Math.max(0, from); i <= end; i++) {
    if (bytes[i] !== first) continue;
    let j = 1;
    while (j < m && bytes[i + j] === pattern[j]) j++;
    if (j === m) return i;
  }
  return -1;
}

/**
 * Backward search for `pattern` whose start index lies in `[minStart, fromStart]`.
 * Returns -1 if not found.
 */
export function lastIndexOfBytes(
  bytes: Uint8Array,
  pattern: ArrayLike<number>,
  fromStart = bytes.length - pattern.length,
  minStart = 0,
): number {
  const m = pattern.length;
  if (m === 0) return -1;
  const start = Math.min(fromStart, bytes.length - m);
  for (let i = start; i >= Math.max(0, minStart); i--) {
    let j = 0;
    while (j < m && bytes[i + j] === pattern[j]) j++;
    if (j === m) return i;
  }
  return -1;
}

// ---------------------------------------------------------------------------
// Bounded loop guard
// ---------------------------------------------------------------------------

/**
 * Enforces the two mandatory loop invariants for every binary parser:
 *  1. the cursor strictly advances on every iteration, and
 *  2. the number of iterations never exceeds a hard cap.
 *
 * Usage:
 *   const loop = new LoopGuard(MAX_CHUNKS, "PNG chunk");
 *   while (...) { const next = ...; loop.step(offset, next); offset = next; }
 */
export class LoopGuard {
  private iterations = 0;

  constructor(
    private readonly maxIterations: number,
    private readonly what: string,
  ) {}

  step(previousOffset: number, nextOffset: number): void {
    this.iterations++;
    if (this.iterations > this.maxIterations) {
      throw new MalformedError(`Too many ${this.what} iterations (cap ${this.maxIterations})`);
    }
    if (!Number.isSafeInteger(nextOffset) || nextOffset <= previousOffset) {
      throw new MalformedError(`${this.what} parser did not advance`, {
        previousOffset,
        nextOffset,
      });
    }
  }

  get count(): number {
    return this.iterations;
  }
}
