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

/** Byte width of an unsigned 8-bit integer. */
const UINT8_BYTE_LENGTH = 1;
/** Byte width of an unsigned 16-bit integer. */
const UINT16_BYTE_LENGTH = 2;
/** Byte width of an unsigned 24-bit integer. */
const UINT24_BYTE_LENGTH = 3;
/** Byte width of an unsigned 32-bit integer. */
const UINT32_BYTE_LENGTH = 4;

/** Number of bits in a single byte. */
const BITS_PER_BYTE = 8;
/** Number of bits in two bytes (used for the most-significant byte of a 24-bit integer). */
const TWO_BYTES_BITS = 16;
/** Lower bound for non-negative byte lengths and offsets. */
const ZERO_BYTES = 0;

/** Highest valid 7-bit ASCII code point. */
const MAX_ASCII_CODE = 0x7f;
/** ASCII code point for uppercase `'A'`. */
const ASCII_UPPER_A = 0x41;
/** ASCII code point for uppercase `'Z'`. */
const ASCII_UPPER_Z = 0x5a;
/** Bit mask that folds an ASCII uppercase letter (`0x41`–`0x5A`) to lowercase (`0x61`–`0x7A`). */
const ASCII_CASE_BIT = 0x20;

/** Sentinel index returned when a byte pattern search finds no match. */
const NOT_FOUND_INDEX = -1;

/** Thrown by byte helpers and inspectors; mapped to `MALFORMED_FILE` by the guard. */
export class MalformedError extends Error {
  override readonly name = "MalformedError";
  readonly details: Record<string, unknown> | undefined;

  /**
   * Create a new `MalformedError`.
   *
   * @param message - Human-readable description of the structural error.
   * @param details - Optional structured diagnostic metadata attached to the rejection verdict.
   */
  constructor(message: string, details?: Record<string, unknown>) {
    super(message);
    this.details = details;
  }
}

/**
 * Create a `DataView` scoped strictly to `bytes`' own slice of its underlying `ArrayBuffer`.
 *
 * This is the only sanctioned way to construct a `DataView` over untrusted bytes so that
 * pooled Node `Buffer` instances and `subarray()` views with non-zero `byteOffset` are handled safely.
 *
 * @param bytes - Untrusted byte view to wrap.
 * @returns A `DataView` spanning `[bytes.byteOffset, bytes.byteOffset + bytes.byteLength)`.
 */
export function createSafeDataView(bytes: Uint8Array): DataView {
  return new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
}

/**
 * Check whether the byte range `[offset, offset + length)` lies completely within `size`.
 *
 * Rejects non-integer, negative, or overflow-prone offsets and lengths without throwing.
 *
 * @param size - Total length of the backing buffer in bytes.
 * @param offset - Starting byte offset to test.
 * @param length - Number of bytes required starting at `offset`.
 * @returns `true` if `[offset, offset + length)` fits inside `[0, size)`.
 */
export function isWithinBounds(size: number, offset: number, length: number): boolean {
  return (
    Number.isSafeInteger(offset) &&
    Number.isSafeInteger(length) &&
    offset >= ZERO_BYTES &&
    length >= ZERO_BYTES &&
    offset <= size &&
    length <= size - offset
  );
}

/**
 * Assert that the byte range `[offset, offset + length)` lies within `size`.
 *
 * @param size - Total length of the backing buffer in bytes.
 * @param offset - Starting byte offset to validate.
 * @param length - Number of bytes required starting at `offset`.
 * @param description - Short label included in the error message when bounds checking fails.
 * @throws {MalformedError} If the requested range is negative, non-integer, or extends past `size`.
 */
export function ensureBounds(
  size: number,
  offset: number,
  length: number,
  description = "read",
): void {
  if (!isWithinBounds(size, offset, length)) {
    throw new MalformedError(`Truncated or out-of-bounds ${description}`, { offset, length, size });
  }
}

// ---------------------------------------------------------------------------
// Bounds-checked integer readers
// ---------------------------------------------------------------------------

/**
 * Read an unsigned 8-bit integer at `offset`.
 *
 * @param view - Bounds-scoped `DataView` over the input buffer.
 * @param offset - Byte offset to read from.
 * @returns The unsigned byte value (`0`–`255`).
 * @throws {MalformedError} If `offset` is out of bounds.
 */
export function readUint8(view: DataView, offset: number): number {
  ensureBounds(view.byteLength, offset, UINT8_BYTE_LENGTH);
  return view.getUint8(offset);
}

/**
 * Read an unsigned 16-bit big-endian integer at `offset`.
 *
 * @param view - Bounds-scoped `DataView` over the input buffer.
 * @param offset - Starting byte offset to read from.
 * @returns The decoded unsigned 16-bit value (`0`–`65535`).
 * @throws {MalformedError} If `[offset, offset + 2)` is out of bounds.
 */
export function readUint16BE(view: DataView, offset: number): number {
  ensureBounds(view.byteLength, offset, UINT16_BYTE_LENGTH);
  return view.getUint16(offset, false);
}

/**
 * Read an unsigned 16-bit little-endian integer at `offset`.
 *
 * @param view - Bounds-scoped `DataView` over the input buffer.
 * @param offset - Starting byte offset to read from.
 * @returns The decoded unsigned 16-bit value (`0`–`65535`).
 * @throws {MalformedError} If `[offset, offset + 2)` is out of bounds.
 */
export function readUint16LE(view: DataView, offset: number): number {
  ensureBounds(view.byteLength, offset, UINT16_BYTE_LENGTH);
  return view.getUint16(offset, true);
}

/**
 * Read an unsigned 24-bit little-endian integer at `offset`.
 *
 * @param view - Bounds-scoped `DataView` over the input buffer.
 * @param offset - Starting byte offset to read from.
 * @returns The decoded unsigned 24-bit value (`0`–`16777215`).
 * @throws {MalformedError} If `[offset, offset + 3)` is out of bounds.
 */
export function readUint24LE(view: DataView, offset: number): number {
  ensureBounds(view.byteLength, offset, UINT24_BYTE_LENGTH);
  const leastSignificantByte = view.getUint8(offset);
  const middleByte = view.getUint8(offset + UINT8_BYTE_LENGTH);
  const mostSignificantByte = view.getUint8(offset + UINT16_BYTE_LENGTH);
  return (
    leastSignificantByte | (middleByte << BITS_PER_BYTE) | (mostSignificantByte << TWO_BYTES_BITS)
  );
}

/**
 * Read an unsigned 32-bit big-endian integer at `offset`.
 *
 * @param view - Bounds-scoped `DataView` over the input buffer.
 * @param offset - Starting byte offset to read from.
 * @returns The decoded unsigned 32-bit value (`0`–`4294967295`).
 * @throws {MalformedError} If `[offset, offset + 4)` is out of bounds.
 */
export function readUint32BE(view: DataView, offset: number): number {
  ensureBounds(view.byteLength, offset, UINT32_BYTE_LENGTH);
  return view.getUint32(offset, false);
}

/**
 * Read an unsigned 32-bit little-endian integer at `offset`.
 *
 * @param view - Bounds-scoped `DataView` over the input buffer.
 * @param offset - Starting byte offset to read from.
 * @returns The decoded unsigned 32-bit value (`0`–`4294967295`).
 * @throws {MalformedError} If `[offset, offset + 4)` is out of bounds.
 */
export function readUint32LE(view: DataView, offset: number): number {
  ensureBounds(view.byteLength, offset, UINT32_BYTE_LENGTH);
  return view.getUint32(offset, true);
}

// ---------------------------------------------------------------------------
// ASCII / byte-pattern helpers
// ---------------------------------------------------------------------------

/**
 * Encode a 7-bit ASCII string literal into a `Uint8Array`.
 *
 * @param text - Source string containing only ASCII characters (`0x00`–`0x7F`).
 * @returns A newly allocated `Uint8Array` of byte values matching `text`.
 * @throws {TypeError} If `text` contains any character with code unit `> 0x7F`.
 */
export function encodeAscii(text: string): Uint8Array {
  const encodedBytes = new Uint8Array(text.length);
  for (let charIndex = 0; charIndex < text.length; charIndex++) {
    const charCode = text.charCodeAt(charIndex);
    if (charCode > MAX_ASCII_CODE) {
      throw new TypeError("encodeAscii(): non-ASCII character");
    }
    encodedBytes[charIndex] = charCode;
  }
  return encodedBytes;
}

/**
 * Check whether `bytes` starting at `offset` matches `pattern` byte-for-byte.
 *
 * Returns `false` instead of throwing when the range extends outside `bytes`.
 *
 * @param bytes - Input byte buffer to inspect.
 * @param offset - Starting offset inside `bytes`.
 * @param pattern - Expected sequence of byte values.
 * @returns `true` if every byte matches within bounds, otherwise `false`.
 */
export function matchBytes(bytes: Uint8Array, offset: number, pattern: ArrayLike<number>): boolean {
  if (!isWithinBounds(bytes.length, offset, pattern.length)) return false;
  for (let patternIndex = 0; patternIndex < pattern.length; patternIndex++) {
    if (bytes[offset + patternIndex] !== pattern[patternIndex]) return false;
  }
  return true;
}

/**
 * Check whether `bytes` starting at `offset` equals `text` exactly (case-sensitive ASCII).
 *
 * Returns `false` instead of throwing when the range extends outside `bytes`.
 *
 * @param bytes - Input byte buffer to inspect.
 * @param offset - Starting offset inside `bytes`.
 * @param text - Expected ASCII text.
 * @returns `true` if the slice matches `text` byte-for-byte, otherwise `false`.
 */
export function matchAscii(bytes: Uint8Array, offset: number, text: string): boolean {
  if (!isWithinBounds(bytes.length, offset, text.length)) return false;
  for (let charIndex = 0; charIndex < text.length; charIndex++) {
    if (bytes[offset + charIndex] !== text.charCodeAt(charIndex)) return false;
  }
  return true;
}

/**
 * Convert an uppercase ASCII letter byte (`'A'`–`'Z'`) to lowercase (`'a'`–`'z'`).
 *
 * Non-uppercase bytes are returned unchanged.
 *
 * @param byte - Byte value to fold.
 * @returns The lowercased ASCII byte value, or `byte` unchanged.
 */
export function toLowerAsciiByte(byte: number): number {
  return byte >= ASCII_UPPER_A && byte <= ASCII_UPPER_Z ? byte | ASCII_CASE_BIT : byte;
}

/**
 * Check whether `bytes` starting at `offset` matches `lowerText` using ASCII case-insensitive comparison.
 *
 * Returns `false` instead of throwing when the range extends outside `bytes`.
 *
 * @param bytes - Input byte buffer to inspect.
 * @param offset - Starting offset inside `bytes`.
 * @param lowerText - Expected ASCII text, which MUST already be lowercase.
 * @returns `true` if every byte matches case-insensitively within bounds, otherwise `false`.
 */
export function matchAsciiCaseInsensitive(
  bytes: Uint8Array,
  offset: number,
  lowerText: string,
): boolean {
  if (!isWithinBounds(bytes.length, offset, lowerText.length)) return false;
  for (let charIndex = 0; charIndex < lowerText.length; charIndex++) {
    if (toLowerAsciiByte(bytes[offset + charIndex] as number) !== lowerText.charCodeAt(charIndex)) {
      return false;
    }
  }
  return true;
}

/**
 * Read `length` bytes at `offset` as a Latin-1/ASCII string with bounds checking.
 *
 * @param bytes - Input byte buffer to read from.
 * @param offset - Starting byte offset.
 * @param length - Number of bytes to convert into characters.
 * @returns The decoded ASCII/Latin-1 string.
 * @throws {MalformedError} If `[offset, offset + length)` extends outside `bytes`.
 */
export function readAscii(bytes: Uint8Array, offset: number, length: number): string {
  ensureBounds(bytes.length, offset, length, "ascii read");
  let result = "";
  for (let byteIndex = 0; byteIndex < length; byteIndex++) {
    result += String.fromCharCode(bytes[offset + byteIndex] as number);
  }
  return result;
}

/**
 * Search forward for `pattern` within `bytes[fromIndex, toIndex)`.
 *
 * Uses a simple bounded scan with tiny fixed patterns (linear in practice; no regexes).
 *
 * @param bytes - Haystack byte buffer to search.
 * @param pattern - Needle byte sequence to locate.
 * @param fromIndex - Inclusive start offset (defaults to `0`).
 * @param toIndex - Exclusive end offset (defaults to `bytes.length`).
 * @returns The first matching start offset, or `-1` if not found.
 */
export function indexOfBytes(
  bytes: Uint8Array,
  pattern: ArrayLike<number>,
  fromIndex = 0,
  toIndex = bytes.length,
): number {
  const patternLength = pattern.length;
  const lastSearchIndex = Math.min(toIndex, bytes.length) - patternLength;
  if (patternLength === 0) return fromIndex <= bytes.length ? fromIndex : NOT_FOUND_INDEX;
  const firstPatternByte = pattern[0];
  for (let searchIndex = Math.max(0, fromIndex); searchIndex <= lastSearchIndex; searchIndex++) {
    if (bytes[searchIndex] !== firstPatternByte) continue;
    let matchIndex = 1;
    while (matchIndex < patternLength && bytes[searchIndex + matchIndex] === pattern[matchIndex]) {
      matchIndex++;
    }
    if (matchIndex === patternLength) return searchIndex;
  }
  return NOT_FOUND_INDEX;
}

/**
 * Search backward for `pattern` whose start index lies in `[minStartIndex, fromStartIndex]`.
 *
 * @param bytes - Haystack byte buffer to search.
 * @param pattern - Needle byte sequence to locate.
 * @param fromStartIndex - Highest candidate start offset (inclusive).
 * @param minStartIndex - Lowest candidate start offset (inclusive, defaults to `0`).
 * @returns The last matching start offset in range, or `-1` if not found.
 */
export function lastIndexOfBytes(
  bytes: Uint8Array,
  pattern: ArrayLike<number>,
  fromStartIndex = bytes.length - pattern.length,
  minStartIndex = 0,
): number {
  const patternLength = pattern.length;
  if (patternLength === 0) return NOT_FOUND_INDEX;
  const highestStartIndex = Math.min(fromStartIndex, bytes.length - patternLength);
  for (
    let searchIndex = highestStartIndex;
    searchIndex >= Math.max(0, minStartIndex);
    searchIndex--
  ) {
    let matchIndex = 0;
    while (matchIndex < patternLength && bytes[searchIndex + matchIndex] === pattern[matchIndex]) {
      matchIndex++;
    }
    if (matchIndex === patternLength) return searchIndex;
  }
  return NOT_FOUND_INDEX;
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

  /**
   * Create a new `LoopGuard`.
   *
   * @param maxIterations - Hard upper bound on loop iterations before aborting.
   * @param label - Human-readable parser construct name included in error messages.
   */
  constructor(
    private readonly maxIterations: number,
    private readonly label: string,
  ) {}

  /**
   * Record one loop iteration and verify both strict forward progress and the iteration cap.
   *
   * @param previousOffset - Cursor offset at the start of the iteration.
   * @param nextOffset - Cursor offset computed for the next iteration.
   * @throws {MalformedError} If iterations exceed `maxIterations` or `nextOffset` does not strictly advance.
   */
  step(previousOffset: number, nextOffset: number): void {
    this.iterations++;
    if (this.iterations > this.maxIterations) {
      throw new MalformedError(`Too many ${this.label} iterations (cap ${this.maxIterations})`);
    }
    if (!Number.isSafeInteger(nextOffset) || nextOffset <= previousOffset) {
      throw new MalformedError(`${this.label} parser did not advance`, {
        previousOffset,
        nextOffset,
      });
    }
  }

  /**
   * Total number of iterations recorded so far by this guard.
   *
   * @returns The current iteration count.
   */
  get count(): number {
    return this.iterations;
  }
}
