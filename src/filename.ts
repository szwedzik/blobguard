/**
 * Filename hygiene: rejects names that could cause path traversal, display
 * spoofing, or server-side handler confusion, and produces a trimmed name.
 *
 * Runtime-agnostic, no regexes on untrusted input.
 */

/** Unicode null character code point (`U+0000`). */
const NULL_CODE_POINT = 0x00;
/** Upper bound of the ASCII C0 control character range (`U+0000`–`U+001F`). */
const C0_CONTROL_MAX = 0x1f;
/** ASCII DELETE control character (`U+007F`). */
const ASCII_DEL = 0x7f;
/** Lower bound of the Unicode C1 control character range (`U+0080`–`U+009F`). */
const C1_CONTROL_MIN = 0x80;
/** Upper bound of the Unicode C1 control character range (`U+0080`–`U+009F`). */
const C1_CONTROL_MAX = 0x9f;
/** Lower bound of Unicode BiDi embedding and override characters (`U+202A`–`U+202E`). */
const BIDI_EMBED_MIN = 0x202a;
/** Upper bound of Unicode BiDi embedding and override characters (`U+202A`–`U+202E`). */
const BIDI_EMBED_MAX = 0x202e;
/** Lower bound of Unicode BiDi isolate characters (`U+2066`–`U+2069`). */
const BIDI_ISOLATE_MIN = 0x2066;
/** Upper bound of Unicode BiDi isolate characters (`U+2066`–`U+2069`). */
const BIDI_ISOLATE_MAX = 0x2069;
/** Unicode Left-to-Right Mark (`U+200E`). */
const BIDI_LRM = 0x200e;
/** Unicode Right-to-Left Mark (`U+200F`). */
const BIDI_RLM = 0x200f;
/** Unicode Arabic Letter Mark (`U+061C`). */
const BIDI_ALM = 0x061c;
/** Lower bound of UTF-16 lone surrogate code points (`U+D800`–`U+DFFF`). */
const UTF16_SURROGATE_MIN = 0xd800;
/** Upper bound of UTF-16 lone surrogate code points (`U+D800`–`U+DFFF`). */
const UTF16_SURROGATE_MAX = 0xdfff;

/** Radix used to format Unicode code points as hexadecimal. */
const HEX_RADIX = 16;
/** Minimum digit width for `U+XXXX` code point formatting. */
const CODE_POINT_HEX_WIDTH = 4;
/** Minimum dot-separated segments required for an inner extension to exist (`name.inner.ext`). */
const MIN_DOUBLE_EXTENSION_SEGMENTS = 3;

/** Resolved policy settings governing filename validation. */
export interface FilenameOptions {
  readonly blockDoubleExtensions: boolean;
  readonly maxLength: number;
}

/** Result of validating an untrusted filename string. */
export type FilenameCheck =
  | { ok: true; safeFilename: string; extension: string | undefined }
  | { ok: false; reason: string; details?: Record<string, unknown> };

/**
 * Inner extensions that indicate an attempt to smuggle an executable, script,
 * or markup handler past an extension check (e.g. `shell.php.jpg`).
 */
const DANGEROUS_INNER_EXTENSIONS: ReadonlySet<string> = new Set([
  // Server-side scripts
  "php",
  "php3",
  "php4",
  "php5",
  "php7",
  "php8",
  "phtml",
  "pht",
  "phps",
  "phar",
  "asp",
  "aspx",
  "ascx",
  "ashx",
  "asmx",
  "axd",
  "cer",
  "asa",
  "jsp",
  "jspx",
  "jsf",
  "do",
  "action",
  "cgi",
  "pl",
  "pm",
  "py",
  "pyc",
  "rb",
  "lua",
  "cfm",
  "cfml",
  // Shell / native executables
  "sh",
  "bash",
  "zsh",
  "ksh",
  "csh",
  "command",
  "exe",
  "dll",
  "com",
  "bat",
  "cmd",
  "msi",
  "msp",
  "scr",
  "pif",
  "cpl",
  "sys",
  "drv",
  "so",
  "dylib",
  "bin",
  "elf",
  "app",
  "run",
  "deb",
  "rpm",
  "ps1",
  "psm1",
  "psd1",
  "vbs",
  "vbe",
  "vb",
  "wsf",
  "wsh",
  "wsc",
  "hta",
  "reg",
  "lnk",
  "inf",
  // Client-side script / markup handlers
  "js",
  "mjs",
  "cjs",
  "jse",
  "ts",
  "html",
  "htm",
  "xhtml",
  "shtml",
  "shtm",
  "stm",
  "mht",
  "mhtml",
  "svg",
  "svgz",
  "xml",
  "xsl",
  "xslt",
  "swf",
  // JVM / archives that execute
  "jar",
  "war",
  "ear",
  "class",
  "apk",
  // Config hijacks
  "htaccess",
  "htpasswd",
  "config",
  "ini",
]);

/**
 * Windows reserved device names. Windows opens the device instead of a file for these
 * stems with any extension (`CON.png`, `nul.tar.gz`), case-insensitively.
 */
const WINDOWS_RESERVED_NAMES: ReadonlySet<string> = new Set([
  "CON",
  "PRN",
  "AUX",
  "NUL",
  "COM1",
  "COM2",
  "COM3",
  "COM4",
  "COM5",
  "COM6",
  "COM7",
  "COM8",
  "COM9",
  "LPT1",
  "LPT2",
  "LPT3",
  "LPT4",
  "LPT5",
  "LPT6",
  "LPT7",
  "LPT8",
  "LPT9",
]);

/**
 * Extract the lowercased extension after the last `.` in `filename`.
 *
 * Leading-dot names such as `.htaccess` yield `"htaccess"`; names with no `.`
 * or a trailing `.` yield `undefined`.
 *
 * @param filename - Filename string to inspect.
 * @returns The lowercased extension without a leading dot, or `undefined`.
 */
export function getExtension(filename: string): string | undefined {
  const lastDotIndex = filename.lastIndexOf(".");
  if (lastDotIndex < 0 || lastDotIndex === filename.length - 1) return undefined;
  return filename.slice(lastDotIndex + 1).toLowerCase();
}

/**
 * Determine whether a Unicode code point is disallowed in upload filenames.
 *
 * Rejects C0/C1 controls (including NUL and DEL), BiDi override/embedding/isolate
 * characters, BiDi marks (LRM, RLM, ALM), and lone UTF-16 surrogates.
 *
 * @param codePoint - Unicode scalar value or surrogate code point to test.
 * @returns `true` if the code point is forbidden, otherwise `false`.
 */
function isForbiddenCodePoint(codePoint: number): boolean {
  if (codePoint <= C0_CONTROL_MAX || codePoint === ASCII_DEL) return true;
  if (codePoint >= C1_CONTROL_MIN && codePoint <= C1_CONTROL_MAX) return true;
  if (codePoint >= BIDI_EMBED_MIN && codePoint <= BIDI_EMBED_MAX) return true;
  if (codePoint >= BIDI_ISOLATE_MIN && codePoint <= BIDI_ISOLATE_MAX) return true;
  if (codePoint === BIDI_LRM || codePoint === BIDI_RLM || codePoint === BIDI_ALM) return true;
  if (codePoint >= UTF16_SURROGATE_MIN && codePoint <= UTF16_SURROGATE_MAX) return true;
  return false;
}

/**
 * Format a Unicode code point as uppercase `U+XXXX` notation for diagnostics.
 *
 * @param codePoint - Numeric Unicode code point value.
 * @returns Formatted string such as `"U+202E"`.
 */
function formatUnicodeCodePoint(codePoint: number): string {
  return "U+" + codePoint.toString(HEX_RADIX).toUpperCase().padStart(CODE_POINT_HEX_WIDTH, "0");
}

/**
 * Validate an untrusted filename against length, control/BiDi character, path traversal,
 * `:` (NTFS streams / drive prefixes), Windows reserved device names, trailing-dot, and
 * dangerous double-extension (including `;` suffix) rules.
 *
 * @param name - Untrusted filename value supplied in upload context.
 * @param options - Resolved filename policy options.
 * @returns Either `{ ok: true, safeFilename, extension }` or `{ ok: false, reason, details? }`.
 */
export function checkFilename(name: unknown, options: FilenameOptions): FilenameCheck {
  if (typeof name !== "string") {
    return { ok: false, reason: "Filename must be a string" };
  }
  if (name.length > options.maxLength) {
    return {
      ok: false,
      reason: `Filename exceeds maximum length of ${options.maxLength}`,
      details: { length: name.length, maxLength: options.maxLength },
    };
  }

  for (const character of name) {
    const codePoint = character.codePointAt(0) as number;
    if (isForbiddenCodePoint(codePoint)) {
      const formattedCodePoint = formatUnicodeCodePoint(codePoint);
      return {
        ok: false,
        reason:
          codePoint === NULL_CODE_POINT
            ? "Filename contains a null byte"
            : `Filename contains a forbidden control character (${formattedCodePoint})`,
        details: { codePoint: formattedCodePoint },
      };
    }
  }

  const trimmed = name.trim();
  if (trimmed.length === 0) {
    return { ok: false, reason: "Filename is empty" };
  }
  if (trimmed.includes("/") || trimmed.includes("\\")) {
    return { ok: false, reason: "Filename contains a path separator" };
  }
  if (trimmed.includes(":")) {
    // NTFS alternate data streams (`evil.php:x.png`) and drive-relative paths (`C:a.png`).
    return { ok: false, reason: "Filename contains ':'" };
  }
  const stem = (trimmed.split(".", 1)[0] as string).trimEnd().toUpperCase();
  if (WINDOWS_RESERVED_NAMES.has(stem)) {
    return { ok: false, reason: `Filename uses the reserved Windows device name ${stem}` };
  }
  if (trimmed.includes("..")) {
    return { ok: false, reason: "Filename contains '..'" };
  }
  if (trimmed.endsWith(".")) {
    // Windows silently strips trailing dots: `shell.php.` → `shell.php`.
    return { ok: false, reason: "Filename ends with '.'" };
  }

  if (options.blockDoubleExtensions) {
    const dotSegments = trimmed.split(".");
    if (dotSegments.length >= MIN_DOUBLE_EXTENSION_SEGMENTS) {
      // dotSegments[0] is the stem (may be empty for dotfiles); the last segment is the real extension.
      for (let segmentIndex = 1; segmentIndex < dotSegments.length - 1; segmentIndex++) {
        // IIS treats `shell.asp;.jpg` as `shell.asp`, so ignore everything after `;`.
        const segment = dotSegments[segmentIndex] as string;
        const innerExtension = (segment.split(";", 1)[0] as string).trim().toLowerCase();
        if (DANGEROUS_INNER_EXTENSIONS.has(innerExtension)) {
          return {
            ok: false,
            reason: `Filename has a dangerous double extension (.${innerExtension}.${getExtension(trimmed) ?? ""})`,
            details: { innerExtension },
          };
        }
      }
    }
  }

  return { ok: true, safeFilename: trimmed, extension: getExtension(trimmed) };
}
