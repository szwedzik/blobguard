/**
 * Filename hygiene: rejects names that could cause path traversal, display
 * spoofing, or server-side handler confusion, and produces a trimmed name.
 *
 * Runtime-agnostic, no regexes on untrusted input.
 */

export interface FilenameOptions {
  readonly blockDoubleExtensions: boolean;
  readonly maxLength: number;
}

export type FilenameCheck =
  | { ok: true; safeFilename: string; extension: string | undefined }
  | { ok: false; reason: string; details?: Record<string, unknown> };

/**
 * Inner extensions that indicate an attempt to smuggle an executable, script,
 * or markup handler past an extension check (e.g. `shell.php.jpg`).
 */
const DANGEROUS_INNER_EXTENSIONS: ReadonlySet<string> = new Set([
  // Server-side scripts
  "php", "php3", "php4", "php5", "php7", "php8", "phtml", "pht", "phps", "phar",
  "asp", "aspx", "ascx", "ashx", "asmx", "axd", "cer", "asa",
  "jsp", "jspx", "jsf", "do", "action",
  "cgi", "pl", "pm", "py", "pyc", "rb", "lua", "cfm", "cfml",
  // Shell / native executables
  "sh", "bash", "zsh", "ksh", "csh", "command",
  "exe", "dll", "com", "bat", "cmd", "msi", "msp", "scr", "pif", "cpl", "sys", "drv",
  "so", "dylib", "bin", "elf", "app", "run", "deb", "rpm",
  "ps1", "psm1", "psd1", "vbs", "vbe", "vb", "wsf", "wsh", "wsc", "hta", "reg", "lnk", "inf",
  // Client-side script / markup handlers
  "js", "mjs", "cjs", "jse", "ts", "html", "htm", "xhtml", "shtml", "shtm", "stm", "mht", "mhtml",
  "svg", "svgz", "xml", "xsl", "xslt", "swf",
  // JVM / archives that execute
  "jar", "war", "ear", "class", "apk",
  // Config hijacks
  "htaccess", "htpasswd", "config", "ini",
]);

/** Lowercased text after the last `.`, or `undefined` if there is none. `.htaccess` → `htaccess`. */
export function getExtension(name: string): string | undefined {
  const dot = name.lastIndexOf(".");
  if (dot < 0 || dot === name.length - 1) return undefined;
  return name.slice(dot + 1).toLowerCase();
}

function isForbiddenCodePoint(cp: number): boolean {
  // C0 controls (incl. NUL) and DEL
  if (cp <= 0x1f || cp === 0x7f) return true;
  // C1 controls
  if (cp >= 0x80 && cp <= 0x9f) return true;
  // BiDi embedding/override (U+202A–U+202E) and isolates (U+2066–U+2069)
  if (cp >= 0x202a && cp <= 0x202e) return true;
  if (cp >= 0x2066 && cp <= 0x2069) return true;
  // BiDi marks: LRM, RLM, ALM
  if (cp === 0x200e || cp === 0x200f || cp === 0x061c) return true;
  // Lone surrogates (ill-formed UTF-16)
  if (cp >= 0xd800 && cp <= 0xdfff) return true;
  return false;
}

function hex(cp: number): string {
  return "U+" + cp.toString(16).toUpperCase().padStart(4, "0");
}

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

  for (const ch of name) {
    const cp = ch.codePointAt(0) as number;
    if (isForbiddenCodePoint(cp)) {
      return {
        ok: false,
        reason:
          cp === 0
            ? "Filename contains a null byte"
            : `Filename contains a forbidden control character (${hex(cp)})`,
        details: { codePoint: hex(cp) },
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
  if (trimmed.includes("..")) {
    return { ok: false, reason: "Filename contains '..'" };
  }
  if (trimmed.endsWith(".")) {
    // Windows silently strips trailing dots: `shell.php.` → `shell.php`.
    return { ok: false, reason: "Filename ends with '.'" };
  }

  if (options.blockDoubleExtensions) {
    const parts = trimmed.split(".");
    // parts[0] is the stem (may be empty for dotfiles); the last part is the real extension.
    for (let i = 1; i < parts.length - 1; i++) {
      const inner = (parts[i] as string).trim().toLowerCase();
      if (DANGEROUS_INNER_EXTENSIONS.has(inner)) {
        return {
          ok: false,
          reason: `Filename has a dangerous double extension (.${inner}.${getExtension(trimmed) ?? ""})`,
          details: { innerExtension: inner },
        };
      }
    }
  }

  return { ok: true, safeFilename: trimmed, extension: getExtension(trimmed) };
}
