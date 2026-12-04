/**
 * Zero-Secret Browser & Fail-Closed Security Guards (SAD §1.9, §2.1, §6.2, §13; ADR-0141).
 *
 * Enforces:
 * 1. Zero persistent secret/offline storage in browser APIs.
 * 2. Strict HTTPS transport outside local loopback testing.
 * 3. Immediate fail-closed lockout when browser goes offline.
 */

export class WebSecurityViolationError extends Error {
  public readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.code = code;
    this.name = "WebSecurityViolationError";
  }
}

const FORBIDDEN_WINDOW_APIS: readonly string[] = [
  "localStorage",
  "sessionStorage",
  "indexedDB",
  "caches",
];

/**
 * Verifies that Web Class B never relies on persistent browser storage and neutralizes
 * storage surfaces in the active window context so no secret or offline queue can be written.
 */
export function assertZeroBrowserSecrets(win: Window): void {
  for (const apiName of FORBIDDEN_WINDOW_APIS) {
    try {
      Object.defineProperty(win, apiName, {
        configurable: false,
        get() {
          throw new WebSecurityViolationError(
            "FORBIDDEN_BROWSER_SECRET_STORAGE",
            `Akses penyimpanan browser (${apiName}) dilarang pada Web Kelas B.`,
          );
        },
      });
    } catch {
      // Non-configurable host property in strict browsers: never read or write it.
    }
  }

  const navStorage = Reflect.get(win.navigator, "storage");
  if (typeof navStorage === "object" && navStorage !== null) {
    try {
      Object.defineProperty(navStorage, "getDirectory", {
        configurable: false,
        value() {
          throw new WebSecurityViolationError(
            "FORBIDDEN_BROWSER_SECRET_STORAGE",
            "Akses Origin Private File System (OPFS) dilarang pada Web Kelas B.",
          );
        },
      });
    } catch {
      // Ignore if host locks StorageManager prototype.
    }
  }
}

/**
 * Enforces TLS (HTTPS) for all non-loopback origins (SAD §6.2.1).
 */
export function assertSecureTransport(loc: Location): void {
  const isLoopback =
    loc.hostname === "localhost" ||
    loc.hostname === "127.0.0.1" ||
    loc.hostname === "[::1]";
  if (loc.protocol !== "https:" && !isLoopback) {
    throw new WebSecurityViolationError(
      "INSECURE_TRANSPORT",
      "Web Kelas B wajib diakses melalui HTTPS/TLS.",
    );
  }
}

/**
 * Fail-closed online check: throws immediately when the browser has no network link.
 */
export function assertOnlineFailClosed(nav: Navigator): void {
  if (!nav.onLine) {
    throw new WebSecurityViolationError(
      "OFFLINE_FAIL_CLOSED",
      "Koneksi terputus: WEB_VIRTUAL_TERMINAL terkunci hingga terhubung kembali.",
    );
  }
}
