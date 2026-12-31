// Encrypted, tamper-proof cookies (AES-256-GCM).
import { decoder, encoder, fromBase64Url, sha256, toBase64Url } from "@supersolutions/super-sso-core";

export type HeaderSource = { get(name: string): string | null };
export interface CookieOptions {
  maxAge: number;
  secure: boolean;
}

export function createSealer(secret: string) {
  if (!secret || secret.length < 32) {
    throw new Error("super-sso: `cookieSecret` must be at least 32 characters (SUPER_SSO_COOKIE_SECRET)");
  }
  let key: CryptoKey | undefined;
  const load = async () =>
    (key ??= await crypto.subtle.importKey("raw", await sha256(secret), "AES-GCM", false, [
      "encrypt",
      "decrypt",
    ]));

  return {
    /** `purpose` binds a value to its cookie, so one cannot stand in for another. */
    async seal(purpose: string, value: unknown): Promise<string> {
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const sealed = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv, additionalData: encoder.encode(purpose) },
        await load(),
        encoder.encode(JSON.stringify(value)),
      );
      return `${toBase64Url(iv)}.${toBase64Url(sealed)}`;
    },
    async open<T = any>(purpose: string, text: string | null | undefined): Promise<T | null> {
      const [iv, sealed] = String(text ?? "").split(".");
      if (!iv || !sealed) return null;
      try {
        const plain = await crypto.subtle.decrypt(
          { name: "AES-GCM", iv: fromBase64Url(iv), additionalData: encoder.encode(purpose) },
          await load(),
          fromBase64Url(sealed),
        );
        return JSON.parse(decoder.decode(plain));
      } catch {
        return null;
      }
    },
  };
}

// A browser drops a cookie over 4 KB without saying so, and one post-quantum
// signature is longer than that. A long value goes in pieces: `name`, `name.1`,
// `name.2` and so on.
const PIECE = 3800;

const pieceName = (name: string, index: number) => (index === 0 ? name : `${name}.${index}`);

function pieces(headers: HeaderSource | null | undefined, name: string): string[] {
  const found: string[] = [];
  for (;;) {
    const piece = headers ? readCookie(headers, pieceName(name, found.length)) : null;
    if (piece === null) return found;
    found.push(piece);
  }
}

export function readLongCookie(headers: HeaderSource | null | undefined, name: string): string | null {
  return pieces(headers, name).join("") || null;
}

/** The `Set-Cookie` values for it; an empty value clears what `headers` came with. */
export function writeLongCookie(
  headers: HeaderSource | null | undefined,
  name: string,
  value: string,
  options: CookieOptions,
): string[] {
  const cookies: string[] = [];
  for (let at = 0; at < value.length; at += PIECE) {
    cookies.push(writeCookie(pieceName(name, cookies.length), value.slice(at, at + PIECE), options));
  }
  // What is left of a longer value would be read as part of this one.
  const before = Math.max(pieces(headers, name).length, 1);
  while (cookies.length < before) {
    cookies.push(writeCookie(pieceName(name, cookies.length), "", { ...options, maxAge: 0 }));
  }
  return cookies;
}

export function readCookie(headers: HeaderSource, name: string): string | null {
  for (const part of (headers.get("cookie") ?? "").split(";")) {
    const at = part.indexOf("=");
    if (at > 0 && part.slice(0, at).trim() === name) return part.slice(at + 1).trim();
  }
  return null;
}

export function writeCookie(name: string, value: string, { maxAge, secure }: CookieOptions): string {
  const flags = `Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${secure ? "; Secure" : ""}`;
  return `${name}=${value}; ${flags}`;
}
