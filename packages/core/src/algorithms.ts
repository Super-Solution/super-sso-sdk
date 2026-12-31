// The signature algorithms a token may use, each as one object:
//   name    what the token's `alg` says
//   load    turns the issuer's public JWK into a key, or null when it is not one
//   verify  (key, signature, message) => is it genuine
// To add one, or to bring your own code for one this runtime lacks, pass such
// objects as `algorithms`.
import { fromBase64Url } from "./encoding.js";

/** One signature algorithm a token may use. */
export interface SignatureAlgorithm<Key = any> {
  /** What the token's `alg` says. */
  name: string;
  /** The issuer's public JWK as a key, or null when it is not for this algorithm. */
  load(jwk: Record<string, any>): Promise<Key | null>;
  verify(key: Key, signature: Uint8Array, message: Uint8Array): boolean | Promise<boolean>;
}

type Bytes = Uint8Array<ArrayBuffer>;

function webCrypto(name: string, jwkOf: (jwk: Record<string, any>) => object | null): SignatureAlgorithm<CryptoKey> {
  return {
    name,
    async load(jwk) {
      const known = jwkOf(jwk);
      return known ? crypto.subtle.importKey("jwk", known, { name: jwk.crv ?? name }, false, ["verify"]) : null;
    },
    verify: (key, signature, message) =>
      crypto.subtle.verify(key.algorithm, key, signature as Bytes, message as Bytes),
  };
}

export const ed25519: SignatureAlgorithm<CryptoKey> = webCrypto("EdDSA", ({ kty, crv, x }) =>
  kty === "OKP" && crv === "Ed25519" ? { kty, crv, x } : null,
);

/** `ES256`, what a hardware security module signs with here: ECDSA over P-256. */
export const es256: SignatureAlgorithm<CryptoKey> = {
  name: "ES256",
  async load({ kty, crv, x, y }) {
    if (kty !== "EC" || crv !== "P-256") return null;
    const curve = { name: "ECDSA", namedCurve: "P-256" };
    return crypto.subtle.importKey("jwk", { kty, crv, x, y }, curve, false, ["verify"]);
  },
  verify: (key, signature, message) =>
    crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, signature as Bytes, message as Bytes),
};

/** Holds against a quantum computer. Uses WebCrypto: Node.js has it since 24.7. */
export const mlDsa65: SignatureAlgorithm<CryptoKey> = webCrypto("ML-DSA-65", ({ kty, alg, pub }) =>
  kty === "AKP" && alg === "ML-DSA-65" ? { kty, alg, pub } : null,
);

/** ML-DSA-65 where the runtime has none, with a library's function for it. */
export function mlDsa65With(
  verify: (publicKey: Uint8Array, signature: Uint8Array, message: Uint8Array) => boolean | Promise<boolean>,
): SignatureAlgorithm<Uint8Array> {
  return {
    name: mlDsa65.name,
    load: async ({ kty, alg, pub }) => (kty === "AKP" && alg === mlDsa65.name ? fromBase64Url(pub) : null),
    verify,
  };
}

export const builtIn: SignatureAlgorithm[] = [ed25519, es256, mlDsa65];
