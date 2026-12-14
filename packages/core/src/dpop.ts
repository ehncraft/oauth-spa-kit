import { base64UrlEncode } from "./base64url.js";
import { OAuthError } from "./errors.js";
import { signJwt, type RemoteSigner } from "./jwt.js";
import { generateRandomString } from "./pkce.js";

export interface LocalDpopKeyPair {
  publicKey: CryptoKey;
  privateKey: CryptoKey;
}

export interface RemoteDpopKeyPair {
  publicKey: CryptoKey;
  keyRef: string;
  sign: RemoteSigner;
}

export type DpopKeyPair = LocalDpopKeyPair | RemoteDpopKeyPair;

export interface DpopKeyProvider {
  generate(): Promise<{ publicKey: CryptoKey; keyRef: string }>;
  sign(keyRef: string, data: Uint8Array): Promise<Uint8Array>;
}

export async function generateDpopKeyPair(provider?: DpopKeyProvider): Promise<DpopKeyPair> {
  if (provider) {
    const { publicKey, keyRef } = await provider.generate();
    return { publicKey, keyRef, sign: (data) => provider.sign(keyRef, data) };
  }
  const { publicKey, privateKey } = await globalThis.crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    /* extractable */ true,
    ["sign", "verify"],
  );
  return { publicKey, privateKey };
}

export type SerializedDpopKeyPair =
  | { publicJwk: JsonWebKey; privateJwk: JsonWebKey }
  | { publicJwk: JsonWebKey; keyRef: string };

export async function exportDpopKeyPair(keyPair: DpopKeyPair): Promise<SerializedDpopKeyPair> {
  const publicJwk = await globalThis.crypto.subtle.exportKey("jwk", keyPair.publicKey);
  if ("privateKey" in keyPair) {
    const privateJwk = await globalThis.crypto.subtle.exportKey("jwk", keyPair.privateKey);
    return { publicJwk, privateJwk };
  }
  return { publicJwk, keyRef: keyPair.keyRef };
}

export async function importDpopKeyPair(serialized: SerializedDpopKeyPair, provider?: DpopKeyProvider): Promise<DpopKeyPair> {
  const params: EcKeyImportParams = { name: "ECDSA", namedCurve: "P-256" };
  const publicKey = await globalThis.crypto.subtle.importKey("jwk", serialized.publicJwk, params, true, ["verify"]);

  if ("keyRef" in serialized) {
    if (!provider) {
      throw new OAuthError(`Session carries a remote DPoP key reference ("${serialized.keyRef}") but no dpopKeyProvider is configured`);
    }
    const keyRef = serialized.keyRef;
    return { publicKey, keyRef, sign: (data) => provider.sign(keyRef, data) };
  }

  const privateKey = await globalThis.crypto.subtle.importKey("jwk", serialized.privateJwk, params, true, ["sign"]);
  return { publicKey, privateKey };
}

function publicJwkClaims(jwk: JsonWebKey): JsonWebKey {
  // Only the fields the RFC actually requires in a DPoP proof's `jwk` header.
  return { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y };
}

/**
 * RFC 7638 JWK SHA-256 thumbprint, used as the `dpop_jkt` authorization
 * request parameter (RFC 9449 section 10) -- binds the authorization code
 * itself to this DPoP key, before any token is even issued, so a stolen
 * code can't be redeemed with a different key pair.
 */
export async function computeJwkThumbprint(publicKey: CryptoKey): Promise<string> {
  const jwk = publicJwkClaims(await globalThis.crypto.subtle.exportKey("jwk", publicKey));
  // RFC 7638 section 3: lexicographic member order, no insignificant whitespace.
  const canonical = `{"crv":"${jwk.crv}","kty":"${jwk.kty}","x":"${jwk.x}","y":"${jwk.y}"}`;
  const digest = await globalThis.crypto.subtle.digest("SHA-256", new TextEncoder().encode(canonical));
  return base64UrlEncode(new Uint8Array(digest));
}

export interface CreateDpopProofArgs {
  keyPair: DpopKeyPair;
  htm: string; // HTTP method
  htu: string; // HTTP URI, without query/fragment
  /** Access token being presented alongside this proof (resource requests only, not the initial token request). */
  accessToken?: string;
  /** `DPoP-Nonce` value the server previously returned, if any. */
  nonce?: string;
}

export async function createDpopProof({
  keyPair,
  htm,
  htu,
  accessToken,
  nonce,
}: CreateDpopProofArgs): Promise<string> {
  const payload: Record<string, unknown> = {
    jti: generateRandomString(16),
    htm,
    htu,
    iat: Math.floor(Date.now() / 1000),
  };
  if (nonce) payload.nonce = nonce;
  if (accessToken) {
    const digest = await globalThis.crypto.subtle.digest(
      "SHA-256",
      new TextEncoder().encode(accessToken),
    );
    payload.ath = base64UrlEncode(new Uint8Array(digest));
  }

  const publicJwk = publicJwkClaims(await globalThis.crypto.subtle.exportKey("jwk", keyPair.publicKey));
  const header = { typ: "dpop+jwt", jwk: publicJwk };
  return "privateKey" in keyPair
    ? signJwt({ header, payload, alg: "ES256", privateKey: keyPair.privateKey })
    : signJwt({ header, payload, alg: "ES256", sign: keyPair.sign });
}
