import { describe, expect, it, vi } from "vitest";
import {
  OAuthError,
  computeJwkThumbprint,
  importDpopKeyPair,
  signJwt,
  type DpopKeyProvider,
  type OidcDiscoveryDocument,
} from "@oauth-spa-kit/core";
import {
  createCallbackHandler,
  createLivenessHandler,
  createLoginHandler,
  createLogoutHandler,
  createSessionHandler,
  getAuthorizationHeader,
  getUserInfo,
  type OAuthHandlersConfig,
} from "../src/handlers";
import { readPkceState } from "../src/pkceState";
import type { SessionStore } from "../src/session";
import { requestWithCookies, toCookieHeader } from "./testUtils";

/** Minimal in-memory `SessionStore` for tests -- a real consumer would back this with Redis/KV/etc. */
function createMemoryStore(): SessionStore & { size: () => number } {
  const entries = new Map<string, string>();
  return {
    async get(sessionId) {
      return entries.get(sessionId) ?? null;
    },
    async set(sessionId, sealedPayload) {
      entries.set(sessionId, sealedPayload);
    },
    async delete(sessionId) {
      entries.delete(sessionId);
    },
    size: () => entries.size,
  };
}

/** Real shape of every `fetchImpl` call in this file's mocks -- avoids re-annotating a mismatched tuple at every call site. */
type FetchCall = [string, { headers: Record<string, string>; body?: string }];

function jsonResponse(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", ...headers } });
}

function decodeJwtPart(part: string): Record<string, unknown> {
  return JSON.parse(atob(part.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(part.length / 4) * 4, "=")));
}

function dpopProofJwkX(headers: Headers | Record<string, string>): string | undefined {
  const proof = headers instanceof Headers ? headers.get("DPoP") : headers.DPoP;
  if (!proof) return undefined;
  return (decodeJwtPart(proof.split(".")[0]).jwk as { x: string }).x;
}

/**
 * A minimal mocked authorization server: PAR + token + JWKS + (implicitly)
 * end_session, matching `discovery` below.
 *
 * Every URL is namespaced with a random per-call suffix, deliberately --
 * `@oauth-spa-kit/core`'s discovery/JWKS fetches are cached at module scope
 * keyed by URL (correct for production; a real issuer's JWKS doesn't
 * change every request). Vitest runs every `it()` in this file against
 * that same shared module instance, so two tests both claiming to be
 * "https://as.example" would collide in that cache and verify id_tokens
 * against a stale key from an earlier test.
 */
async function setupMockAs({ userinfoRequiresNonce = false }: { userinfoRequiresNonce?: boolean } = {}) {
  const asKeyPair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const asPublicJwk = await crypto.subtle.exportKey("jwk", asKeyPair.publicKey);
  const origin = `https://as-${Math.random().toString(36).slice(2)}.example`;

  const discovery: OidcDiscoveryDocument = {
    issuer: origin,
    authorization_endpoint: `${origin}/authorize`,
    token_endpoint: `${origin}/token`,
    pushed_authorization_request_endpoint: `${origin}/par`,
    jwks_uri: `${origin}/jwks`,
    end_session_endpoint: `${origin}/logout`,
    userinfo_endpoint: `${origin}/userinfo`,
  };

  let capturedNonce: string | undefined;
  let capturedDpopJkt: string | undefined;
  let refreshCount = 0;
  let userinfoCallCount = 0;

  const fetchImpl = vi.fn(async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const url = String(input);
    const headers = (init?.headers ?? {}) as Record<string, string>;

    if (url === discovery.pushed_authorization_request_endpoint) {
      const body = new URLSearchParams(init!.body as string);
      capturedNonce = body.get("nonce") ?? undefined;
      capturedDpopJkt = body.get("dpop_jkt") ?? undefined;
      return jsonResponse({ request_uri: "urn:ietf:params:oauth:request_uri:test123", expires_in: 90 });
    }

    if (url === discovery.jwks_uri) {
      return jsonResponse({ keys: [{ ...asPublicJwk, kid: "as-key-1" }] });
    }

    if (url === discovery.token_endpoint) {
      const body = new URLSearchParams(init!.body as string);
      const grantType = body.get("grant_type");

      if (grantType === "authorization_code") {
        if (body.get("code") !== "valid-code") return jsonResponse({ error: "invalid_grant" }, 400);
        const idToken = await signJwt({
          header: { kid: "as-key-1" },
          payload: {
            iss: discovery.issuer,
            aud: "client-1",
            sub: "user-1",
            nonce: capturedNonce,
            exp: Math.floor(Date.now() / 1000) + 300,
          },
          privateKey: asKeyPair.privateKey,
          alg: "ES256",
        });
        return jsonResponse({
          access_token: "at-1",
          token_type: "DPoP",
          expires_in: 3600,
          refresh_token: "rt-1",
          id_token: idToken,
          _dpopJwkX: dpopProofJwkX(headers), // smuggled out for assertions only
        });
      }

      if (grantType === "refresh_token") {
        refreshCount++;
        if (body.get("refresh_token") === "revoked-rt") return jsonResponse({ error: "invalid_grant" }, 400);
        return jsonResponse({
          access_token: `at-refreshed-${refreshCount}`,
          token_type: "DPoP",
          expires_in: 3600,
          _dpopJwkX: dpopProofJwkX(headers),
        });
      }
    }

    if (url === discovery.userinfo_endpoint) {
      userinfoCallCount++;
      if (userinfoRequiresNonce && userinfoCallCount === 1) {
        return new Response(null, { status: 401, headers: { "DPoP-Nonce": "userinfo-nonce-1" } });
      }
      const dpopProof = headers.DPoP;
      const nonceUsed = dpopProof ? (decodeJwtPart(dpopProof.split(".")[1]).nonce as string | undefined) : undefined;
      return jsonResponse({
        sub: "user-1",
        name: "Ada Lovelace",
        given_name: "Ada",
        family_name: "Lovelace",
        email: "ada@example.com",
        _dpopNonceUsed: nonceUsed, // smuggled out for assertions only
      });
    }

    throw new Error(`Unexpected fetch to ${url}`);
  });

  return { discovery, fetchImpl, getCapturedDpopJkt: () => capturedDpopJkt };
}

async function setup(
  overrides: Partial<OAuthHandlersConfig["oauth"]> = {},
  mockAsOptions: { userinfoRequiresNonce?: boolean } = {},
) {
  const { privateKey } = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const { discovery, fetchImpl, getCapturedDpopJkt } = await setupMockAs(mockAsOptions);

  const config: OAuthHandlersConfig = {
    oauth: {
      authority: discovery.issuer,
      clientId: "client-1",
      clientAuthentication: { method: "private_key_jwt", privateKey, alg: "ES256" },
      redirectUri: "https://app.example/auth/callback",
      postLogoutRedirectUri: "https://app.example",
      scope: "openid",
      discoveryDocument: discovery,
      ...overrides,
    },
    session: { password: "b".repeat(32) },
    defaultReturnTo: "/",
    fetchImpl,
  };

  return { config, fetchImpl, getCapturedDpopJkt };
}

function createMemoryDpopKeyProvider(): DpopKeyProvider & { size: () => number } {
  const keys = new Map<string, CryptoKey>();
  let counter = 0;
  return {
    async generate() {
      const { publicKey, privateKey } = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
      const keyRef = `vault-key-${++counter}`;
      keys.set(keyRef, privateKey);
      return { publicKey, keyRef };
    },
    async sign(keyRef, data) {
      const privateKey = keys.get(keyRef);
      if (!privateKey) throw new Error(`Unknown keyRef: ${keyRef}`);
      return new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, data));
    },
    size: () => keys.size,
  };
}

async function setupWithRemoteSigning(overrides: Partial<OAuthHandlersConfig["oauth"]> = {}) {
  const { publicKey, privateKey } = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const sign = async (data: Uint8Array) => new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, data));
  const dpopKeyProvider = createMemoryDpopKeyProvider();
  const { discovery, fetchImpl } = await setupMockAs();

  const config: OAuthHandlersConfig = {
    oauth: {
      authority: discovery.issuer,
      clientId: "client-1",
      clientAuthentication: { method: "private_key_jwt", sign, keyId: "k1", alg: "ES256" },
      redirectUri: "https://app.example/auth/callback",
      postLogoutRedirectUri: "https://app.example",
      scope: "openid",
      discoveryDocument: discovery,
      dpopKeyProvider,
      ...overrides,
    },
    session: { password: "b".repeat(32) },
    defaultReturnTo: "/",
    fetchImpl,
  };

  return { config, fetchImpl, dpopKeyProvider, clientAssertionPublicKey: publicKey };
}

/** Drives login -> callback and returns the resulting session Set-Cookie. */
async function loginAndCallback(
  config: OAuthHandlersConfig,
  code = "valid-code",
  extraHeaders: Record<string, string> = {},
) {
  const login = createLoginHandler(config);
  const loginResponse = await login(new Request("https://app.example/auth/login?returnTo=/dashboard"));
  const pkceCookie = loginResponse.headers.get("Set-Cookie")!;

  const loginUrl = new URL(loginResponse.headers.get("Location")!);
  const state = new URLSearchParams(await extractPushedParams(config)).get("state");

  const callback = createCallbackHandler(config);
  const callbackRequest = new Request(
    `https://app.example/auth/callback?code=${code}&state=${state}`,
    { headers: { Cookie: toCookieHeader(pkceCookie), ...extraHeaders } },
  );
  const callbackResponse = await callback(callbackRequest);
  return { loginResponse, loginUrl, callbackResponse };
}

// The mocked PAR endpoint doesn't hand back the pushed params, so pull the
// last-pushed `state` off the fetch mock's call history instead.
async function extractPushedParams(config: OAuthHandlersConfig): Promise<string> {
  const fetchImpl = config.fetchImpl as ReturnType<typeof vi.fn>;
  const calls = fetchImpl.mock.calls as FetchCall[];
  const parCall = calls.find(([url]) => url.endsWith("/par"));
  return parCall![1].body as string;
}

/** Pulls the most recent /token request body off the fetch mock's call history. */
function extractLastTokenParams(config: OAuthHandlersConfig): string {
  const fetchImpl = config.fetchImpl as ReturnType<typeof vi.fn>;
  const calls = fetchImpl.mock.calls as FetchCall[];
  const tokenCalls = calls.filter(([url]) => url.endsWith("/token"));
  return tokenCalls.at(-1)![1].body as string;
}

describe("createLoginHandler", () => {
  it("pushes the authorization request (PAR) and redirects with only client_id + request_uri", async () => {
    const { config, fetchImpl } = await setup();
    const login = createLoginHandler(config);
    const response = await login(new Request("https://app.example/auth/login"));

    expect(response.status).toBe(302);
    const location = new URL(response.headers.get("Location")!);
    expect(location.searchParams.get("client_id")).toBe("client-1");
    expect(location.searchParams.get("request_uri")).toBe("urn:ietf:params:oauth:request_uri:test123");
    expect(location.searchParams.has("state")).toBe(false);
    expect(location.searchParams.has("code_challenge")).toBe(false);
    expect(fetchImpl).toHaveBeenCalledWith(config.oauth.discoveryDocument!.pushed_authorization_request_endpoint, expect.anything());
    expect(response.headers.get("Set-Cookie")).toMatch(/^__oauth_pkce=/);
  });

  it("includes oauth.resource in the pushed authorization request", async () => {
    const { config } = await setup({ resource: "urn:example:self" });
    const login = createLoginHandler(config);
    await login(new Request("https://app.example/auth/login"));

    const pushedParams = new URLSearchParams(await extractPushedParams(config));
    expect(pushedParams.get("resource")).toBe("urn:example:self");
  });

  it("does not include a resource param in the pushed authorization request when unset", async () => {
    const { config } = await setup();
    const login = createLoginHandler(config);
    await login(new Request("https://app.example/auth/login"));

    const pushedParams = new URLSearchParams(await extractPushedParams(config));
    expect(pushedParams.has("resource")).toBe(false);
  });

  it("binds the authorization request to the DPoP key via dpop_jkt", async () => {
    const { config, getCapturedDpopJkt } = await setup();
    const login = createLoginHandler(config);
    const response = await login(new Request("https://app.example/auth/login"));
    const pkceCookie = response.headers.get("Set-Cookie")!;

    const pkce = (await readPkceState(requestWithCookies("https://app.example", pkceCookie), config.session.password))!;
    const keyPair = await importDpopKeyPair(pkce.dpopKeyPair!);
    const actualThumbprint = await computeJwkThumbprint(keyPair.publicKey);

    expect(getCapturedDpopJkt()).toBe(actualThumbprint);
  });

  it("falls back to a plain /authorize redirect when par is disabled", async () => {
    const { config, fetchImpl } = await setup({ par: false });
    const login = createLoginHandler(config);
    const response = await login(new Request("https://app.example/auth/login"));

    const location = new URL(response.headers.get("Location")!);
    expect(location.searchParams.get("response_type")).toBe("code");
    expect(location.searchParams.has("code_challenge")).toBe(true);
    expect(fetchImpl).not.toHaveBeenCalled();
  });

  it("throws if par is enabled (default) but the AS has no PAR endpoint", async () => {
    const { config } = await setup();
    config.oauth.discoveryDocument = { ...config.oauth.discoveryDocument!, pushed_authorization_request_endpoint: undefined };
    const login = createLoginHandler(config);
    await expect(login(new Request("https://app.example/auth/login"))).rejects.toThrow(OAuthError);
  });

  it("authenticates the PAR request with a client assertion audienced to the issuer, not the PAR endpoint (rfc7523bis)", async () => {
    const { config } = await setup();
    const login = createLoginHandler(config);
    await login(new Request("https://app.example/auth/login"));

    const body = new URLSearchParams(await extractPushedParams(config));
    const assertion = body.get("client_assertion")!;
    const payload = decodeJwtPart(assertion.split(".")[1]);
    expect(payload.aud).toBe(config.oauth.discoveryDocument!.issuer);
  });
});

describe("createCallbackHandler", () => {
  it("completes the full login -> PAR -> callback flow with a JWKS-verified id_token", async () => {
    const { config } = await setup();
    const { callbackResponse } = await loginAndCallback(config);

    expect(callbackResponse.status).toBe(302);
    expect(callbackResponse.headers.get("Location")).toBe("/dashboard");
    const setCookies = callbackResponse.headers.getSetCookie();
    expect(setCookies.some((c) => c.startsWith("__session="))).toBe(true);
    expect(setCookies.some((c) => c.startsWith("__oauth_pkce=") && c.includes("Max-Age=0"))).toBe(true);
  });

  it("resends oauth.resource on the code-exchange token request, not just the PAR request", async () => {
    // The bug this guards against: an AS that only stamps a resource's audience onto the
    // access token when the *token* request repeats the indicator (RFC 8707 section 2; e.g.
    // Duende IdentityServer's own RequireResourceIndicator) would otherwise mint a token with
    // no audience for that resource at all, even though PAR/authorize already validated it.
    const { config } = await setup({ resource: "urn:example:self" });
    await loginAndCallback(config);

    const body = new URLSearchParams(extractLastTokenParams(config));
    expect(body.get("resource")).toBe("urn:example:self");
  });

  it("authenticates the code exchange with a client assertion audienced to the issuer, not the token endpoint (rfc7523bis)", async () => {
    const { config } = await setup();
    await loginAndCallback(config);

    const body = new URLSearchParams(extractLastTokenParams(config));
    const assertion = body.get("client_assertion")!;
    const payload = decodeJwtPart(assertion.split(".")[1]);
    expect(payload.aud).toBe(config.oauth.discoveryDocument!.issuer);
  });

  it("exposes the verified id_token claims via /auth/session", async () => {
    const { config } = await setup();
    const { callbackResponse } = await loginAndCallback(config);
    const sessionCookie = callbackResponse.headers.getSetCookie().find((c) => c.startsWith("__session="))!;

    const session = createSessionHandler(config);
    const response = await session(requestWithCookies("https://app.example/auth/session", sessionCookie));
    expect(response.status).toBe(200);
    const body = await response.json();
    expect(body.user).toMatchObject({ sub: "user-1" });
  });

  it("rejects a mismatched state by redirecting off the callback URL, not rendering inline", async () => {
    const { config } = await setup();
    const login = createLoginHandler(config);
    const loginResponse = await login(new Request("https://app.example/auth/login?returnTo=/dashboard"));
    const pkceCookie = loginResponse.headers.get("Set-Cookie")!;

    const callback = createCallbackHandler(config);
    const response = await callback(
      requestWithCookies("https://app.example/auth/callback?code=valid-code&state=wrong-state", pkceCookie),
    );
    expect(response.status).toBe(302);
    const location = new URL(response.headers.get("Location")!);
    expect(location.pathname).toBe("/dashboard");
    expect(location.searchParams.get("login_error")).toBe("invalid_state");
    expect(response.headers.get("Set-Cookie")).toMatch(/^__oauth_pkce=.*Max-Age=0/);
  });

  it("surfaces an OAuth error param via redirect, not a 400 rendered on the callback URL", async () => {
    const { config } = await setup();
    const callback = createCallbackHandler(config);
    const response = await callback(new Request("https://app.example/auth/callback?error=access_denied"));
    expect(response.status).toBe(302);
    const location = new URL(response.headers.get("Location")!);
    expect(location.pathname).toBe(config.defaultReturnTo);
    expect(location.searchParams.get("login_error")).toBe("access_denied");
  });

  it("rejects a token exchange for an invalid code by redirecting to returnTo with the AS's error code", async () => {
    const { config } = await setup();
    const { callbackResponse } = await loginAndCallback(config, "wrong-code");
    expect(callbackResponse.status).toBe(302);
    const location = new URL(callbackResponse.headers.get("Location")!);
    expect(location.pathname).toBe("/dashboard");
    expect(location.searchParams.get("login_error")).toBeTruthy();
    expect(callbackResponse.headers.get("Set-Cookie")).toMatch(/^__oauth_pkce=.*Max-Age=0/);
  });

  it("does not leave the code-bearing callback URL as the redirect target on failure", async () => {
    // The whole point of redirecting on failure: a reload after landing on
    // the post-redirect URL must not resubmit the already-consumed code.
    const { config } = await setup();
    const { callbackResponse } = await loginAndCallback(config, "wrong-code");
    const location = new URL(callbackResponse.headers.get("Location")!);
    expect(location.searchParams.has("code")).toBe(false);
  });

  it("captures a friendly device label from the callback request's User-Agent", async () => {
    const { config } = await setup();
    const { callbackResponse } = await loginAndCallback(config, "valid-code", {
      "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    });
    const sessionCookie = callbackResponse.headers.getSetCookie().find((c) => c.startsWith("__session="))!;

    const session = createSessionHandler(config);
    const response = await session(requestWithCookies("https://app.example/auth/session", sessionCookie));
    const body = await response.json();
    expect(body.device).toBe("Chrome on macOS");
  });

  it("calls onCallbackError with the raw cause, not just the collapsed error code", async () => {
    const { config } = await setup();
    const onCallbackError = vi.fn();
    const { callbackResponse } = await loginAndCallback({ ...config, onCallbackError }, "wrong-code");
    expect(callbackResponse.status).toBe(302);
    expect(onCallbackError).toHaveBeenCalledTimes(1);
    expect(onCallbackError.mock.calls[0][0]).toBeInstanceOf(Error);
  });
});

describe("createSessionHandler refresh", () => {
  it("refreshes with the same DPoP key that obtained the original tokens", async () => {
    const { config, fetchImpl } = await setup();
    const { callbackResponse } = await loginAndCallback(config);
    const sessionCookie = callbackResponse.headers.getSetCookie().find((c) => c.startsWith("__session="))!;

    // Force the stored session to look expired so the session handler refreshes,
    // without disturbing the DPoP key pair it carries.
    const { readSession, writeSessionHeader } = await import("../src/session");
    const stored = (await readSession(requestWithCookies("https://app.example", sessionCookie), config.session))!;
    stored.tokens.expiresAt = Date.now() - 1000;
    const expiredSessionCookie = await writeSessionHeader(stored, config.session);

    const session = createSessionHandler({ ...config, refreshThresholdSeconds: 999_999 });
    const response = await session(requestWithCookies("https://app.example/auth/session", expiredSessionCookie));
    expect(response.status).toBe(200);

    const tokenEndpoint = config.oauth.discoveryDocument!.token_endpoint;
    const tokenCalls = (fetchImpl.mock.calls as FetchCall[]).filter(([url]) => url === tokenEndpoint);
    expect(tokenCalls).toHaveLength(2); // authorization_code, then refresh_token
    const [, initialInit] = tokenCalls[0];
    const [, refreshInit] = tokenCalls[1];
    expect(dpopProofJwkX(refreshInit.headers)).toBe(dpopProofJwkX(initialInit.headers));

    // rfc7523bis: the refresh's client assertion must be audienced to the
    // issuer too, same as the original code exchange.
    const refreshAssertion = new URLSearchParams(refreshInit.body).get("client_assertion")!;
    expect(decodeJwtPart(refreshAssertion.split(".")[1]).aud).toBe(config.oauth.discoveryDocument!.issuer);
  });

  it("clears the session and returns 401 when the refresh token is revoked", async () => {
    const { config } = await setup();
    const badSession: OAuthHandlersConfig = { ...config, refreshThresholdSeconds: 999_999 };
    const { writeSessionHeader } = await import("../src/session");
    const setCookie = await writeSessionHeader(
      { tokens: { accessToken: "at", tokenType: "DPoP", expiresAt: Date.now() - 1000, refreshToken: "revoked-rt" }, user: { sub: "u1" } },
      config.session,
    );

    const session = createSessionHandler(badSession);
    const response = await session(requestWithCookies("https://app.example/auth/session", setCookie));
    expect(response.status).toBe(401);
    expect(response.headers.get("Set-Cookie")).toContain("Max-Age=0");
  });

  it("returns 401 with no refresh attempt when there is no refresh_token", async () => {
    const { config, fetchImpl } = await setup();
    const { writeSessionHeader } = await import("../src/session");
    const setCookie = await writeSessionHeader(
      { tokens: { accessToken: "at", tokenType: "DPoP", expiresAt: Date.now() - 1000 }, user: { sub: "u1" } },
      config.session,
    );
    fetchImpl.mockClear();

    const session = createSessionHandler({ ...config, refreshThresholdSeconds: 999_999 });
    const response = await session(requestWithCookies("https://app.example/auth/session", setCookie));
    expect(response.status).toBe(401);
    expect(fetchImpl).not.toHaveBeenCalled();
  });

  it("returns 401 with no session cookie at all", async () => {
    const { config } = await setup();
    const session = createSessionHandler(config);
    const response = await session(new Request("https://app.example/auth/session"));
    expect(response.status).toBe(401);
  });
});

describe("createLogoutHandler", () => {
  it("clears the session and redirects to end_session_endpoint", async () => {
    const { config } = await setup();
    const logout = createLogoutHandler(config);
    const response = await logout(new Request("https://app.example/auth/logout", { method: "POST" }));

    expect(response.status).toBe(302);
    const location = new URL(response.headers.get("Location")!);
    expect(location.origin + location.pathname).toBe(config.oauth.discoveryDocument!.end_session_endpoint);
    expect(location.searchParams.get("client_id")).toBe("client-1");
    expect(location.searchParams.has("id_token_hint")).toBe(false);
    expect(response.headers.get("Set-Cookie")).toContain("Max-Age=0");
  });

  it("includes id_token_hint when a real session exists, so the AS can skip the confirmation prompt", async () => {
    const { config } = await setup();
    const { callbackResponse } = await loginAndCallback(config);
    const sessionCookie = callbackResponse.headers.getSetCookie().find((c) => c.startsWith("__session="))!;

    const logout = createLogoutHandler(config);
    const response = await logout(requestWithCookies("https://app.example/auth/logout", sessionCookie));

    expect(response.status).toBe(302);
    const location = new URL(response.headers.get("Location")!);
    expect(location.searchParams.get("id_token_hint")).toBeTruthy();
  });

  it("removes the store entry immediately, not just the cookie, when a session store is configured", async () => {
    const store = createMemoryStore();
    const { config } = await setup();
    const storeConfig = { ...config, session: { ...config.session, store } };
    const { callbackResponse } = await loginAndCallback(storeConfig);
    const sessionCookie = callbackResponse.headers.getSetCookie().find((c) => c.startsWith("__session="))!;
    expect(store.size()).toBe(1);

    const logout = createLogoutHandler(storeConfig);
    await logout(requestWithCookies("https://app.example/auth/logout", sessionCookie));

    expect(store.size()).toBe(0);
  });
});

describe("getAuthorizationHeader", () => {
  it("returns the current token header without refreshing when not expiring", async () => {
    const { config, fetchImpl } = await setup();
    const { callbackResponse } = await loginAndCallback(config);
    const sessionCookie = callbackResponse.headers.getSetCookie().find((c) => c.startsWith("__session="))!;
    fetchImpl.mockClear();

    const result = await getAuthorizationHeader(
      requestWithCookies("https://app.example/api/whatever", sessionCookie),
      config,
    );
    expect(result?.header).toBe("DPoP at-1");
    expect(result?.setCookie).toBeUndefined();
    expect(fetchImpl).not.toHaveBeenCalled();
  });

  it("refreshes and returns an updated Set-Cookie when the token is expiring", async () => {
    const { config } = await setup();
    const { writeSessionHeader } = await import("../src/session");
    const setCookie = await writeSessionHeader(
      { tokens: { accessToken: "at-old", tokenType: "DPoP", expiresAt: Date.now() - 1000, refreshToken: "rt-1" }, user: { sub: "u1" } },
      config.session,
    );

    const result = await getAuthorizationHeader(
      requestWithCookies("https://app.example/api/whatever", setCookie),
      { ...config, refreshThresholdSeconds: 999_999 },
    );
    expect(result?.header).toBe("DPoP at-refreshed-1");
    expect(result?.setCookie).toBeTruthy();
  });

  it("returns null with no session", async () => {
    const { config } = await setup();
    expect(await getAuthorizationHeader(new Request("https://app.example/api/whatever"), config)).toBeNull();
  });
});

describe("concurrent refresh coordination", () => {
  function refreshCallsTo(config: OAuthHandlersConfig, fetchImpl: ReturnType<typeof vi.fn>) {
    const tokenEndpoint = config.oauth.discoveryDocument!.token_endpoint;
    return (fetchImpl.mock.calls as FetchCall[]).filter(([url, init]) => {
      if (url !== tokenEndpoint) return false;
      return new URLSearchParams(init.body as string).get("grant_type") === "refresh_token";
    });
  }

  it("collapses concurrent getAuthorizationHeader calls sharing one cookie into a single token-endpoint refresh", async () => {
    const { config, fetchImpl } = await setup();
    const { writeSessionHeader } = await import("../src/session");
    const setCookie = await writeSessionHeader(
      { tokens: { accessToken: "at-old", tokenType: "DPoP", expiresAt: Date.now() - 1000, refreshToken: "rt-1" }, user: { sub: "u1" } },
      config.session,
    );
    const raceConfig = { ...config, refreshThresholdSeconds: 999_999 };

    const [first, second] = await Promise.all([
      getAuthorizationHeader(requestWithCookies("https://app.example/api/a", setCookie), raceConfig),
      getAuthorizationHeader(requestWithCookies("https://app.example/api/b", setCookie), raceConfig),
    ]);

    expect(first?.header).toBe(second?.header);
    expect(first?.setCookie).toBe(second?.setCookie);
    expect(refreshCallsTo(config, fetchImpl)).toHaveLength(1);
  });

  it("coordinates a getAuthorizationHeader call against a concurrent createSessionHandler call for the same cookie", async () => {
    const { config, fetchImpl } = await setup();
    const { writeSessionHeader } = await import("../src/session");
    const setCookie = await writeSessionHeader(
      { tokens: { accessToken: "at-old", tokenType: "DPoP", expiresAt: Date.now() - 1000, refreshToken: "rt-1" }, user: { sub: "u1" } },
      config.session,
    );
    const raceConfig = { ...config, refreshThresholdSeconds: 999_999 };
    const session = createSessionHandler(raceConfig);

    const [sessionResponse, authResult] = await Promise.all([
      session(requestWithCookies("https://app.example/auth/session", setCookie)),
      getAuthorizationHeader(requestWithCookies("https://app.example/api/a", setCookie), raceConfig),
    ]);

    expect(sessionResponse.status).toBe(200);
    expect(authResult?.header).toBeTruthy();
    expect(refreshCallsTo(config, fetchImpl)).toHaveLength(1);
  });
});

describe("remote client-assertion signer + remote DPoP key provider", () => {
  it("completes login -> callback -> session with a remote signer and remote DPoP keys, both verifiable", async () => {
    const { config, dpopKeyProvider, clientAssertionPublicKey } = await setupWithRemoteSigning();
    const { callbackResponse } = await loginAndCallback(config);
    expect(callbackResponse.status).toBe(302);
    expect(dpopKeyProvider.size()).toBe(1);

    const assertion = extractLastTokenParams(config);
    const clientAssertionJwt = new URLSearchParams(assertion).get("client_assertion")!;
    const jwk = await crypto.subtle.exportKey("jwk", clientAssertionPublicKey);
    const { verifyJwt } = await import("@oauth-spa-kit/core");
    const { payload } = await verifyJwt({
      token: clientAssertionJwt,
      jwks: { keys: [{ ...jwk, kid: "k1" }] },
      expectedIssuer: "client-1",
      expectedAudience: config.oauth.discoveryDocument!.issuer,
    });
    expect(payload.sub).toBe("client-1");

    const sessionCookie = callbackResponse.headers.getSetCookie().find((c) => c.startsWith("__session="))!;
    const session = createSessionHandler(config);
    const response = await session(requestWithCookies("https://app.example/auth/session", sessionCookie));
    expect(response.status).toBe(200);
    expect((await response.json()).user).toMatchObject({ sub: "user-1" });
  });

  it("reuses the same remote DPoP key across a refresh, not minting a new one", async () => {
    const { config, fetchImpl, dpopKeyProvider } = await setupWithRemoteSigning();
    const { callbackResponse } = await loginAndCallback(config);
    expect(dpopKeyProvider.size()).toBe(1);
    const sessionCookie = callbackResponse.headers.getSetCookie().find((c) => c.startsWith("__session="))!;

    const { readSession, writeSessionHeader } = await import("../src/session");
    const stored = (await readSession(requestWithCookies("https://app.example", sessionCookie), config.session))!;
    stored.tokens.expiresAt = Date.now() - 1000;
    const expiredSessionCookie = await writeSessionHeader(stored, config.session);

    const session = createSessionHandler({ ...config, refreshThresholdSeconds: 999_999 });
    const response = await session(requestWithCookies("https://app.example/auth/session", expiredSessionCookie));
    expect(response.status).toBe(200);
    expect(dpopKeyProvider.size()).toBe(1);

    const tokenEndpoint = config.oauth.discoveryDocument!.token_endpoint;
    const tokenCalls = (fetchImpl.mock.calls as FetchCall[]).filter(([url]) => url === tokenEndpoint);
    expect(tokenCalls).toHaveLength(2);
  });
});

describe("getUserInfo", () => {
  it("returns the AS's userinfo claims for the current session, unmapped", async () => {
    const { config } = await setup();
    const { callbackResponse } = await loginAndCallback(config);
    const sessionCookie = callbackResponse.headers.getSetCookie().find((c) => c.startsWith("__session="))!;

    const result = await getUserInfo(requestWithCookies("https://app.example/api/me", sessionCookie), config);

    expect(result?.claims).toMatchObject({
      sub: "user-1",
      name: "Ada Lovelace",
      given_name: "Ada",
      family_name: "Lovelace",
      email: "ada@example.com",
    });
    expect(result?.setCookie).toBeUndefined();
  });

  it("retries once against a DPoP-Nonce challenge from the userinfo_endpoint", async () => {
    const { config } = await setup({}, { userinfoRequiresNonce: true });
    const { callbackResponse } = await loginAndCallback(config);
    const sessionCookie = callbackResponse.headers.getSetCookie().find((c) => c.startsWith("__session="))!;

    const result = await getUserInfo(requestWithCookies("https://app.example/api/me", sessionCookie), config);

    expect(result?.claims.sub).toBe("user-1");
    expect(result?.claims._dpopNonceUsed).toBe("userinfo-nonce-1");
  });

  it("forwards the refreshed Set-Cookie when the access token was expiring", async () => {
    const { config } = await setup();
    const { writeSessionHeader } = await import("../src/session");
    const setCookie = await writeSessionHeader(
      { tokens: { accessToken: "at-old", tokenType: "DPoP", expiresAt: Date.now() - 1000, refreshToken: "rt-1" }, user: { sub: "u1" } },
      config.session,
    );

    const result = await getUserInfo(
      requestWithCookies("https://app.example/api/me", setCookie),
      { ...config, refreshThresholdSeconds: 999_999 },
    );
    expect(result?.claims.sub).toBe("user-1");
    expect(result?.setCookie).toBeTruthy();
  });

  it("throws when the userinfo_endpoint rejects the token", async () => {
    const { config, fetchImpl } = await setup();
    const { callbackResponse } = await loginAndCallback(config);
    const sessionCookie = callbackResponse.headers.getSetCookie().find((c) => c.startsWith("__session="))!;
    fetchImpl.mockImplementationOnce(async () => new Response(null, { status: 401 }));
    // The above only intercepts the *next* call; userinfo is the only call getUserInfo makes
    // here since the token isn't expiring, so this is the userinfo request itself.

    await expect(
      getUserInfo(requestWithCookies("https://app.example/api/me", sessionCookie), config),
    ).rejects.toThrow(/userinfo_endpoint returned 401/);
  });

  it("returns null with no session", async () => {
    const { config } = await setup();
    expect(await getUserInfo(new Request("https://app.example/api/me"), config)).toBeNull();
  });
});

describe("createLivenessHandler", () => {
  it("returns { alive: true } for a healthy session, making a real round trip to userinfo_endpoint", async () => {
    const { config, fetchImpl } = await setup();
    const { callbackResponse } = await loginAndCallback(config);
    const sessionCookie = callbackResponse.headers.getSetCookie().find((c) => c.startsWith("__session="))!;
    fetchImpl.mockClear();

    const liveness = createLivenessHandler(config);
    const response = await liveness(requestWithCookies("https://app.example/auth/liveness", sessionCookie));

    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ alive: true });
    const userinfoEndpoint = config.oauth.discoveryDocument!.userinfo_endpoint;
    expect(fetchImpl).toHaveBeenCalledWith(userinfoEndpoint, expect.anything());
  });

  it("returns { alive: false } with no session", async () => {
    const { config } = await setup();
    const liveness = createLivenessHandler(config);
    const response = await liveness(new Request("https://app.example/auth/liveness"));

    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({ alive: false });
  });

  it("returns { alive: false } and clears the session when the refresh token was revoked", async () => {
    const { config } = await setup();
    const { writeSessionHeader } = await import("../src/session");
    const setCookie = await writeSessionHeader(
      { tokens: { accessToken: "at", tokenType: "DPoP", expiresAt: Date.now() - 1000, refreshToken: "revoked-rt" }, user: { sub: "u1" } },
      config.session,
    );

    const liveness = createLivenessHandler({ ...config, refreshThresholdSeconds: 999_999 });
    const response = await liveness(requestWithCookies("https://app.example/auth/liveness", setCookie));

    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({ alive: false });
    expect(response.headers.get("Set-Cookie")).toContain("Max-Age=0");
  });

  it("returns { alive: false } and clears the session when the AS itself rejects the access token (e.g. the session backing it was revoked server-side)", async () => {
    const { config, fetchImpl } = await setup();
    const { callbackResponse } = await loginAndCallback(config);
    const sessionCookie = callbackResponse.headers.getSetCookie().find((c) => c.startsWith("__session="))!;
    fetchImpl.mockImplementationOnce(async () => new Response(null, { status: 401 }));

    const liveness = createLivenessHandler(config);
    const response = await liveness(requestWithCookies("https://app.example/auth/liveness", sessionCookie));

    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({ alive: false });
    expect(response.headers.get("Set-Cookie")).toContain("Max-Age=0");
  });

  it("forwards a refreshed Set-Cookie when the access token was expiring", async () => {
    const { config } = await setup();
    const { writeSessionHeader } = await import("../src/session");
    const setCookie = await writeSessionHeader(
      { tokens: { accessToken: "at-old", tokenType: "DPoP", expiresAt: Date.now() - 1000, refreshToken: "rt-1" }, user: { sub: "u1" } },
      config.session,
    );

    const liveness = createLivenessHandler({ ...config, refreshThresholdSeconds: 999_999 });
    const response = await liveness(requestWithCookies("https://app.example/auth/liveness", setCookie));

    expect(response.status).toBe(200);
    expect(response.headers.get("Set-Cookie")).toBeTruthy();
  });
});
