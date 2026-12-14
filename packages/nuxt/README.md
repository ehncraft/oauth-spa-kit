# @oauth-spa-kit/nuxt

Nuxt module wiring [`@oauth-spa-kit/server`](https://www.npmjs.com/package/@oauth-spa-kit/server)'s
handlers as Nitro server routes, plus a `useAuth()` composable over
[`@oauth-spa-kit/core`](https://www.npmjs.com/package/@oauth-spa-kit/core)'s
session client -- same `user`/`loggedIn`/`ready` shape as
[`nuxt-auth-utils`](https://github.com/atinux/nuxt-auth-utils)'
`useUserSession`.

Part of [oauth-spa-kit](https://github.com/ehncraft/oauth-spa-kit) -- see the
root README for the full architecture and request flow (PAR, PKCE, DPoP,
`private_key_jwt`, no `client_secret`, FAPI 2.0 baseline).

## Install

```bash
npm install @oauth-spa-kit/nuxt
```

```ts
// nuxt.config.ts
export default defineNuxtConfig({
  modules: ["@oauth-spa-kit/nuxt"],
  oauthSpaKit: {
    oauth: {
      authority: "https://idp.example.com",
      clientId: "spa-kit-demo",
      clientAuthentication: {
        method: "private_key_jwt",
        privateKeyJwk, // a JWK (PS256 or ES256), e.g. JSON.parse(process.env.OAUTH_PRIVATE_KEY_JWK!) -- server-only runtime config, never baked into the client bundle
      },
      scope: "openid profile offline_access",
      // redirectUri defaults to `${requestOrigin}/auth/callback`, derived
      // per-request from the incoming Host header -- set it explicitly only
      // if the app is fronted by a hostname the request itself won't see.
      // dpop and par both default to true (FAPI 2.0 baseline)
    },
    session: {
      password: process.env.OAUTH_SESSION_PASSWORD!, // >=32 chars
    },
    client: {
      // Optional: background-poll GET /auth/liveness so a session revoked
      // or an account deactivated server-side ends this tab's session
      // promptly, not just on the next navigation. Off by default.
      livenessCheckIntervalMs: 60_000,
    },
  },
});
```

The module registers `GET /auth/login`, `GET /auth/callback`,
`GET /auth/session`, `POST /auth/logout`, and `GET /auth/liveness` as Nitro
routes automatically.

## Server-side session store (optional)

By default the session cookie is fully self-contained (see `@oauth-spa-kit/server`'s own
README). To keep it small regardless of token/claims size, set `session.storageMount` to a
named [Nitro storage mount](https://nitro.build/guide/storage) instead of wiring
`@oauth-spa-kit/server`'s raw `SessionConfig.store` directly -- that field is a live object with
functions, and Nuxt's `runtimeConfig` only round-trips JSON-serializable values through the
Nitro build, so a function silently wouldn't survive the trip. A mount *name* is just a string,
so it does:

```ts
// nuxt.config.ts
export default defineNuxtConfig({
  modules: ["@oauth-spa-kit/nuxt"],
  oauthSpaKit: {
    session: {
      password: process.env.OAUTH_SESSION_PASSWORD!,
      storageMount: "oauthSessions",
    },
  },
  nitro: {
    storage: {
      oauthSessions: {
        driver: "redis",
        /* host, port, etc. -- see unstorage's redis driver docs */
      },
    },
  },
});
```

Omit `storageMount` to keep the default fully-in-cookie behavior -- nothing else to configure.

## Remote signing (Vault/KMS/HSM), instead of holding a private key in-process

Like `session.storageMount` above, a `sign` callback or a `DpopKeyProvider` can't flow through
Nitro's JSON-serializable `runtimeConfig` -- register them by name from your own Nitro plugin
instead, and reference that name from `nuxt.config.ts`:

```ts
// server/plugins/vault-signing.ts
export default defineNitroPlugin(() => {
  registerClientAssertionSigner("vault", (data) => vault.sign("client-assertion-key", data));

  registerDpopKeyProvider("vault", {
    async generate() {
      const { publicKey, keyRef } = await vault.generateEcKey();
      return { publicKey, keyRef };
    },
    async sign(keyRef, data) {
      return vault.sign(keyRef, data);
    },
  });
});
```

```ts
// nuxt.config.ts
export default defineNuxtConfig({
  modules: ["@oauth-spa-kit/nuxt"],
  oauthSpaKit: {
    oauth: {
      clientAuthentication: { method: "private_key_jwt", signerName: "vault" },
      dpopKeyProviderName: "vault",
    },
  },
});
```

`registerClientAssertionSigner`/`registerDpopKeyProvider` are auto-imported server-side, same as
`resolveHandlersConfig` below. `sign` must return the same raw signature format
`crypto.subtle.sign` would for the configured `alg` -- for ES256 that's raw IEEE P1363 `r||s`,
not DER, a common mismatch when wiring an existing KMS integration.

## Usage

```vue
<script setup>
const { ready, loggedIn, user, device, login, logout } = useAuth();
</script>

<template>
  <div v-if="ready">
    <button v-if="!loggedIn" @click="login('/dashboard')">Log in</button>
    <template v-else>
      <p>Signed in as {{ user?.name }} on {{ device }}</p>
      <button @click="logout()">Log out</button>
    </template>
  </div>
</template>
```

The SPA never sees an access or refresh token -- `useAuth()` reads a
same-origin `/auth/session` response backed by a sealed `HttpOnly` cookie.
`device` is a best-effort label ("Chrome on macOS") parsed from the
callback request's `User-Agent` at sign-in. When `client.livenessCheckIntervalMs`
is set, a confirmed-dead session (revoked, deactivated, expired past
refresh) redirects straight to `login()` instead of leaving the user
sitting on stale state until their next navigation.

## Writing your own authenticated server routes

The `/auth/*` routes above are only half the story -- a real app almost always needs its own
server routes too (a userinfo proxy, a "call this upstream API on the signed-in user's behalf"
helper, etc.), and those need the exact same resolved config (`redirectUri` derived from the
request origin, `privateKeyJwk` imported into a real `CryptoKey`, `session.storageMount` adapted
into a real `SessionStore`) that the built-in routes use internally.

`resolveHandlersConfig` is auto-imported into every server route for exactly this -- no explicit
import needed, same as `useAuth()` is auto-imported client-side:

```ts
// server/api/me.get.ts
import { getUserInfo } from "@oauth-spa-kit/server";

export default defineEventHandler(async (event) => {
  const config = await resolveHandlersConfig(event); // auto-imported, no import statement needed
  const request = toWebRequest(event);
  const result = await getUserInfo(request, config);
  if (!result) throw createError({ statusCode: 401 });
  return result.claims;
});
```

Don't hand-roll a duplicate of this resolver in your own app -- it drifts the moment this
module's internals change (a real bug hit doing exactly that, see
[#28](https://github.com/ehncraft/oauth-spa-kit/issues/28)).

## License

MIT
