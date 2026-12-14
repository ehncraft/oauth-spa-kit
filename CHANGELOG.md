# [2.9.0](https://github.com/ehncraft/oauth-spa-kit/compare/v2.8.1...v2.9.0) (2026-12-14)


### Features

* pluggable remote signer for client assertions and DPoP key pairs ([#44](https://github.com/ehncraft/oauth-spa-kit/issues/44)) ([c493c3f](https://github.com/ehncraft/oauth-spa-kit/commit/c493c3f2329e79e4ba34cf97e98d8869ed255d41)), closes [#25](https://github.com/ehncraft/oauth-spa-kit/issues/25)

## [2.8.1](https://github.com/ehncraft/oauth-spa-kit/compare/v2.8.0...v2.8.1) (2026-12-14)


### Bug Fixes

* **server:** coordinate concurrent session refreshes sharing one cookie ([#42](https://github.com/ehncraft/oauth-spa-kit/issues/42)) ([b808044](https://github.com/ehncraft/oauth-spa-kit/commit/b80804494ed7946fdcf25be447d7c504aa60e539)), closes [#41](https://github.com/ehncraft/oauth-spa-kit/issues/41)

# [2.8.0](https://github.com/ehncraft/oauth-spa-kit/compare/v2.7.2...v2.8.0) (2026-11-23)


### Features

* **nuxt:** add AuthzGuard component and distinguishable canMany() failures ([#39](https://github.com/ehncraft/oauth-spa-kit/issues/39)) ([81832f5](https://github.com/ehncraft/oauth-spa-kit/commit/81832f509b2fa0242862c480554d42dc7f5fe417))

## [2.7.2](https://github.com/ehncraft/oauth-spa-kit/compare/v2.7.1...v2.7.2) (2026-11-16)


### Bug Fixes

* **server:** attach a DPoP proof to every AuthZEN PDP/subject-resolver call ([#37](https://github.com/ehncraft/oauth-spa-kit/issues/37)) ([268cb41](https://github.com/ehncraft/oauth-spa-kit/commit/268cb416281179036cd07b90cb3ae2e1eb63bb1a))

## [2.7.1](https://github.com/ehncraft/oauth-spa-kit/compare/v2.7.0...v2.7.1) (2026-11-16)


### Bug Fixes

* **nuxt:** make useCan() SSR-safe by using useRequestFetch() ([#35](https://github.com/ehncraft/oauth-spa-kit/issues/35)) ([5a46e5e](https://github.com/ehncraft/oauth-spa-kit/commit/5a46e5ecb29e0fca858b481e6782336f24bca4fa))

# [2.7.0](https://github.com/ehncraft/oauth-spa-kit/compare/v2.6.0...v2.7.0) (2026-11-16)


### Features

* **nuxt:** add batch AuthZEN evaluation for sync nav-style gating ([#33](https://github.com/ehncraft/oauth-spa-kit/issues/33)) ([2681b08](https://github.com/ehncraft/oauth-spa-kit/commit/2681b08c4f12595bcae429939119e0a55c538832))

# [2.6.0](https://github.com/ehncraft/oauth-spa-kit/compare/v2.5.1...v2.6.0) (2026-11-16)


### Features

* **nuxt:** add AuthZEN evaluate route and useCan() composable ([#31](https://github.com/ehncraft/oauth-spa-kit/issues/31)) ([de51275](https://github.com/ehncraft/oauth-spa-kit/commit/de51275b2e19597d79a44bb6bf9f9f68a8d9bd1a))

## [2.5.1](https://github.com/ehncraft/oauth-spa-kit/compare/v2.5.0...v2.5.1) (2026-08-08)


### Bug Fixes

* **nuxt:** auto-import resolveHandlersConfig for consumers' own server routes ([#29](https://github.com/ehncraft/oauth-spa-kit/issues/29)) ([6494c0c](https://github.com/ehncraft/oauth-spa-kit/commit/6494c0cceaaa05360064309b19396eba2997cb69)), closes [#28](https://github.com/ehncraft/oauth-spa-kit/issues/28)

# [2.5.0](https://github.com/ehncraft/oauth-spa-kit/compare/v2.4.0...v2.5.0) (2026-08-08)


### Features

* **nuxt:** support the new session store via a named Nitro storage mount ([#26](https://github.com/ehncraft/oauth-spa-kit/issues/26)) ([ed28155](https://github.com/ehncraft/oauth-spa-kit/commit/ed28155b9f04b744f995c2ca68e335cca8ea624e)), closes [22/#23](https://github.com/ehncraft/oauth-spa-kit/issues/23)

# [2.4.0](https://github.com/ehncraft/oauth-spa-kit/compare/v2.3.1...v2.4.0) (2026-08-08)


### Features

* **server:** add pluggable server-side session store ([#23](https://github.com/ehncraft/oauth-spa-kit/issues/23)) ([969c25d](https://github.com/ehncraft/oauth-spa-kit/commit/969c25d96df6aec38a45ff48e75a8ec8bfe0baa3)), closes [#22](https://github.com/ehncraft/oauth-spa-kit/issues/22)

## [2.3.1](https://github.com/ehncraft/oauth-spa-kit/compare/v2.3.0...v2.3.1) (2026-08-07)


### Bug Fixes

* forward resource indicator to the token endpoint, not just PAR ([#19](https://github.com/ehncraft/oauth-spa-kit/issues/19)) ([a75e583](https://github.com/ehncraft/oauth-spa-kit/commit/a75e58359833efab5532910e3fbe178be5082409))

# [2.3.0](https://github.com/ehncraft/oauth-spa-kit/compare/v2.2.1...v2.3.0) (2026-07-31)


### Features

* idle-timeout logout, on by default at 15 minutes ([766dcc7](https://github.com/ehncraft/oauth-spa-kit/commit/766dcc737c2fd1b0b0dffb2898a0887cb0da8fc5))

## [2.2.1](https://github.com/ehncraft/oauth-spa-kit/compare/v2.2.0...v2.2.1) (2026-07-30)


### Bug Fixes

* **server:** clear the session cookie on any liveness rejection ([b6c7c3e](https://github.com/ehncraft/oauth-spa-kit/commit/b6c7c3ecc5305c2994c73fee9d427c0f95f8865c))

# [2.2.0](https://github.com/ehncraft/oauth-spa-kit/compare/v2.1.0...v2.2.0) (2026-07-30)


### Features

* proactive session-liveness polling + device label capture ([8351c8f](https://github.com/ehncraft/oauth-spa-kit/commit/8351c8fdea96e48053fc3bc86cb8c0737fe41d85))

# [2.1.0](https://github.com/ehncraft/oauth-spa-kit/compare/v2.0.6...v2.1.0) (2026-07-30)


### Features

* **server:** add getUserInfo for the AS's userinfo_endpoint ([c24fe19](https://github.com/ehncraft/oauth-spa-kit/commit/c24fe19fa5b32409481c7674d9f270518687e526))

## [2.0.6](https://github.com/ehncraft/oauth-spa-kit/compare/v2.0.5...v2.0.6) (2026-07-30)


### Bug Fixes

* **server:** send id_token_hint on logout ([e4c4254](https://github.com/ehncraft/oauth-spa-kit/commit/e4c425473ab82abc796eb8364a339e3a10ce3c54))

## [2.0.5](https://github.com/ehncraft/oauth-spa-kit/compare/v2.0.4...v2.0.5) (2026-07-30)


### Bug Fixes

* **nuxt:** log the callback handler's failure cause by default ([3f3872f](https://github.com/ehncraft/oauth-spa-kit/commit/3f3872f9527ac470221767e9c9a326cc7653c47c))
* **server:** add onCallbackError hook to surface the real callback failure cause ([31123e3](https://github.com/ehncraft/oauth-spa-kit/commit/31123e3133ad4a948c097e76c852dbda3466b2d4))

## [2.0.4](https://github.com/ehncraft/oauth-spa-kit/compare/v2.0.3...v2.0.4) (2026-07-30)


### Bug Fixes

* navigate to /auth/logout instead of fetching it ([c1640fb](https://github.com/ehncraft/oauth-spa-kit/commit/c1640fb37ff3b657e161428a6d9a8a1f90e46cce))

## [2.0.3](https://github.com/ehncraft/oauth-spa-kit/compare/v2.0.2...v2.0.3) (2026-07-28)


### Bug Fixes

* **server:** redirect off /auth/callback on failure instead of rendering inline ([56f62eb](https://github.com/ehncraft/oauth-spa-kit/commit/56f62eb4025510fee8b024a8219d6f9ff2060320)), closes [TokenExchangeError#error](https://github.com/TokenExchangeError/issues/error)

## [2.0.2](https://github.com/ehncraft/oauth-spa-kit/compare/v2.0.1...v2.0.2) (2026-07-28)


### Bug Fixes

* **core:** mint a fresh client_assertion on the use_dpop_nonce retry ([cea29c5](https://github.com/ehncraft/oauth-spa-kit/commit/cea29c5fde915462e9abca155f2500fde68d654b))

## [2.0.1](https://github.com/ehncraft/oauth-spa-kit/compare/v2.0.0...v2.0.1) (2026-07-11)


### Bug Fixes

* make the playground Docker image distroless and HTTPS only ([938a005](https://github.com/ehncraft/oauth-spa-kit/commit/938a00532fef13ab181e49d6b53eb90b26df6643))

# [2.0.0](https://github.com/ehncraft/oauth-spa-kit/compare/v1.2.0...v2.0.0) (2026-07-11)


* fix(core)!: audience the client assertion to the issuer, not the endpoint URL ([82bc6b7](https://github.com/ehncraft/oauth-spa-kit/commit/82bc6b70c402cfb231c3d863076c9d08aa331687))


### Bug Fixes

* **core:** explicitly type client assertions as client-authentication+jwt ([badd87e](https://github.com/ehncraft/oauth-spa-kit/commit/badd87eed9febe87d5daf221170811838dbff23c))


### BREAKING CHANGES

* exchangeAuthorizationCode and exchangeRefreshToken
(@oauth-spa-kit/core) now require an explicit assertionAudience argument,
matching pushAuthorizationRequest's existing shape, instead of silently
defaulting to tokenEndpoint. Callers using @oauth-spa-kit/server's
handlers (including @oauth-spa-kit/nuxt) need no changes -- this is
handled internally. Callers using @oauth-spa-kit/core directly must pass
assertionAudience explicitly, and should pass their AS's issuer
identifier per rfc7523bis rather than the token endpoint URL.

# [1.2.0](https://github.com/ehncraft/oauth-spa-kit/compare/v1.1.0...v1.2.0) (2026-07-11)


### Features

* **nuxt:** derive redirectUri/postLogoutRedirectUri from the request when not configured ([9606aec](https://github.com/ehncraft/oauth-spa-kit/commit/9606aec9077531343cff5d1273bef9771bfaafd1))

# [1.1.0](https://github.com/ehncraft/oauth-spa-kit/compare/v1.0.2...v1.1.0) (2026-07-11)


### Features

* **server:** add OpenID AuthZEN Authorization API client ([20db484](https://github.com/ehncraft/oauth-spa-kit/commit/20db48498b8ae73900bdc181e85388b162f5c6eb))

## [1.0.2](https://github.com/ehncraft/oauth-spa-kit/compare/v1.0.1...v1.0.2) (2026-07-11)


### Bug Fixes

* repair broken ESM resolution, SSR crash, and private key config in published packages ([114df0c](https://github.com/ehncraft/oauth-spa-kit/commit/114df0cb66ebac79781a99a2fde82904fabd8865))

## [1.0.1](https://github.com/ehncraft/oauth-spa-kit/compare/v1.0.0...v1.0.1) (2026-07-10)


### Bug Fixes

* preserve package.json formatting in the version-bump script ([c8d7762](https://github.com/ehncraft/oauth-spa-kit/commit/c8d77628d6683982ef336645766ad70732710be9))

# 1.0.0 (2026-07-10)


### Features

* add npm publish workflow, real-IdP mode for nuxt playground ([bbe9868](https://github.com/ehncraft/oauth-spa-kit/commit/bbe9868a2dd06be312388b57a3c9c81c009dfd71))
* add nuxt package playground, closing the #imports typecheck gap ([f3dc298](https://github.com/ehncraft/oauth-spa-kit/commit/f3dc298eedd0cca3e63f5659295f0aacc71ef3c4)), closes [#imports](https://github.com/ehncraft/oauth-spa-kit/issues/imports) [#imports](https://github.com/ehncraft/oauth-spa-kit/issues/imports)
* automate versioning and npm publishing with semantic-release ([2f364aa](https://github.com/ehncraft/oauth-spa-kit/commit/2f364aae22d24d9b6ba5804bdde9a5417a417cfa))
* FAPI 2.0 / FIPS-compliant client auth, PAR, DPoP by default, id_token verification, tests ([55a42a1](https://github.com/ehncraft/oauth-spa-kit/commit/55a42a1443e3c4c7e727e49375c188d51efb3cda))
* initial sketch of framework-agnostic OAuth SPA kit ([852b5d4](https://github.com/ehncraft/oauth-spa-kit/commit/852b5d4c4721ffe5f816c2528ef0b3b6668dd5a8))
