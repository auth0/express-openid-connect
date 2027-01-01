---
name: mfa
description: Use when adding step-up MFA to an Express app built with express-openid-connect — gating sensitive routes and verifying the returned session.
metadata:
  library_version: 3.4.1
---

# express-openid-connect — MFA

**Minimum version:** 2.2.0 (`afterCallback`).

Redirect-only: this SDK has no MFA API client, so step-up goes through Universal Login via `res.oidc.login()`.

## Step-up gate

```js
const { requiresAuth } = require('express-openid-connect');

const MFA_ACR = 'http://schemas.openid.net/pape/policies/2007/06/multi-factor';

function requiresMfa(req, res, next) {
  const amr = req.oidc.idTokenClaims?.amr;
  if (Array.isArray(amr) && amr.includes('mfa')) return next();
  return res.oidc.login({
    authorizationParams: { acr_values: MFA_ACR, max_age: 0 },
    returnTo: req.originalUrl.replace(/^\/+/, '/'), // as the SDK's default does
  });
}

app.post('/transfer', requiresAuth(), requiresMfa, (req, res) => {
  // reached only after MFA; re-check req.oidc.idTokenClaims.amr before moving funds
});
```

## Verify the returned session

Also add an `afterCallback` that throws when a step-up callback's ID token lacks MFA evidence, so that session is never saved. Mark step-up logins in `getLoginState` (it comes back as `afterCallback`'s `decodedState`, from the signed transaction cookie); don't test the returned `acr`, which reflects what Auth0 performed, not what you requested. Decode the already-verified `session.id_token` (the `session` argument has no `claims` property) rather than reading `req.oidc.idTokenClaims`: `req.oidc` inside `afterCallback` is the previous session on 2.x, and on 3.x it still is when the user is already signed in, which is the step-up case.

```js
const config = {
  // a custom getLoginState replaces the default, so keep returnTo
  getLoginState: (req, options) => ({
    returnTo: options.returnTo || req.originalUrl,
    stepUp: options.authorizationParams.acr_values === MFA_ACR,
  }),
  // afterCallback fires on every callback; only enforce for step-up transactions
  afterCallback: (req, res, session, state) => {
    if (state.stepUp) {
      const { amr } = JSON.parse(
        Buffer.from(session.id_token.split('.')[1], 'base64url').toString(),
      );
      if (!Array.isArray(amr) || !amr.includes('mfa')) {
        const err = new Error('MFA not completed');
        err.status = 401; // without a status the error surfaces as a 500
        throw err;
      }
    }
    return session;
  },
};
```

## Gotchas

- `login()` returns `Promise<void>` and issues the redirect itself; don't also call `res.redirect`.
- After the callback the SDK redirects the browser to `returnTo` with a GET, so a POST body cannot be replayed. Store the pending action server-side before calling `res.oidc.login()` and read it back on the GET resume.
- Read `amr` from `req.oidc.idTokenClaims`, not `req.oidc.user`; a custom `identityClaimFilter` can drop it from `user`.
- Throwing from `afterCallback` aborts the callback and the session is not saved, which prevents a bypass where the user finishes login without MFA. Set `err.status` (e.g. 401) or the error surfaces as a 500.
- `req.oidc.accessToken.refresh()` replaces the session's ID token with one Auth0 issues without `amr`, so the `amr` gate would step the user up again. If the app refreshes tokens, have `afterCallback` return `{ ...session, mfa: Array.isArray(amr) && amr.includes('mfa') }` (with `amr` decoded from `session.id_token`) and gate on `req.appSession.mfa` as well. Set it on every callback: a same-user login merges into the existing session, so an omitted flag would stay `true`. Refresh keeps extra session properties.
- The SDK verifies `auth_time` only for a non-zero `max_age`; with `max_age: 0` it sends the parameter but never checks `auth_time`, so check it in `afterCallback` if you need proof of a fresh login.
- Frontend checks are UX only; the server-side gate is the enforcement.

Tenant MFA setup, the step-up protocol values (`acr_values`, `max_age=0`), `amr` claim values, and MFA error codes are SDK-independent and not covered here.
