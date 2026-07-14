# Provider Guide

```mermaid
flowchart TD
  Q{Official OAuth/OIDC?}
  Q -->|yes| O[Use oauth config]
  Q -->|no| A{Official credential API?}
  A -->|yes| P[Implement api adapter]
  A -->|no| B[Use controlled browser]
```

## Contract checklist

- Use a stable lowercase provider ID.
- Allowlist every legitimate top-level origin; do not use wildcards.
- Define an authenticated-state check and a separate validation page where possible.
- Return exact expiry, scopes/permissions, account ID, and rotated refresh credentials.
- Honor `AbortSignal` in API adapters.
- Return `network_error`, `revoked`, `expired`, and `insufficient_scope` distinctly.
- Never log request bodies, tokens, cookies, authorization codes, or credentials.

## Validation decision

```mermaid
flowchart TD
  E{Known expiry passed?} -->|yes + refresh token| R[refreshable]
  E -->|yes, no refresh token| X[expired]
  E -->|no| C{Authoritative check configured?}
  C -->|yes, accepted| V[valid]
  C -->|yes, rejected| Z[revoked / needs_login]
  C -->|network failed| N[network_error]
  C -->|no| U[unknown or local-expiry valid]
```

Provider adapters are trusted backend code. Test them against a sandbox account and include negative cases for redirects, missing scopes, rotation, revocation, malformed responses, cancellation, and timeouts.

