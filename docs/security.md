# Security Model

```mermaid
flowchart LR
  Cred[Credentials] -->|ephemeral callback / visible page| R[Runtime]
  R -->|HTTPS + allowlisted origin| P[Provider]
  P -->|sensitive artifact| R
  R -->|raw artifact| B[Trusted backend]
  R -->|redacted summary| F[Frontend / logs]
  B --> E[Encrypted storage]
```

## Enforced controls

| Risk | Control |
| --- | --- |
| OAuth interception/replay | PKCE, high-entropy state, loopback callback |
| OIDC substitution | Pinned issuer/JWKS, signature, audience, nonce checks |
| SSRF/open redirect | HTTPS, exact origin policy, DNS/private-network rejection |
| Secret leakage | Sanitized errors/logging and separate summaries |
| Unbounded state | Artifact, cookie, origin, field, response, and time limits |
| Token rotation race | Provider/account lock and single-flight refresh |
| Stale sessions | Explicit validation; `unknown` fails closed |
| Browser contamination | New isolated context; no persistent profile path API |

## Host requirements

```mermaid
flowchart LR
  Receive[Receive artifact] --> Encrypt[Encrypt with managed key]
  Encrypt --> Access[Restrict service access]
  Access --> Validate[Validate before sensitive use]
  Validate --> Rotate[Atomically replace on refresh]
  Rotate --> Revoke[Revoke + delete on logout]
```

- Never put artifacts in URLs, analytics, crash reports, frontend storage, or ordinary logs.
- Keep client secrets in a secret manager and supply them through callbacks.
- Apply least-privilege scopes and provider-specific rate limits.
- Treat browser sessions as powerful as passwords.
- Review provider terms before automating browser flows.

Manual CAPTCHA, OTP, consent, passkey, and device approval are reported to the host or left for the user. They are never bypassed.

