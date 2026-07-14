# Design Decisions

## Decision overview

```mermaid
flowchart TB
    General[Provider-neutral core] --> Adapters[Provider adapters]
    General --> Lifecycle[Authenticate → validate → refresh → revoke]
    General --> Artifacts[Versioned artifact families]
    General --> Boundary[Trusted backend boundary]
    Adapters --> Browser[Isolated browser]
    Adapters --> OAuth[OAuth/OIDC]
    Adapters --> API[Official API]
```

| ID | Accepted decision | Reason |
| --- | --- | --- |
| D-01 | Name: Uni Auth Runtime | Covers the full lifecycle without implying permanent session storage |
| D-02 | Backend-only package | Raw artifacts must not reach untrusted UI |
| D-03 | Provider-neutral core plus adapters | Authentication behavior is not universal across providers |
| D-04 | OAuth/API preferred over browser capture | Official protocols are more stable and auditable |
| D-05 | Isolated ephemeral browser contexts by default | Prevents access to real browser profiles and cookie mixing |
| D-06 | Host owns encryption and persistence | Keeps the manager reusable and database-independent |
| D-07 | Validation is a primary operation | Captured does not mean currently valid |
| D-08 | Unknown never means valid | Protected actions must fail closed |
| D-09 | PKCE and state are mandatory for OAuth | Protects code flow and callback integrity |
| D-10 | Manual challenges are user-completed | No CAPTCHA, OTP, passkey, or consent bypass |
| D-11 | Raw credentials only through explicit adapters | Prevents a generic password automation mechanism |
| D-12 | Artifacts are versioned discriminated families | Supports browser, OAuth, API, and future methods safely |
| D-13 | No arbitrary `userDataDir` in v1 | Reuses artifacts without risking real-profile access |
| D-14 | Endpoint and network policy is mandatory | Reduces unsafe redirects, SSRF, and private-network access |
| D-15 | OIDC claims require issuer/signature/audience/nonce checks | Decoding an ID token is not validation |
| D-16 | Refresh is single-flight per provider/account | Prevents rotation races and replay |
| D-17 | Capture and artifacts have finite limits | Prevents memory, disk, and IPC exhaustion |
| D-18 | Debug capture is opt-in and consented | Screenshots, traces, HAR, and video may contain secrets |
| D-19 | Browser contexts close by default | Artifact reuse is safer and lighter than hidden authenticated browsers |

## Initial implementation scope

- Chromium interactive browser sessions
- Browser artifact capture, import, validation, and clearing
- Generic OAuth authorization-code flow
- Refresh and revoke extension points
- Safe summaries and redacted diagnostics
- Windows and Linux support
- Lazy browser launch, bounded concurrency, timeouts, cleanup, and size controls

## Deferred

- Firefox and WebKit release guarantees
- Device authorization flow
- Passkey creation or storage
- SAML automation
- Mobile authentication
- Built-in password vault
- Persistent browser profiles
- Database or encryption implementation
- Provider-specific adapters without a confirmed use case

Deferred capabilities can be added only through the same trusted boundary and artifact lifecycle.
