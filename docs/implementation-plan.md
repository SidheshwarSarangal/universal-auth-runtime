# Implementation Plan

No implementation starts until this plan and the accepted decisions are approved.

## Delivery sequence

```mermaid
flowchart LR
    A[Contracts and threat model] --> B[Artifact lifecycle core]
    B --> C[Interactive browser flow]
    C --> D[Validation and import/export]
    D --> E[OAuth/OIDC]
    E --> F[Provider adapters]
    F --> G[Hardening and optimization]
    G --> H[Cross-platform release checks]
```

## Phase 1 — Core contracts

Deliver:

- Versioned artifact envelope
- Normalized statuses and safe errors
- Provider registry and method selection
- Redacted summaries and logging rules
- Cancellation, timeout, and size limits
- Endpoint, origin, redirect, and private-network policy
- Per-provider/account locking and single-flight operations
- Threat model and responsibility matrix

Gate: no raw secret can cross the frontend-safe boundary, and unsafe endpoints fail before browser or network activity.

## Phase 2 — Interactive browser sessions

Deliver:

- Visible, isolated Playwright browser context
- Chromium-first driver abstraction
- Manual login and challenge handling
- URL, selector, and provider checks
- Controlled session-state capture
- Guaranteed cleanup and cancellation
- Download, permission, popup, redirect, and debug-capture policy
- Domain, category, count, field, and byte filtering

Gate: the package cannot open an existing user browser profile.

## Phase 3 — Session lifecycle

Deliver:

- Artifact import/export
- Provider-aware validation
- Expired, revoked, unknown, and manual-action separation
- Safe session clearing
- Browser-context handoff for trusted automation
- Short validation cache bounded by known expiry
- Login, validation, and refresh concurrency coordination

Gate: unknown validity always fails closed.

## Phase 4 — OAuth/OIDC

Deliver:

- Authorization URL builder
- State and PKCE
- Desktop loopback callback
- Token exchange and expiry calculation
- Scope validation
- Refresh and revoke hooks
- Issuer and endpoint binding
- OIDC signature, audience, expiry, and nonce validation
- Refresh-token rotation and atomic replacement contract

Gate: state, issuer, audience, nonce, scope, endpoint, redirect, and token-response failures are rejected.

## Phase 5 — Provider ecosystem

Deliver:

- Generic browser, OAuth, and API-token adapters
- Google OAuth example
- Adapter authoring guide
- Compatibility/version rules
- Provider contract tests

Gate: provider behavior stays outside the core lifecycle engine.

## Phase 6 — Hardening and optimization

Deliver:

- Lazy browser launch and short-lived contexts
- Finite time, redirect, artifact, and concurrency limits
- Single-flight refresh and provider/account locks
- Bounded retry and rate-limit handling
- Redacted performance marks and resource-leak checks
- Dependency, browser-binary, and hostile-config verification

Gate: optimization budgets pass without weakening any security control.

## Test model

```mermaid
flowchart TB
    Unit[Unit: validation, redaction, PKCE, status mapping]
    Contract[Contract: provider adapters and artifact versions]
    Integration[Integration: local OAuth and controlled test website]
    Browser[Browser: capture, import, expiry, manual challenge]
    Platform[Windows/Linux packaged-host smoke tests]
    Unit --> Contract --> Integration --> Browser --> Platform
```

Critical negative tests:

- Real-browser profile path rejected
- Password/token/cookie never logged
- OAuth state mismatch rejected
- OAuth issuer, audience, redirect, and nonce mismatch rejected
- Expired and revoked sessions distinguished
- Network failure not reported as expiry
- Missing scopes rejected
- CAPTCHA/OTP never bypassed
- Oversized or malformed artifacts rejected
- Cancellation always closes controlled contexts
- Unsafe redirects, embedded URL credentials, and private-network targets rejected
- Concurrent refresh calls produce one rotated result
- Forced failure does not leave operation locks permanently held

## Version-one acceptance gate

- [ ] Authenticate through a visible isolated browser.
- [ ] Capture and return browser session state.
- [ ] Import and validate a returned browser session.
- [ ] Detect expired, revoked, unknown, and manual-action states.
- [ ] Complete OAuth authorization-code flow with PKCE and state.
- [ ] Refresh OAuth access when supported.
- [ ] Return frontend-safe summaries without raw secrets.
- [ ] Require no database or application framework.
- [ ] Pass Windows and Linux smoke tests.
- [ ] Document host storage and encryption responsibility.
- [ ] Enforce finite time, redirect, capture, artifact, and concurrency limits.
- [ ] Pass endpoint, redirect, SSRF, OAuth mix-up, and replay negative tests.
- [ ] Pass cleanup and lock-recovery tests after cancellation and forced failure.
