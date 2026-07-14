# Lifecycle and Security

## 1. Validation is mandatory

```mermaid
stateDiagram-v2
    [*] --> Unverified
    Unverified --> Valid: validation succeeds
    Unverified --> Expired: expiry passed
    Unverified --> Unknown: cannot check safely
    Valid --> Refreshable: access expires
    Refreshable --> Valid: refresh + revalidation
    Refreshable --> NeedsLogin: refresh rejected
    Valid --> Revoked: provider rejects session
    Expired --> NeedsLogin: refresh unavailable
    Unknown --> Unverified: retry later
    NeedsLogin --> Valid: new authentication
    Revoked --> [*]
```

Supported validation results:

| Result | Meaning | Caller action |
| --- | --- | --- |
| Valid | Provider currently accepts the artifact | Continue |
| Expired | Known lifetime ended | Refresh or authenticate |
| Refreshable | Access expired but refresh is available | Refresh, then validate |
| Needs login | User must authenticate again | Start interactive flow |
| Revoked | Provider invalidated it | Remove and authenticate |
| Insufficient scope | Valid but lacks permission | Request consent safely |
| Manual action | OTP, CAPTCHA, passkey, or consent required | Ask user |
| Unknown | No trustworthy conclusion | Stop sensitive action |
| Network error | Provider could not be reached | Retry later |

## 2. Validation by artifact type

```mermaid
flowchart LR
    Artifact{Artifact type}
    Artifact --> Browser[Browser session]
    Artifact --> OAuth[OAuth/OIDC]
    Artifact --> API[API token]
    Browser --> BrowserCheck[Fresh isolated context + safe account page]
    OAuth --> OAuthCheck[Expiry + refresh/introspection/safe API]
    API --> ApiCheck[Expiry + safe status/profile API]
    BrowserCheck --> Status[Normalized status]
    OAuthCheck --> Status
    ApiCheck --> Status
```

Cookie expiry alone is not proof of validity. Browser sessions require a provider-aware, non-destructive check because server-side sessions may be revoked early.

## 3. Credential handling

```mermaid
flowchart TD
    Method{Login method}
    Method -->|Interactive browser| Page[User enters credentials on provider page]
    Method -->|Official API| Secret[Host supplies short-lived secret input]
    Method -->|OAuth/OIDC| Consent[Provider owns login and consent page]
    Page --> Session[Artifact]
    Secret --> Adapter[Provider adapter]
    Adapter --> Session
    Consent --> Session
    Secret -.never stored or logged.-> Discard[Release after operation]
```

Rules:

- Prefer OAuth or interactive login over direct password handling.
- Direct credentials are accepted only by an explicit provider adapter.
- Credentials remain in trusted backend memory for one operation.
- Passwords never appear in artifacts, logs, errors, callbacks, or UI state.
- CAPTCHA, OTP, passkeys, consent, and device approval are never bypassed.

## 4. Browser isolation

```mermaid
flowchart LR
    Existing[User's real browser profile] -.blocked.-> Manager
    Manager --> Fresh[Fresh isolated browser context]
    Artifact --> Fresh
    Fresh --> Provider[Approved provider origin]
    Fresh --> Capture[Capture controlled session state]
    Capture --> Host[Trusted host]
    Fresh --> Close[Clear and close]
```

The manager must not accept arbitrary Chrome, Firefox, or Edge profile paths. Reuse occurs by importing a host-supplied artifact into a new isolated context.

Browser defaults:

| Area | Default |
| --- | --- |
| Login | Visible browser; user performs authentication |
| Validation | Headless allowed when provider permits it |
| Context | Fresh and isolated per provider/account operation |
| Redirects | Exact approved origins; every hop checked |
| Downloads | Denied unless an adapter explicitly requires them |
| Permissions | Denied unless declared by the adapter and approved by host policy |
| Popups | Same policy and context; unexpected origins rejected |
| Debug artifacts | Screenshots, traces, video, and HAR disabled by default |
| Cleanup | Pages, contexts, temporary data, and listeners always closed |

## 5. OAuth security gate

```mermaid
flowchart TD
    Start[Create authorization request] --> State[Cryptographic state]
    State --> PKCE[PKCE verifier + challenge]
    PKCE --> Consent[Provider login/consent]
    Consent --> Callback[Exact callback validation]
    Callback --> Match{State matches?}
    Match -->|No| Reject[Reject]
    Match -->|Yes| Exchange[One-time code exchange]
    Exchange --> Scope{Required scopes present?}
    Scope -->|No| Reject
    Scope -->|Yes| Artifact[OAuth artifact]
```

Requirements:

- Authorization-code flow only
- PKCE and state required
- OIDC nonce and signed ID-token validation when identity claims are requested
- Issuer, audience, expiry, nonce, and redirect binding
- HTTPS provider endpoints
- Exact redirect validation
- Loopback callback allowed for desktop applications
- Minimum necessary scopes
- Bounded callback and network timeouts
- No token values in URLs, logs, or frontend responses

Provider metadata is pinned by an adapter or validated issuer discovery. The manager must defend against authorization-server mix-up, callback replay, refresh-token replay, and open redirects. Token refresh returns a replacement artifact; rotated refresh tokens replace old values atomically at the host boundary.

## 6. Endpoint and redirect safety

```mermaid
flowchart TD
    URL[Configured or redirected URL] --> Parse[Standards-based URL parsing]
    Parse --> Scheme{HTTPS or approved loopback?}
    Scheme -->|No| Reject[Reject]
    Scheme -->|Yes| Origin{Exact approved origin?}
    Origin -->|No| Reject
    Origin -->|Yes| Network{Permitted destination?}
    Network -->|Private/local not explicitly allowed| Reject
    Network -->|Allowed| Continue[Continue operation]
```

- Block credentials embedded in URLs.
- Block insecure TLS and never disable certificate verification.
- Treat DNS changes, proxy use, and private-network access as explicit policy decisions.
- Permit loopback only for the exact OAuth callback listener or declared development tests.
- Do not place access tokens or authorization results in normal application URLs.

## 7. Artifact safety

| Control | Rule |
| --- | --- |
| Schema | Strict versioned validation with a defined unknown-field policy |
| Size | Cookie count, origin count, field length, nesting, and total bytes bounded |
| Scope | Capture only approved domains and requested categories |
| Integrity | Host encryption must provide authenticated integrity, not encryption alone |
| Import | Treat artifacts as untrusted until schema and provider binding pass |
| Lifetime | Never validate beyond known expiry; use a short validation-cache TTL |
| Rotation | New refresh/session state replaces previous state; no silent merge |
| Deletion | Host deletes stored copies; manager clears controlled runtime copies |

JavaScript cannot guarantee perfect zeroization of secrets in memory. The design minimizes copies, lifetimes, serialization, diagnostics, and retained references instead of claiming secure memory erasure.

## 8. Logging and UI boundary

| Allowed | Forbidden |
| --- | --- |
| Provider and method | Passwords and secrets |
| Status and stable error code | Tokens and authorization codes |
| Expiry time and scope names | Cookie values and session IDs |
| Attempt duration | Local/origin storage contents |
| Redacted account label | Raw provider responses |

## 9. Safe failure rule

```mermaid
flowchart LR
    Failure --> Classify{Known reason?}
    Classify -->|Expired/revoked| Login[Needs login]
    Classify -->|Manual challenge| Manual[Manual action]
    Classify -->|Network| Retry[Retry later]
    Classify -->|Unknown| Stop[Fail closed]
```

Authentication uncertainty must pause protected actions. The manager must never guess that an artifact is valid.

## 10. Threat-to-control summary

| Threat | Primary control |
| --- | --- |
| Real browser profile theft | No arbitrary profile paths; isolated contexts only |
| Cookie/token leakage | Trusted-host return path, redaction, no debug capture by default |
| OAuth callback forgery | State, PKCE, nonce, exact redirect, one-time callback |
| OAuth mix-up | Pinned issuer and endpoint binding |
| SSRF/private-network access | Endpoint, origin, and network policy |
| Cross-account session mixing | Provider/account isolation and operation locks |
| Refresh race/replay | Single-flight refresh and atomic artifact replacement |
| Resource exhaustion | Time, size, concurrency, page, and browser limits |
| Session accepted after revocation | Provider-aware active validation |
| Malicious imported artifact | Strict schema, size, provider, origin, and version validation |
