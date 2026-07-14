# Uni Auth Runtime

A generalized backend component for authenticating users, returning the resulting session or token artifact, and managing that artifact through validation, refresh, import, and revocation.

> Status: documentation and architecture only. No implementation code is included.

## Core idea

```mermaid
flowchart LR
    App[Host application] --> Request[Authentication request]
    Request --> Manager[Uni Auth Runtime]
    Manager --> Method{Supported method}
    Method --> Browser[Interactive browser login]
    Method --> OAuth[OAuth / OIDC]
    Method --> API[Official API login]
    Method --> Adapter[Provider adapter]
    Browser --> Artifact[Standard Auth Artifact]
    OAuth --> Artifact
    API --> Artifact
    Adapter --> Artifact
    Artifact --> App
```

The host application decides how artifacts are encrypted, stored, and supplied to other services. The manager does not contain a database.

## Authentication lifecycle

```mermaid
flowchart LR
    Authenticate --> Validate
    Validate -->|valid| Use[Use session]
    Validate -->|refreshable| Refresh --> Validate
    Validate -->|expired / revoked| Reauthenticate[Authenticate again]
    Use --> Validate
    Use --> Revoke[Revoke or clear]
```

Validation is mandatory before sensitive use. An unknown result is never treated as valid.

## Supported artifact families

| Artifact | Typical contents | Validation approach |
| --- | --- | --- |
| Browser session | Cookies, origin storage, session metadata | Isolated browser check against a safe provider page |
| OAuth/OIDC | Access token, refresh token, expiry, scopes | Expiry, refresh, introspection, or safe API request |
| API token | Token, expiry, permissions | Provider status/profile endpoint |
| Custom provider | Provider-defined protected state | Provider adapter |

## Hard boundaries

The manager will:

- authenticate through handler-created browser contexts or official protocols;
- support manual password, OTP, CAPTCHA, passkey, and consent interaction;
- validate, refresh, import, summarize, revoke, and clear artifacts;
- return raw artifacts only to trusted backend callers.

The manager will not:

- read existing Chrome, Firefox, or Edge profiles;
- store passwords, tokens, cookies, or sessions permanently;
- bypass CAPTCHA, OTP, passkeys, consent, or anti-bot controls;
- expose raw artifacts to frontend UI;
- decide database, encryption, or product workflow policy.

## Documentation

| Document | Purpose |
| --- | --- |
| [Architecture](docs/architecture.md) | Components, methods, artifacts, and provider model |
| [Lifecycle and Security](docs/lifecycle-and-security.md) | Validation, refresh, credentials, trust boundaries, and failure rules |
| [Optimization and Operations](docs/optimization-and-operations.md) | Resource limits, concurrency, performance, cleanup, and observability |
| [Implementation Plan](docs/implementation-plan.md) | Phased work, tests, and acceptance gates |
| [Design Decisions](docs/design-decisions.md) | Accepted choices and deferred scope |

## One-line definition

> Uni Auth Runtime executes supported login flows and manages the resulting authentication artifact without owning credentials, persistent storage, or application business logic.
# universal-auth-runtime
