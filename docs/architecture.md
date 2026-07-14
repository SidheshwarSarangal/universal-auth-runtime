# Architecture

## 1. System boundary

```mermaid
flowchart TB
    subgraph UI[Untrusted frontend]
        Screen[Connect / status UI]
    end

    subgraph Host[Trusted host application]
        Controller[Auth controller]
        SecretStore[Encrypted storage]
        Services[Portal / API / email services]
    end

    subgraph Manager[Uni Auth Runtime]
        Router[Method router]
        Browser[Browser login manager]
        OAuth[OAuth/OIDC manager]
        Direct[API login manager]
        Registry[Provider registry]
        Policy[Origin / redirect / network policy]
        Locks[Account operation locks]
        Lifecycle[Validate / refresh / revoke]
        Redaction[Safe summary and logging]
    end

    Screen -->|connect or check request| Controller
    Controller --> Router
    Router --> Browser
    Router --> OAuth
    Router --> Direct
    Registry --> Router
    Policy --> Browser
    Policy --> OAuth
    Locks --> Lifecycle
    Browser --> Lifecycle
    OAuth --> Lifecycle
    Direct --> Lifecycle
    Lifecycle -->|raw artifact| Controller
    Controller --> SecretStore
    Controller --> Services
    Controller -->|safe summary only| Screen
    Redaction --> Controller
```

## 2. Responsibility map

| Component | Owns | Must not own |
| --- | --- | --- |
| Manager core | Method selection, lifecycle, normalized results | Provider business logic or storage |
| Policy engine | Origin, redirect, endpoint, timeout, size, and capture rules | Provider credentials or application consent |
| Operation coordinator | Per-provider/account locks and cancellation | Durable job queues |
| Provider adapter | Provider URLs, success checks, validation and refresh rules | Global database or UI |
| Host application | Consent, secrets, encryption, persistence, orchestration | Authentication protocol internals |
| Frontend | User intent and safe status display | Raw tokens, cookies, passwords, or sessions |

## 3. Authentication methods

```mermaid
flowchart TD
    Start[Authentication request] --> Standard{Standard protocol available?}
    Standard -->|OAuth/OIDC| OAuth[Authorization code + PKCE]
    Standard -->|Official API| API[Provider API adapter]
    Standard -->|No| Browser[Controlled interactive browser]
    Browser --> Manual[User handles credentials and challenges]
    OAuth --> Result[Auth Artifact]
    API --> Result
    Manual --> Result
```

Priority order:

1. Official OAuth/OIDC
2. Official authentication API
3. Interactive browser session
4. Provider-specific adapter

## 4. Provider-adapter model

The core remains provider-neutral. An adapter supplies only provider-specific knowledge.

```mermaid
classDiagram
    class AuthManager {
      authenticate()
      validate()
      refresh()
      import()
      export()
      revoke()
      summarize()
    }
    class ProviderAdapter {
      providerId
      supportedMethods
      startLogin()
      detectSuccess()
      validateArtifact()
      refreshArtifact()
      revokeArtifact()
    }
    AuthManager --> ProviderAdapter
```

Generic adapters cover standard OAuth, API-token, and browser flows. Named adapters are added only when a provider requires special behavior.

## 5. Artifact model

```mermaid
classDiagram
    class AuthArtifact {
      artifactVersion
      kind
      provider
      accountId
      createdAt
      expiresAt
      lastValidatedAt
      status
      warnings
    }
    class BrowserSession {
      cookies
      originStorage
      browserMetadata
    }
    class OAuthSession {
      accessToken
      refreshToken
      scopes
      tokenType
    }
    class ApiTokenSession {
      token
      permissions
    }
    class CustomSession {
      providerData
    }
    AuthArtifact <|-- BrowserSession
    AuthArtifact <|-- OAuthSession
    AuthArtifact <|-- ApiTokenSession
    AuthArtifact <|-- CustomSession
```

All raw artifacts are sensitive. A separate redacted summary contains only safe status, provider, account label, expiry, scopes, and high-level warnings.

## 6. Public capability model

| Operation | Outcome |
| --- | --- |
| Authenticate | Creates a new artifact using an approved method |
| Validate | Determines current usability without destructive action |
| Refresh | Replaces expired short-lived credentials when supported |
| Import | Creates an isolated working context from an artifact |
| Export | Captures updated state from a controlled context |
| Revoke | Requests provider-side invalidation when supported |
| Clear | Removes state from a handler-controlled context |
| Summarize | Produces frontend-safe metadata |

## 7. Extension rule

A new capability belongs in the core only when it is reusable across providers. Provider-specific selectors, URLs, response formats, and account rules stay in adapters.

## 8. Data flow constraints

```mermaid
flowchart LR
    Config[Validated provider config] --> Policy{Policy gate}
    Policy -->|approved origins/endpoints| Runtime[Browser or OAuth runtime]
    Policy -->|unsafe redirect/private target| Reject[Fail closed]
    Runtime --> Filter[Domain + category + size filter]
    Filter --> Artifact[Versioned artifact]
    Artifact --> Trusted[Trusted host only]
    Artifact -.never.-> UI[Frontend]
```

Every redirect is revalidated. OAuth endpoints come from a registered adapter or pinned issuer configuration; they are not accepted as arbitrary untrusted URLs.
