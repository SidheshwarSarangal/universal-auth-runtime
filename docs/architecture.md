# Architecture

```mermaid
flowchart TB
  subgraph Host[Host application owns]
    Policy[Authorization policy]
    Store[Encryption + persistence]
    UI[Frontend]
  end
  subgraph Runtime[Uni Auth Runtime]
    Registry[Provider registry]
    Lifecycle[Lifecycle coordinator]
    Guard[URL, size, timeout guards]
    Browser[Browser manager]
    OAuth[OAuth / OIDC manager]
    API[API adapters]
  end
  Policy --> Lifecycle
  Lifecycle --> Registry
  Lifecycle --> Guard
  Registry --> Browser
  Registry --> OAuth
  Registry --> API
  Lifecycle --> Store
  Lifecycle -. summary only .-> UI
```

## Artifact lifecycle

```mermaid
stateDiagram-v2
  [*] --> Connected: authenticate
  Connected --> Valid: validate
  Connected --> Refreshable: expired + refresh credential
  Connected --> Unknown: no authoritative check
  Connected --> Revoked: provider rejects
  Refreshable --> Connected: refresh + atomic replacement
  Valid --> Revoked: revoke / clear
  Unknown --> Reauthenticate: fail closed
  Revoked --> Reauthenticate
```

Each artifact is JSON-serializable, versioned, bounded in size, provider-bound, and marked sensitive. Browser state contains allowlisted cookies/origin storage; OAuth and API artifacts contain normalized token metadata.

Concurrent login for one provider/account is rejected. Concurrent refresh calls join one operation so a rotated refresh token is not used twice.

