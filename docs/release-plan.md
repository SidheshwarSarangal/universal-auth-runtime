# Release Plan

```mermaid
flowchart LR
  C[Contracts] --> L[Lifecycle]
  L --> B[Browser]
  B --> O[OAuth/OIDC]
  O --> A[Adapters]
  A --> H[Hardening]
  H --> X[Windows + Linux verification]
```

## Version-one gates

- [x] Versioned browser, OAuth, and API artifacts
- [x] Redacted summaries and safe errors
- [x] Browser capture/import/validation contracts
- [x] OAuth PKCE, state, refresh, revoke, and OIDC checks
- [x] Artifact, network, timeout, cache, and concurrency limits
- [x] Unit and local integration tests
- [ ] Real-provider sandbox tests supplied by adopters
- [ ] Packaged-host smoke test on Windows and Linux CI
- [ ] Independent threat-model and dependency review before production

Performance work must not weaken origin validation, OIDC verification, artifact filtering, cleanup, or fail-closed validity rules.

