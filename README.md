# Uni Auth Runtime

A provider-neutral TypeScript runtime that performs login and returns a reusable, versioned authentication artifact. It supports controlled browser sessions, OAuth/OIDC, and provider-defined API credentials on Windows and Linux.

```mermaid
flowchart LR
  App[Backend app] --> UAR[Uni Auth Runtime]
  UAR --> B[Controlled browser]
  UAR --> O[OAuth / OIDC]
  UAR --> A[API adapter]
  B --> X[Versioned artifact]
  O --> X
  A --> X
  X --> V[Validate / refresh / revoke]
  X --> App
```

> Artifacts contain secrets. Keep them in a trusted backend and encrypt them at rest. Never send a raw artifact to frontend code; use `summary` instead.

## Install

```bash
npm install uni-auth-runtime playwright
npx playwright install chromium
```

Requires Node.js 22 or newer. Chromium is the version-one browser target; the driver contract permits later engines.

## Use it

```ts
import { UniAuthRuntime } from "uni-auth-runtime";

const auth = new UniAuthRuntime().registerProvider({
  id: "example",
  oauth: {
    authorizationUrl: "https://identity.example.com/authorize",
    tokenUrl: "https://identity.example.com/token",
    revocationUrl: "https://identity.example.com/revoke",
    defaultScopes: ["profile"]
  }
});

const result = await auth.authenticate({
  method: "oauth",
  providerId: "example",
  clientId: process.env.EXAMPLE_CLIENT_ID!,
  redirectUri: "http://127.0.0.1:0/callback"
});

if (result.status === "connected") {
  await encryptedStore.save(result.artifact); // host-owned storage
  console.log(result.summary);                // safe for UI/logging
}
```

Before using a saved artifact:

```ts
const state = await auth.validate(savedArtifact);

if (state.status === "valid") use(savedArtifact);
else if (state.status === "refreshable") {
  const replacement = await auth.refresh(savedArtifact);
  await encryptedStore.replaceAtomically(savedArtifact.artifactId, replacement);
} else {
  requestLoginAgain();
}
```

`unknown` never means valid. The host application decides whether to retry, reauthenticate, or stop.

## Three provider shapes

| Method | Best for | Runtime returns |
| --- | --- | --- |
| `browser` | Sites without an official token flow | Filtered cookies and origin storage |
| `oauth` | OAuth 2.0 / OIDC providers | Access/refresh tokens, scopes, expiry |
| `api` | Provider-specific credential exchange | Normalized API-token artifact |

See [Quick Start](docs/quick-start.md), [Architecture](docs/architecture.md), [Security](docs/security.md), and [Provider Guide](docs/provider-guide.md).

## Explicit boundaries

Uni Auth Runtime does not read personal browser profiles, retain passwords, bypass CAPTCHA/OTP/passkeys, provide a database, or expose artifacts to frontend UI. The host owns encrypted persistence, authorization policy, and product workflow.

## Project status

Version `0.1.0` implements the core lifecycle and provider contracts. Validate against your providers and threat model before production deployment.

MIT licensed.

