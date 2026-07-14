# Quick Start

## Application flow

```mermaid
sequenceDiagram
  participant UI
  participant Backend
  participant Runtime
  participant Provider
  UI->>Backend: Start login
  Backend->>Runtime: authenticate(request)
  Runtime->>Provider: Controlled login / protocol exchange
  Provider-->>Runtime: Session or token
  Runtime-->>Backend: Artifact + redacted summary
  Backend->>Backend: Encrypt artifact at rest
  Backend-->>UI: Summary only
```

## Browser provider

```ts
auth.registerProvider({
  id: "example-web",
  browser: {
    loginUrl: "https://accounts.example.com/login",
    allowedOrigins: ["https://accounts.example.com", "https://app.example.com"],
    successCheck: { type: "url_includes", value: "/dashboard" },
    validation: {
      url: "https://app.example.com/account",
      successCheck: { type: "selector", selector: "[data-authenticated-user]" }
    },
    manualActionChecks: [
      { selector: "iframe[title*=captcha]", reason: "captcha" },
      { selector: "input[autocomplete=one-time-code]", reason: "otp" }
    ]
  }
});

const result = await auth.authenticate({ method: "browser", providerId: "example-web" });
```

The user completes credentials and challenges in the visible controlled browser. To run trusted browser automation later:

```ts
const session = await auth.importBrowserSession(browserArtifact);
try {
  await session.page.goto("https://app.example.com/dashboard");
} finally {
  await session.close();
}
```

## API adapter

```ts
auth.registerProvider({
  id: "example-api",
  api: {
    async authenticate(credentials, { signal }) {
      // Exchange credentials only with the provider's official endpoint.
      return { accessToken: "provider-response", permissions: ["read"] };
    }
  }
});

await auth.authenticate({
  method: "api",
  providerId: "example-api",
  getCredentials: () => secretManager.read("example-api")
});
```

The callback supplies credentials only when needed. The runtime neither stores nor logs them.

