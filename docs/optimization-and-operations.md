# Optimization and Operations

Security boundaries remain active in every optimized path.

## 1. Resource lifecycle

```mermaid
flowchart LR
    Request[Auth/check request] --> Validate[Validate before launch]
    Validate --> Lock[Acquire provider/account lock]
    Lock --> Lazy[Launch browser only if needed]
    Lazy --> Work[Authenticate or validate]
    Work --> Capture[Minimal filtered capture]
    Capture --> Close[Close page/context/browser]
    Close --> Unlock[Release lock]
```

| Resource | Rule |
| --- | --- |
| Browser | Lazy launch; no startup browser |
| Login context | Visible and isolated; close after capture |
| Validation context | Headless when safe; short lifetime |
| Persistent profile | Not supported in v1; reuse artifacts instead |
| Downloads/debug files | Disabled by default and cleaned when enabled |
| Network request | Timeout, abort signal, redirect limit, bounded response |

## 2. Concurrency model

```mermaid
flowchart TD
    Calls[Concurrent calls] --> Key[Key by provider + account]
    Key --> Same{Same session?}
    Same -->|Refresh| Single[Single-flight refresh]
    Same -->|Login| Queue[One interactive login; reject or queue duplicates]
    Same -->|Validation| Share[Share short-lived validation result]
    Same -->|Different accounts| Parallel[Bounded parallelism]
```

- One active login or mutation per provider/account.
- Refresh requests share one in-flight result.
- Validation may use a short cache but never beyond token or cookie expiry.
- Global browser and network concurrency are bounded.
- Locks release after success, error, timeout, cancellation, and crash recovery.

## 3. Data minimization

```mermaid
flowchart LR
    Raw[Controlled browser state] --> Domain[Approved-domain filter]
    Domain --> Category[Requested cookies/origins only]
    Category --> Limit[Count + field + total-size limits]
    Limit --> Artifact[Minimal artifact]
```

Session-storage capture is deferred in v1 because it is not part of normal browser storage-state export and requires origin-specific injection. If added later, it must be explicitly requested, domain-scoped, size-limited, and separately tested.

## 4. Retry policy

| Operation | Retry rule |
| --- | --- |
| Browser launch | Small bounded retry for transient launch failure |
| Login | Never resubmit credentials automatically |
| OAuth code exchange | Do not blindly retry a one-time code |
| Refresh | At most one controlled retry when provider semantics permit |
| Validation GET | Bounded exponential backoff with jitter for network/5xx/429 |
| 401/403 | No endless retry; classify expiry, revocation, or scope |

Respect provider rate limits and `Retry-After`. Cancellation stops retries immediately.

## 5. Performance measurements

```mermaid
flowchart LR
    Measure[Redacted timing marks] --> Baseline[Platform/provider baseline]
    Baseline --> Budget[Approved budgets]
    Budget --> CI[Regression checks]
```

Measure without secret values:

- configuration-validation duration;
- browser launch and page-ready time;
- interactive login duration as a separate user-controlled metric;
- capture, import, check, callback, and token-exchange duration;
- artifact byte size and filtered item counts;
- memory/process count before and after cleanup;
- lock wait, retry, and cancellation counts.

User interaction time is not package processing latency.

## 6. Required finite limits

Final values require baseline testing, but v1 must define finite defaults for:

- login, callback, navigation, validation, refresh, and shutdown timeouts;
- redirect count and approved origins;
- cookie, origin, item, field, nesting, and artifact bytes;
- local-storage value and total-origin bytes;
- browser/page count and concurrent operations;
- validation-cache TTL and clock skew;
- diagnostic file count, size, lifetime, and user consent.

No limit may be disabled with an unbounded production value.

## 7. Observability

```mermaid
flowchart LR
    Event[Security/lifecycle event] --> Redact[Structured redaction]
    Redact --> Bound[Size/rate bound]
    Bound --> Host[Host logger interface]
```

Allowed fields include provider ID, method, stable status/error code, duration, attempt count, artifact size, runtime version, and last safe phase. URLs are reduced to approved origin where possible. Logs never contain request bodies, headers, cookies, storage values, tokens, codes, client secrets, or passwords.

## 8. Dependency and release controls

- Pin runtime and browser-automation compatibility ranges.
- Audit dependencies and browser binaries.
- Verify downloaded browser artifacts through supported tooling.
- Run malicious-config and hostile-redirect tests.
- Test cleanup and lock recovery after forced process failure.
- Maintain Windows/Linux browser compatibility checks.
- Record provider behavior changes without silently weakening policy.
