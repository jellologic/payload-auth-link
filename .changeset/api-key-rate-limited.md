---
'@payload-auth-link/core': minor
'@payload-auth-link/plugin': minor
'@payload-auth-link/provider-better-auth': minor
---

`verifyApiKey` no longer hides a rate-limited key behind `null` (issue #180). `@better-auth/api-key` answers a key that is over its rate-limit window with `{ valid: false, error: { code: 'RATE_LIMITED', details: { tryAgainIn } } }`, and the provider narrowed that to `null`, the same result as an unknown, disabled or expired key, so apps bridging `x-api-key` to a session answered 401 "invalid key" to a client that only needed to wait. The provider now refuses with the new `ApiKeyRateLimitedError` (core; a `ProviderError` subclass, `code: 'API_KEY_RATE_LIMITED'`, `retryAfterMs: number | null`), and `authLinkServer(payload).verifyApiKey` throws it unwrapped so hosts can answer 429 with `Retry-After`. **Behavior change:** an over-limit key used to resolve `null` and now throws; catch `ApiKeyRateLimitedError` where you call `verifyApiKey`. Unknown, disabled and expired keys still resolve `null`.
