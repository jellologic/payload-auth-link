# Upgrading

Versioning rides [changesets](https://github.com/changesets/changesets):
every user-facing change ships a changeset, the release workflow
opens Version Packages PRs, and each package CHANGELOG records what
moved. This page covers the moves that need human attention —
especially database moves, where an unattended upgrade has historically
meant an unbootable app (see the per-adapter steps under each version
heading before you bump).

## Pre-1.0 policy

Minor versions may break: the wire contract (`SessionUser`, endpoint
paths, cookie semantics) is the stability anchor and changes only
with a migration note here; option shapes and internal ports may
evolve. Read the package CHANGELOGs on every bump.

The post-1.0 contract (what is public, semver per surface,
deprecation and security-fix policy) is in
[stability.md](stability.md); it takes effect at 1.0.

## Supported bands and the version assertion

The validated bands live in [compatibility.md](compatibility.md) and
equal the CI compat matrix ({floor, latest} per upstream). At wiring
time every package asserts the upstream versions it drives:

- the plugin checks `payload` (`supportedPayloadBand`),
- `provider-better-auth` checks `better-auth` (`supportedBetterAuthBand`),
- `provider-authjs` checks `@auth/core` (`supportedAuthJsBand`).

An out-of-band version throws `UnsupportedVersionError` (found vs
supported + a pointer here) **before any collection write** — an
unsupported upstream fails at startup with a typed, actionable error,
never as a raw SQL error or a missing-adapter `TypeError`
mid-request. When it fires: pin the upstream back inside the band
and wait for (or cut) a compat patch that widens the band after the
matrix proves the new version. Prerelease builds only ever match via
an explicit `exact` entry — canaries never float in through a range.

## provider-better-auth 0.15.1 (`AND`/`OR` connectors group like Better Auth's own adapters)

The Payload database adapter folded a `where` list left to right
(`[a, OR b]` was `a OR b`). Better Auth's own adapters group it
instead: every `AND` clause must hold, plus at least one `OR` clause
(`[a, OR b]` is `a AND b`; `[a, OR b, OR c]` is `a AND (b OR c)`).
The adapter now groups the same way, so a query reads the same rows
on Payload as on Better Auth's SQL and MongoDB adapters.

Better Auth core sends no `OR` connector, so sign-in, sessions and
the bundled plugins are unaffected. If your own code or a third-party
Better Auth plugin calls the adapter with `connector: 'OR'`, it may
now get fewer rows than before: the rows Better Auth always meant.
A case-insensitive `eq` is now refused only inside an `OR` group of
two or more clauses; in the `AND` group, or as a lone `OR` clause, it
translates. No schema change, no migration.

## plugin 0.20.0 / provider-better-auth 0.15.0 / core 0.14.0 (issue #180: a rate-limited API key is not an invalid one)

- `authLinkServer(payload).verifyApiKey(key)` now **throws
  `ApiKeyRateLimitedError`** (from `@payload-auth-link/core`) when the
  provider refuses the key for being over its rate-limit window. It
  used to resolve `null`, exactly like an unknown key, so a key→session
  bridge answered 401 and clients treated a throttled key as revoked.
- The error carries `retryAfterMs` (the provider's wait, or `null`).
  Map it to `429` with `Retry-After: ceil(retryAfterMs / 1000)`:

  ```ts
  try {
    verified = await authLinkServer(payload).verifyApiKey(key)
  } catch (error) {
    if (error instanceof ApiKeyRateLimitedError) {
      return tooManyRequests(error.retryAfterMs)
    }
    throw error
  }
  ```

- Unknown, disabled, expired and deleted keys, and refused owners,
  still resolve `null`. No schema change.

## plugin 0.17.1 (round 11: admin logout ends the provider session)

**Upgrade impact:** none — no schema change. A behavior fix
(GHSA-gw3c-8g59-q72j): with `admin: { loginView: 'provider' }` and
`disableLocalStrategy: true`, Payload's admin **Log out** (and any
`POST /api/<users>/logout`) ended only Payload's own token — the
provider's session cookie (`bl.session_token`, its `__Secure-` variant,
session-data and multi-session cookies) stayed live, so the next request
to /admin or REST was still authenticated as the same user.

The users collection now carries an `afterLogout` hook (installed on
both assembly paths — a collection the plugin creates and a host
collection it adopts) that, on a logout whose request still presents a
provider session:

- revokes the presented session through the provider port — reusing the
  session the plugin already verified for the request, so no second
  provider walk; a presented-but-unverifiable credential (expired
  cookie, mixed local + provider login) gets a best-effort sweep of
  whatever is still live, like `DELETE /auth-link/session`; and
- expires every registered provider's session, logout, legacy, and
  per-request multi-session cookies on the response, with each
  provider's clearing attributes (`sessionCookieClearOptions`) intact —
  same cookie set the plugin's own logout endpoint expires.

A Payload-local-only logout presents no provider credential and is
untouched. Revocation is best-effort and fail-safe: a provider error is
logged and never breaks the logout response (Payload has already ended
its own session). Cookies of a provider REMOVED from the registry keep
the standing rule: they are not cleared — keep removed providers
registered through a transition, or clear them out-of-band.

## plugin 0.18.0 / provider-better-auth 0.14.0 / migrate 0.14.0 (round 11: the re-validation batch — bans enforced, logout ends the provider session, role bridging, scoped writes)

**Upgrade impact:** no database schema change for plugin or
provider-better-auth (the role bridging and logout hook are code
only); migrate gains one doctor warning and one prelink behavior,
both additive. Defaults are unchanged except where a security
advisory required enforcement (below).

1. **Better Auth bans and suspension are enforced at the engine
   boundary (GHSA-62xf-qq8f-x6w9, GHSA-xxff-hh6q-c99p).** An ACTIVE
   admin ban (`banned`, with `banExpires` absent or in the future) or
   a CAP-7 suspension now refuses — at Better Auth's own endpoints
   (`get-session` 403, fresh sign-in 403, `api-key/create` refused)
   and through the provider port (session resolution, server-side
   mints, API-key verification). Before this, both states were
   enforced only where payload-auth-link resolves a session: banned
   users kept live sessions and working API keys, and suspended users
   could sign in fresh and act through every Better Auth endpoint.
   The check reads the user row FRESH per request — a ban or
   suspension applies to the next request without any revocation
   step. `suspendedUntilField` (engine input) names the field for
   renamed hosts. The users collection's hook array also gains the
   `afterLogout` provider-session hook (the whole schema-adjacent
   diff this round; see `snapshots/schema/plugin-users.json`).
2. **Admin Log out ends the provider session (GHSA-gw3c-8g59-q72j).**
   With `loginView: 'provider'`, the admin panel's Log out now
   revokes the presented provider session server-side and expires the
   provider's session/logout/multi-session cookies on the response —
   previously it cleared only Payload's token and the browser stayed
   signed in. Payload-local-only logouts are untouched.
3. **Adopted hasMany roles bridge to Better Auth's string form
   (issue #143).** `/admin/*` endpoints 500'd on adopted hasMany role
   fields (Better Auth splits a string); the adapter now presents the
   comma-joined string on read and splits on write.
4. **The plugin's own writes are scoped and marked (issue #144).**
   The JIT identity link writes only the plugin-owned fields through
   the adapter (a legacy row failing unrelated validation no longer
   blocks sign-in), and every plugin-initiated Local API write
   carries `context[authLinkWriteMarker] = { op }` (exported from
   core) so host hooks can skip them. `verifyApiKey` gains the
   adopt-mode owned-id link fallback (part 3 of #144 is covered by
   the integrator — see the PR).
5. **The doctor flags legacy invitation roles and readable
   credential fields (issues #142, #145).** `legacy-invitation-roles`
   warns when payload-auth's JSON-encoded invitation roles
   (`["member"]`) cross the cutover; `readable-credential-field`
   warns when an adopted provider collection leaves password hashes,
   OAuth tokens, session tokens or API keys readable by non-managers.

## plugin 0.18.1 / provider-better-auth 0.13.1→0.14.1 line (GHSA-jvpf follow-up: the boundary check now sees suspensions)

The 0.14.0 account-state plugin's endpoint middleware read the user row through Better Auth's internal adapter, which returns only BA-schema fields — the CAP-7 `suspendedUntil` column (a payload-auth-link-injected field, not a BA one) was silently absent, so an ALREADY-SIGNED-IN suspended user kept working at every Better Auth endpoint (bans were enforced; fresh sign-ins were refused by the creation hook, which reads through Payload). The middleware now reads through the engine's Payload-backed row reader — same reader as the mint/verify refusals — honoring `schemaMap.user`, `idStrategy`, and `suspendedUntilField`. Regression: adopt mode, suspension set through the raw adapter (hooks bypassed, live session not revoked): `get-session` 403, `update-user` 403, Payload-side session endpoint 401.

## plugin 0.17.0 / migrate 0.13.0 (round 10: the kit owns its record store — `payload.config.kv` becomes irrelevant)

**Upgrade impact:** ONE new database table, created by the app's own
migrations — additive only. The plugin declares the
`payload-auth-link-migrations` collection (hidden, access-denied, no
document locking): columns `id`, `key` (unique), `data` (jsonb), no
timestamps. On SQLite and MongoDB, push creates it; on Postgres,
`payload migrate:create` generates the additive table (no data moves).
Run the app's migrations after upgrading, BEFORE any kit command —
until the table exists, every kit command refuses (fail closed) and
the doctor blocks (`migration-records-store-missing`).

This implements what issue #139 asked for: the kit's database identity,
run records, and finalize marker live in the kit's OWN store — in the
database they describe — instead of the app's `payload.config.kv`:

- a Redis (or any) KV adapter no longer blocks the kit or loses its
  records to eviction; the round-8 refusal (`kv-adapter-unsupported`)
  and the kit-wide refusal are gone;
- restores, branches, and clones carry the records (the GHSA-xw9m
  binding semantics are unchanged — same keys, same seals, now in the
  kit's own table);
- **legacy records carry over**: a database whose runs live in the old
  `payload_kv` table is migrated on the first kit command (one bulk
  copy, flagged); the legacy table can then be dropped whenever the
  app likes;
- the doctor's check now verifies the new table (or the legacy one for
  pre-upgrade databases) instead of the KV adapter.

## plugin 0.16.3 / provider-better-auth 0.13.3 (round 9: fix the adopt identity-at-creation regression on Postgres)

**Upgrade impact:** none — a bugfix. The identity-at-creation hook
(0.16.2) wrote its nested update without the request, so on Postgres it
could not see the uncommitted row, threw NotFound, and rolled the
SIGN-UP back — every engine-created user failed in adopt mode
(issue #135). The update now joins the create's transaction (`req`), a
failed identity write is non-fatal (logged; the JIT link attaches the
identity on first resolution as before), and the adopt sign-up
integration suite runs on Postgres in CI, where transaction isolation
differs from SQLite in memory.

## migrate 0.12.0 / plugin 0.16.2 / core 0.12.2 / provider-better-auth 0.13.2 (round 8: the kit refuses external KV adapters; adopt identities at creation)

**Upgrade impact:** no database schema change; no collection-shape
change. One BREAKING refusal for a specific configuration, one
behavior addition in adopt mode.

1. **The kit refuses a non-database key-value adapter (issue #132).**
   The migration records its database identity, run records, and the
   finalize marker through `payload.kv` — with a third-party adapter
   (Redis, …) those records live OUTSIDE the database they describe: a
   restore, branch, or clone stops carrying them, and eviction can
   lose the finalize marker after finalize. Every kit command and the
   doctor (blocker `kv-adapter-unsupported`) now refuse this
   configuration — switch the app to the default database-backed
   key-value store (`databaseKVAdapter`, or no `kv` entry) for the
   migration window. Apps whose database-backed `payload_kv` table is
   absent keep seeing `payload-kv-table-missing` (unchanged); with an
   external adapter the doctor names that instead.
2. **Adopt mode writes the identity row at creation (issue #132).**
   The engine stamps its user creates, and the plugin writes the
   identities row immediately where the provider owns document ids —
   so a sign-up that never completes sign-in (an unverified email) is
   still linked and `migrate verify` stays meaningful after cutover
   (it used to report a permanent "user carries no better-auth
   identity" mismatch for exactly those users). Operator-created
   documents never gain a synthetic identity.

## plugin 0.17.0 / core 0.13.0 (round 7: guests resolve in adopt mode — `admitAnonymous`)

**Upgrade impact:** no database schema change; no collection-shape
change. Defaults are untouched — anonymous sessions keep refusing
unless an adopt target opts in.

Anonymous (guest) sessions never resolved to `req.user` (D3) — but
payload-auth RESOLVED them, and apps built on it let guests own data
through that document (`created_by`-style columns). After a switch,
every `payload.auth({ headers })` call read `null` for a guest:
ownership checks failed, guest-owned records went unreachable through
Payload access control, and per-user rate limits fell back to IP.

- **Adopt targets opt back in** with `authLink({ admitAnonymous:
true })`: each guest session resolves to its OWN host document — the
  row the engine wrote — and the JIT link writes the same identity row
  `adopt-prelink` writes. The projection carries `anonymous: true` (on
  `req.user` and on the session endpoint's JSON) so access functions
  can tell guests apart; the document's own roles govern `roles`.
- **Wiring enforces adopt mode**: the option is refused unless a
  registered provider's engine writes user rows into the mapped users
  collection (`schemaMap.user` + `idStrategy: 'payload'`).
- **Never provisioned**: a guest whose row does not exist is refused,
  not created — import mode keeps the D3 refusal outright, and guest
  data there must key outside Payload.
- Un-upgraded guests (BA's `upgrade-anonymous` flow) keep becoming
  normal linked users through the usual verified-identity path.

## plugin 0.16.0 / core 0.12.0 / provider-better-auth 0.13.0 / migrate 0.11.0 (the #60 journey: adopt sign-ups, hook marker, admin reset views, cookie value)

**Upgrade impact:** no database schema change — the plugin's injected
users fields are unchanged, and every engine `ba-*` collection keeps
its shape. The users collection's hook array gains one
`beforeChange` entry (the roles normalizer), which is the whole
`snapshots/schema/plugin-users.json` diff; push and migrations have
nothing to do on SQLite, Postgres, or MongoDB. Three behaviour
changes below are visible to code; one is visible to admins.

1. **Adopt mode links post-cutover sign-ups automatically (issue
   #124).** Under `idStrategy: 'payload'` with the user model adopted,
   the engine writes each new user's row under its own user id AS the
   document id; the JIT link now resolves that row by id and writes
   the same identity row `adopt-prelink` writes for pre-cutover users
   — no email-ownership proof is needed, because nobody but the engine
   can mint a document with that id. Before this, every sign-up after
   the cutover kept a valid provider session with `req.user` null and
   no role. The port declares the fact
   (`providerUserIdsAreDocumentIds`); engines minting their own row
   ids never resolve by id. A new create hook on the users collection
   also normalizes the roles field — a scalar `role` (Better Auth's
   additionalField) stores as the array shape, and an absent value
   gets the configured default role. **Client-visible:** through the
   engine, Better Auth's own sign-in endpoint answers a wrong password
   with **400 `INVALID_EMAIL_OR_PASSWORD`**; payload-auth's local
   strategy answered 401 — clients branching on 401 must branch on
   400 (the plugin's own endpoints keep their documented statuses).
2. **`authLinkServer.sessionCookie(token)` returns the signed VALUE,
   `token.<signature>` (issue #125).** The TSDoc always said so, but
   the implementation returned a whole `Set-Cookie` line
   (`name=value; Path=/; …`), which never verifies when injected into
   a request `Cookie` header. Inject the return value as
   `name=<value>`; the full line for responses is unchanged and stays
   on `createSessionFor(...).setCookie` (the provider port's new
   `sessionCookieLine`). A real-engine round trip pins both shapes.
3. **Every host write the migration kit makes carries a context
   marker (issue #123).** `payload.update`/`create`/`delete` on host
   documents during `--apply`, `adopt-prelink --apply`, and rollback
   restores now pass `context: { [MIGRATION_CONTEXT]: { op: … } }`
   (exported from `@payload-auth-link/migrate`). Host
   `beforeChange`/`afterChange` hooks should skip outward side effects
   (CRM, email, webhooks, indexing) when the key is present — the
   doctor now warns when the users collection declares such hooks.
4. **Provider forgot/reset admin views (issue #121).** With
   `admin: { loginView: 'provider' }`, the admin panel now ships
   `ProviderForgotPasswordView` and `ProviderResetPasswordView`
   driving the provider's own reset flow — payload-auth apps lose
   nothing on migration. Payload's local forgot/reset stays refused
   for linked documents (GHSA-f4hj) by design.

## plugin 0.15.0 / migrate 0.9.0 / provider-better-auth 0.12.0 / provider-authjs 0.8.0 (one minor across every package)

**Upgrade impact:** no database schema change; push and migrations have
nothing to do on SQLite, Postgres or MongoDB. Better Auth's new rows
live in its existing `verification` model, and migrate's new run facts
live in the existing `payload-kv` records. The steps per package are
below.

### provider-better-auth: MFA follow-ups (advisory GHSA-xgx5-2cj5-x548)

- **Enrolment is never proof for older sessions.** A step-up relabels a
  session `two-factor` only with a factor enrolled (and last revealed)
  BEFORE that session was created. The engine records when a factor
  was issued (`/two-factor/enable`, `get-totp-uri`,
  `generate-backup-codes`, an enrolling verify) in Better Auth's
  `verification` model. The enrolling session, its rotated successor
  and every session that already existed can no longer be stepped up;
  users sign in again with the factor. Enrolments made before this
  release have no record and keep stepping up as before.
- **The step-up lockout holds under concurrency.** Each attempt takes a
  slot of `accountLockout.maxFailedAttempts` before the code is checked
  (serialized per user within a process); a burst is answered with 401s
  up to the budget, then 429 `ACCOUNT_TEMPORARILY_LOCKED`. Several
  server processes can still overshoot the budget slightly.
- **Factor management needs an MFA session.** For a user who already
  holds an MFA-grade factor, `/two-factor/get-totp-uri`,
  `generate-backup-codes`, `enable` and `disable` answer 403
  `TWO_FACTOR_SESSION_REQUIRED` unless the calling session is
  MFA-proven. UIs should prompt a fresh two-factor sign-in on that
  code.
- **Emailed OTP is not MFA by default, on sign-in too.** Without
  `twoFactorOtpChannelIndependent: true`, a sign-in completed with
  `/two-factor/verify-otp` is labelled `password` (was `two-factor`),
  and an OTP step-up never relabels. If `sendOTP` delivers over a
  channel independent of the inbox (SMS), declare it; otherwise steer
  MFA-gated users to TOTP.
- **OTP-only users lock.** Users with two-factor on but no `twoFactor`
  row get the same failure budget, stored as attempt rows in
  `verification`.
- **Session-token redaction is default-deny (issue #116).** Unless
  `exposeSessionTokens: true`, `token` is stripped from every
  session-shaped object in Better Auth's JSON, including
  `/two-factor/verify-*` and `/admin/list-user-sessions`.
  `/multi-session/*` and `/one-time-token/*` are unchanged.
- **Apps that mint `createSessionFor(…, { mfaProof: true })` after a
  Better Auth verify** must not do so after an enrolment confirmation
  (a successful verify-totp is also how enrolment completes). The
  reference apps' `/api/step-up` now forwards Better Auth's own
  session instead and reports `{ ok, mfa }`.

### plugin: `verifyApiKey` applies account controls (advisory GHSA-j68x-qjr5-vqv9)

- `authLinkServer(payload).verifyApiKey(key)` now returns `null` when the
  key's owner is suspended (the configured `suspendedUntilField`; a
  lapsed suspension verifies again) or when no Payload user is linked
  to the key's provider identity (deleted, never signed in, or refused
  by the link gate). Each refusal logs a warning with its `reason`.
- **Behavior change:** a key for a provider user who never signed in
  used to verify. Link those users first (one sign-in, or import /
  pre-link the identity).
- **Audit (issue #116):** an impersonated verification that re-syncs an
  already-linked target's email or phone is audited as
  `operation: 'setEmail'` / `'setPhone'`; concurrent first touches
  record one `linkIdentity` (from the request that wrote). Better
  Auth's own routes called while impersonating are outside the
  plugin's audit (see `docs/audit.md`).

### migrate: run-bound seals, clone detection, one open run (advisory GHSA-xw9m-ph95-84rx)

- **Seals are bound to their run.** Captured values are sealed with the
  database id and run in the AES-GCM associated data; a value copied
  into another manifest does not open. 0.8.0 seals still open inside
  the signed manifest that carries them.
- **Unsigned manifests are refused on 0.8+ databases.** `rollback` and
  `finalize` refuse every unsigned (pre-0.6.0) manifest, whatever
  `--allow-unsigned-manifest` says, once the database holds a
  migration database id.
- **Clone detection.** The database-id record also stores a Postgres
  fingerprint (`system_identifier` + `current_database()`) and an
  optional operator environment id (`--environment-id NAME` or
  `PAYLOAD_AUTH_LINK_ENVIRONMENT_ID`). A mismatch refuses every
  manifest command until `--new-database-identity` (a clone) or
  `--database-moved` (the original, moved). Set an environment id in
  every environment before its first `--apply` to catch SQLite, Mongo
  and physical Postgres clones. 0.8.0 records gain both values at
  their next `--apply`.
- **One open run at a time.** A fresh run is refused while another open
  run may hold rows, and `finalize` is refused while another open run
  may hold rows. A run whose manifest is lost is closed by hand (see
  `docs/migrating-from-payload-auth.md`).
- **Rollback is transactional** where the adapter supports it
  (Postgres, SQLite, Mongo replica sets); elsewhere re-running
  completes it.
- **`verify` supports adopt mode**, `adopt-prelink` keeps
  `users.updated_at`, and the doctor warns
  `adopt-session-no-authentication-method` (adopted session
  collections need an `authenticationMethod` text field for MFA
  provenance).

### Tests (issue #116)

Exact status assertions throughout, per-file coverage floors raised
(plugin `endpoints.ts`, `server.ts`, `collections.ts`, `lifecycle.ts`;
Auth.js `engine.ts`), and an ECONNRESET retry for idempotent e2e API
reads.

## plugin 0.14.0 / migrate 0.8.0 / provider-better-auth 0.11.0 / provider-authjs 0.7.0 (one minor across every package)

**Upgrade impact:** no database schema change; push and migrations have
nothing to do on SQLite, Postgres or MongoDB (the users collection gains
only an `afterRead` hook). The steps per package are below.

### provider-better-auth: two-factor step-up hardening (advisory GHSA-38wx-69j6-cgm7)

**Upgrade impact:** no schema change. The step-up counter reuses the
`failedVerificationCount` / `lockedUntil` columns Better Auth 1.7's
`twoFactor` model already has, so push and migrations have nothing to
do on SQLite, Postgres or MongoDB. Behaviour changes:

- **Step-ups share the sign-in lockout.** A `/two-factor/verify-*`
  on an existing session now spends the same per-user failure
  budget as the sign-in challenge (`twoFactor({ accountLockout })`,
  default 10 failures → locked 15 minutes). While locked, a step-up
  is refused with 429 `ACCOUNT_TEMPORARILY_LOCKED` before the code is
  checked, and failed step-ups can now lock the sign-in path too.
  Step-up UIs should handle the 429 like the sign-in screen does.
- **Enrolment no longer counts as MFA proof.** Confirming the FIRST
  factor (TOTP confirmation after `/two-factor/enable`, a backup code
  of an unconfirmed enrolment, the OTP that turns 2FA on) used to
  relabel the session `two-factor`. It now keeps its first-factor
  label, so a user who just enrolled still has MFA-gated roles
  withheld (`mfaRequired: true`) until they sign in again with 2FA or
  step up with the enrolled factor. If your enrolment screen sends
  users straight to an MFA-gated page, add that sign-in or step-up.
- **Emailed OTP after an inbox sign-in no longer proves MFA.** A
  `/two-factor/verify-otp` step-up relabels the session only after a
  `password` / `passkey` first factor. After a magic-link, email-OTP
  or OAuth sign-in (or an unrecorded method), it proves nothing; use
  TOTP or a backup code there. If your `otpOptions.sendOTP` delivers
  over an independent channel such as SMS, set
  `createBetterAuthEngine({ twoFactorOtpChannelIndependent: true })`.
- **Email-OTP sign-ins are recorded.** The provenance table now
  matches Better Auth 1.7's `/sign-in/email-otp` route, so these
  sessions report `methods: ['email-otp']` instead of `'unknown'`.
- Operator step: grant MFA-gated roles (`requireMfaForRoles`) only to
  users who have already enrolled 2FA. Enabling 2FA needs only the
  password, so a password-only attacker can still enrol their own
  authenticator on an account that never enrolled and then sign in
  with it.

### migrate: manifests bound to their database (advisory GHSA-crrr-3cg7-f6jw)

**Upgrade impact:** no collection schema change; push and migrations
have nothing to do on any adapter. The kit now writes two kinds of
records into Payload's key-value store (`payload-kv`; `payload_kv` on
SQL adapters) — this database's migration id and one record per run —
and REQUIRES that store for `--apply`, `adopt-prelink --apply`,
`rollback`, and `finalize` (it already required it for `finalize`).
If its table was never created, run your Payload migrations first.

**migrate**

- **Manifests are bound to their database and run (version 4).** The
  first `--apply` stores a random database id in `payload-kv`, and
  every run a random nonce; both are signed into the manifest. A
  manifest from another database (a rehearsal clone sharing
  `PAYLOAD_SECRET`), a run the database has no record of, or a copy of
  a manifest from before a rollback is refused before anything is
  written. Never roll back with a manifest from another environment or
  another run. A 0.7.x kit cannot read a version-4 manifest: do not
  downgrade the kit mid-migration.
- **Unsigned manifests are terminal.** A pre-0.6.0 (version 1/2) or
  0.6.0 manifest is never resumed by `--apply` / `adopt-prelink` and
  never re-signed: roll it back (`--allow-unsigned-manifest`) or
  finalize it, then start a new run with a new `--manifest`.
- **Plaintext prior values need their own flag.** A version-1
  manifest's plaintext values — including inside a manifest an older
  kit resumed and signed — are restored only with
  `--allow-plaintext-restore`, after you review them. A manifest
  holding any is never resumed.
- **0.7.0 manifests** (signed, no database binding) need
  `--allow-unbound-manifest` for `rollback` and for a resumed
  `--apply` / `adopt-prelink`; a resume binds them to the database it
  runs against.
  - Operator step, mid-migration on 0.7.0: run the 0.8.0 `rollback` or
    `--apply` against the SAME database the manifest was written
    against, with `--allow-unbound-manifest`. If you are not sure which
    database wrote it, do not pass the flag.
- **`rollback` refuses on ANY finalize marker** in the database (an
  import's or a pre-link's, whatever the manifest claims), and when the
  key-value store cannot be read (it used to log and trust the
  manifest's flag). An unsigned manifest may delete a `ba-users` row
  only when the host `users` document with that id exists.
- **The linking proof is opt-in.** `from-payload-auth --apply` and
  `adopt-prelink --apply` no longer grant `linkable` / `linkableEmail`
  from `emailVerified` by default — the flag can be stale for an
  address changed after it was verified, and the proof lets another
  provider's sign-in for the address link to the document
  (GHSA-v6mr). Every user still resolves through the pre-linked
  `better-auth` identity.
  - Operator step: to keep the old behaviour, review `emailVerified`
    first (no address changed since it was verified), then pass
    `--grant-linkable-from-verified`. Proofs granted by earlier runs
    are not revoked; re-check them as for `_verified` (plugin 0.13.0, below).
- **`verify` in adopt mode** now says it has nothing to compare and
  points to the checksum procedure ("Verifying an adopt cutover" in
  the migration guide), instead of failing on missing target
  collections or `baId`.
- **The doctor derives the source layout** from the loaded
  payload-auth config (custom slugs need no `--source-map` there) and
  prints it as a `--source-map` value for the other commands
  (`sourceMap` in `--json`).
- **Refused runs exit 1.** `from-payload-auth` and `adopt-prelink`
  print `<command> failed: …` and exit 1 when a manifest is refused.

### provider-better-auth: session tokens, logout cookie domain, adopt mode (issue #113)

**Upgrade impact:** no schema change. Push and migrations have nothing to
do on SQLite, Postgres or MongoDB. The operator steps are below.

- **Session tokens leave Better Auth's HTTP JSON.** `/get-session` no
  longer returns `session.token`, `/list-sessions` entries no longer
  carry `token`, and sign-in / sign-up (and other session-minting)
  bodies drop the new session's `token`. Server-side `auth.api.*`
  calls are unchanged. `/multi-session/*` and `/one-time-token/*` are
  untouched.
  - Operator step: client code that revokes one device with
    `authClient.revokeSession({ token: session.token })` should pass
    the listed id instead: `revokeSession({ token: session.id })`. The
    engine resolves the id server-side.
  - Operator step: a client that genuinely reads the raw token from a
    response body (a native app) sets the engine option
    `exposeSessionTokens: true`, ideally with
    `bearer({ requireSignature: true })`. Pass the engine a `logger` to
    see the new wiring warning when `bearer()` without
    `requireSignature` meets a token-exposing surface.
- **Adopt mode with Payload's local strategy on.** Better Auth sign-ups
  into an adopted users collection that keeps Payload's local strategy
  no longer fail with 422 "password" once other auth traffic has run
  first: every user create now carries the unusable injected password.
  No step needed.
- **Logout under `crossSubDomainCookies`.** The plugin's logout now
  clears every Better Auth cookie with the `Domain` Better Auth wrote
  it with (`crossSubDomainCookies.domain`, else the `baseURL`
  hostname); before, the browser kept the token and cookie-cache
  cookies until they expired. No step needed. With a dynamic `baseURL`,
  set `crossSubDomainCookies.domain` explicitly.

### plugin: account controls at authentication (advisory GHSA-mjvh-7vmj-pg2p)

**Upgrade impact:** no schema change. The users collection gains one
`afterRead` hook and no field, so push and migrations have nothing to
do on SQLite, Postgres or MongoDB. The behaviour changes and operator
checks are below.

**plugin**

- **A dead account's Payload credential no longer authenticates
  anything** (GHSA-mjvh-7vmj-pg2p). Suspension and the provider-owned
  local-credential default (GHSA-f4hj, GHSA-x45w) were enforced only
  at the users collection, the collection/global operation gates and
  the users permission map. A suspended user's Payload API key, an API
  key re-enabled by an operator on a provider-linked document, a
  pre-link local JWT on a host with `useSessions: false`, and a
  suspended user's local JWT still authenticated every surface that
  runs no collection operation: upload file routes
  (`/api/<upload>/file/<name>`), host custom endpoints (`req.user`),
  `payload.auth()`, `payload-preferences`, and `/access` grants on
  other collections. (The 0.13.0 note below said "`/access` grants it
  nothing"; that held for the users collection only.) Now such a
  credential resolves no user when Payload authenticates the request,
  so every surface sees an anonymous request. Provider sessions were
  never affected.
  - **Status codes change for these credentials.** The request is
    anonymous instead of refused: operations answer what an anonymous
    request gets from your access rules (usually 403 "You are not
    allowed to perform this action." where it used to be 401 "Account
    suspended", 401 "Local sessions are unavailable…", or 403 "API keys
    are unavailable…"), `GET /users/me` answers 200 with `user: null`,
    and `POST /users/refresh-token` answers 403. Local sign-in of a
    suspended or provider-linked account is still refused (401 / 403)
    as before. If a client keyed "sign in again" on that 401, also treat
    a 403 from a credential that used to work (or `me` → `user: null`)
    as signed out.
  - Host custom endpoints and `payload.auth()` callers now see
    `user: null` for these credentials. Nothing to change unless your
    code relied on seeing the suspended user.
  - Each refusal logs `local credential refused at authentication`
    (warn) with `userId`, `strategy` and `reason`.
  - Residual, documented in [security-model.md](security-model.md): a
    LIVE local credential holding a `requireMfaForRoles` role keeps the
    role on `req.user` inside a custom endpoint (operations and the
    users permission map withhold it). Check MFA with
    `sessionMfaSatisfied` / `denyWithoutMfa` in such endpoints.
- **A renamed `suspendedUntilField` is enforced for local
  credentials.** The local sign-in refusal, the reset refusal and the
  request-time gates read `suspendedUntil` literally, so with a renamed
  field a suspended user kept local sign-in, local JWTs and API keys
  (provider sessions were refused). They now read the configured
  field.
  - Operator step (renamed field only): review what suspended accounts
    did with local credentials while suspended.
- **The verified mirror follows the proof reset.** With
  `emailVerifiedField`, a self-service email change that resets the
  linking proof now also sets the mirror `false` (as `_verified` on
  verify hosts). It used to keep vouching for the new, unproven
  address.
- **Resolving an email-link collision is an operator decision.** The
  earlier guidance allowed granting `linkable` / `linkableEmail` after
  "a fresh verification of the current address". That proves who
  controls the address, not who built the document: on a squatted
  document the verification mail reaches the victim, and granting the
  proof on their click hands the victim's next sign-in the squatter's
  document. Grant the proof only for a document you confirmed is the
  address owner's own; otherwise rename or remove the document after
  checking who created it. The refusal log messages say so.
  - Operator step: if you granted the proof from verification clicks
    on documents that collided with a provider sign-in, check who
    created each of those documents.
- **Impersonation audit, two more records.** `onAudit` now receives
  `impersonated operation` with `operation: 'linkIdentity'` when
  verifying an impersonated session links or provisions the target's
  document, and with `operation: 'read'`,
  `endpoint: '/auth-link/organizations'` for the organization list
  read while impersonating (still allowed). Sinks that switch on
  `operation` should accept the new values.
- **`projectRolesAs: 'stored'` drops an unmappable role.** A role with
  no stored value is dropped (and logged) instead of reaching
  `req.user.roles` raw. Wiring through `authLink()` always maps every
  configured role, so this changes nothing for it.

### provider-authjs: builder `session` callbacks (issue #113)

Only apps that supply their own Auth.js `session` callback on the
database strategy are affected. The response is now scanned at every
depth: `sessionToken` keys and any string containing the live session
token are removed (array items that match are dropped), and the result
goes out in JSON form (`Date`s become ISO strings, as the client already
received them). A callback that returns a cyclic object fails with
`SESSION_SHAPE_INVALID`. Apps without a custom callback, and the JWT
strategy, are unaffected.

### Adopt mode: local strategy and MFA provenance (issue #113)

- provider-better-auth 0.11.0 injects an unknowable password into each
  create of an adopted users collection whose Payload local strategy is
  on, so sign-up and anonymous sign-in work. The doctor's
  `adopt-local-strategy-on` is now a warning. Turn the local strategy
  off unless break-glass operator accounts need it.
- Every adopted model is validated on the first adapter operation, so
  a missing or mis-mapped REQUIRED field now fails fast at boot.
  Previously it could go unnoticed until that model was used. A
  missing OPTIONAL Better Auth field (for example 1.7's
  `jwks.expiresAt` on a payload-auth layout) is tolerated: writes to it
  are dropped.
- An adopted session collection without an `authenticationMethod`
  field records no MFA provenance, so `requireMfaForRoles` stays
  withheld (fail closed). Add a text field named `authenticationMethod` to it if you use
  MFA-gated roles.

## plugin 0.13.0 / migrate 0.7.0 / provider-better-auth 0.10.0 / provider-authjs 0.6.0 (one minor across every package)

**Upgrade impact:** no schema change. Push and migrations have nothing to
do on SQLite, Postgres or MongoDB. The operator steps are below.

**plugin**

- **Payload API keys on provider-linked documents.** With
  `auth.useAPIKey`, linking a provider identity now clears the
  document's API key. A key on a linked document, including one
  enabled after the link, is refused (403) on every collection and
  global, and the users collection's `/access` entry grants it nothing
  (other surfaces: see the GHSA-mjvh section above). Documents without linked
  identities are unaffected. To keep keys working during a migration,
  set `allowLocalCredentialsForLinkedDocs: true` and remove it once the
  migration is done.
  - Operator step: move service integrations that use a linked user's
    API key to an unlinked service account.
- **Granting the linking proof.** Do not grant `linkable` /
  `linkableEmail` based on `_verified`. Grant it only from an
  operator-reviewed list that confirms the DOCUMENT belongs to the
  owner of its current address, checked against the current email.
  (This note used to also allow "a fresh verification of the current
  address" — withdrawn, see the GHSA-mjvh section above: a
  verification proves the address, not the document.) The earlier
  snippet that granted it from `_verified` is withdrawn.
  - If you ran that snippet, re-check the documents it touched.
  - Refusal logs now say to resolve an email collision (confirm the
    owner, then rename or remove the conflicting document).
- **Organization endpoints under impersonation.** `POST
/auth-link/organizations`, `/invite` and `/accept` now answer every
  impersonated call with the audited 403. That includes calls where the
  impersonated user's session does not verify, which used to answer
  401 without an audit record.
- **`authLinkServer(payload)` across module copies.** The server
  registry is now shared by every loaded copy of the plugin. Under
  TanStack Start, an API route no longer throws
  `AuthLinkServerMissingError` when `/admin` booted Payload first.

**provider-authjs**

- **Session JSON shape.** The Auth.js session endpoint (`GET
{basePath}/session`) now returns an allowlisted shape on both session
  strategies: `{ user: { name, email, image, id, emailVerified },
expires }`.
  - A custom `session` callback keeps every field it returns except
    `sessionToken`, `userId` and `id`, which are always removed.
  - Client code that read those fields from the session JSON must get
    what it needs from your own `session` callback.

**provider-better-auth**

- **Logout cookies.** Logout now also expires the cookie-cache and
  `account_data` chunk cookies (`<name>.0` … `<name>.N`).
- **In-session MFA step-up.** A correct second factor on an existing
  session now always marks that session MFA-proven. Apps using
  `requireMfaForRoles` get the roles back after an in-session TOTP
  step-up.
- **`not_in` and NULL.** `not_in` on nullable fields now keeps NULL
  rows, matching Better Auth's memory adapter. Bulk updates and deletes
  that use `not_in` may now affect more rows.
- **Non-ASCII email matching.** Case-insensitive `eq` now matches
  non-ASCII text on SQLite.
- **`verifyApiKey` owners.** It refuses organization-owned keys and keys
  of deleted users with `UnsupportedApiKeyOwnerError`.

**migrate**

- **`finalize`.** It now needs `--config`. It records the finalize in
  the app's database (Payload's `payload-kv`) and re-signs the
  manifest. Rollback is refused afterwards, whatever the file says.
  The manifest signature now covers `finalized`.
- **`rollback`.**
  - It only deletes rows in the import's own target collections. Pass
    the same `--slugs` the import used.
  - A delete that fails exits non-zero, names the rows and keeps the
    manifest.
  - `--allow-unsigned-manifest` no longer deletes rows. Add
    `--allow-unsigned-deletes` after reviewing a pre-0.6.0 manifest's
    created rows.
  - To roll back with a 0.6.0 manifest, pass `--allow-unsigned-manifest`.
- **`export`.** It takes `--source-map`. It exits 1 when a mapped table
  is missing (map a model to `null` if it isn't installed), and now
  includes child, plugin, `ba_*` and `oauth_*` tables. Progress goes to
  stderr.
- **Other fixes.**
  - `verify` checks the configured roles field.
  - A second `--apply` is a true no-op.
  - The doctor finds `genericOAuth` under nested import paths.
  - A new doctor blocker flags adopt mode with Payload's local strategy
    on. In adopt mode, set `auth: { disableLocalStrategy: true }` on the
    users collection.

## plugin 0.12.0 / migrate 0.6.0 (one minor across every package)

**Upgrade impact:** no schema change; nothing to run on any adapter.
No option was added or removed.

- **migrate: signed manifests.** `--apply` and `adopt-prelink` now
  write a version-3 manifest carrying an HMAC keyed from the app's
  `PAYLOAD_SECRET`. `rollback`, and a resumed `--apply` /
  `adopt-prelink`, refuse a manifest that fails the check (an edited
  file could otherwise delete arbitrary rows or set allowlisted fields
  such as `roles`). **If you are mid-migration** with a manifest
  written by migrate ≤ 0.5.x, the first `rollback` or resumed run needs
  `--allow-unsigned-manifest`; the next write signs it. A version-2
  manifest holding a plaintext value is refused even then.
- **plugin: `readVersions` default on the users collection.** When the
  host leaves it unset, user versions are readable by role managers
  only (Payload's default let any signed-in user list every user's
  versions, emails included, on a users collection with `versions`).
  Declare `access.readVersions` to keep a different policy.
- **plugin: `roleValues` on local sessions.** The role-manager check
  and the `requireMfaForRoles` strip now compare canonical roles for
  every session. A local session holding a mapped policy role (say
  stored `AUDITOR` for `auditor`) now loses it without MFA, as an
  unmapped one always did. A local admin whose manager role is stored
  under another value is now a role manager.
- Payload 3.91.0 is the tested `latest` on v3 (the peer range is
  unchanged).

## plugin 0.11.x patches (after the hardening release)

**Upgrade impact:** no schema change; nothing to run on any adapter.

- `req.user.id` for provider sessions now has the database's own id type
  (a number on SQLite/Postgres). Code comparing it with `===` against a
  string id should compare `String(id)`; Payload's own relationship
  writes (v4's `createdBy`/`updatedBy`) now accept it.
- The users collection gains a `me` hook: for auth-link sessions
  presented as `Authorization: Bearer` (`admitChannels` with
  `'bearer'`), `GET /api/users/me` answers with the verified session's
  `exp` and never returns the provider token as `token` (it used to
  500). Cookie sessions and other strategies are unchanged.
- `authLinkServer(payload).revokeSession` with an Auth.js database
  session engine now throws for a handle that matches no session.

## plugin 0.11.0 / provider-better-auth 0.8.0 / web 0.3.0 / migrate 0.5.0 (hardening release)

One minor release across every package (core 0.7.0, next 0.4.0,
react 0.3.0, tanstack-start 0.3.0, provider-authjs 0.4.0 too). No
schema change. Read each section before you bump.

### Users-collection write defaults

**Upgrade impact:** no schema change; access defaults only.

1. **Users `update` and `delete` are no longer open to every signed-in
   user.** When your users collection declares no `access.update`, the
   plugin now allows a user to update only their own document (role
   managers: every document); with no `access.delete`, only role
   managers delete users. Neither is allowed while impersonating.
   Payload's own default (`Boolean(req.user)`) let any signed-in user
   (with JIT sign-up, anyone) rewrite or delete any user, including
   re-pointing a local admin's email and resetting its password. If
   you relied on the open default, declare the access you want
   explicitly.
2. **A non-manager only ever changes their own email**, even when your
   collection-level `update` is broader.
3. **`unlock` is role managers only** by default (it was any signed-in
   user).
4. **`migrate export --out` and the import manifest are written
   owner-only (0600)**, tightened before content lands. Manifest
   values are bound to their entry, and rollback restores only the
   fields the kit writes (`identities`, `roles`, `linkable`,
   `linkableEmail`, `updatedAt`).
5. **`sessionEndpoint` values with whitespace or control characters
   throw** `InvalidConfigError` (URL parsing would strip them and could
   resolve the path protocol-relative).

### Organization governance; `_verified` is not linking proof

**Upgrade impact:** no schema change. No column is added, removed,
or retyped (the users snapshot is unchanged; the memberships
collection only gains field access and hooks), so push and
migrations both have nothing to do on SQLite, Postgres, and MongoDB.
The changes are behavioural; read each before you bump.

1. **Payload's `_verified` no longer admits a document to JIT email
   linking on its own.** Only the plugin's `linkable` proof bound to
   the current address (`linkableEmail`) does — what
   [security-model.md](security-model.md) row 8 always documented.
   Payload keeps `_verified` across email changes (and its default
   field access lets any signed-in user write it), so a verified
   document re-pointed at someone else's address used to inherit
   their provider identity. **Operator step:** if you relied on
   `_verified` alone for pre-existing host accounts, do NOT backfill
   the proof from `_verified`. Before this release a self-service
   email change kept `_verified`, and the proof reset only applies to
   email changes made after the upgrade, so a document verified
   before the upgrade may carry `_verified: true` for an address it
   never proved — granting it the proof would link that address's
   owner's next sign-in to a document they may not own. Grant `linkable` +
   `linkableEmail` only from **an operator-reviewed, explicit list**
   of documents, each confirmed to BELONG to the owner of its current
   address (who created it, what it holds), re-checked at write time.
   A fresh verification of the current email is NOT enough (an
   earlier version of this note allowed it): it proves who controls
   the ADDRESS, not who built the DOCUMENT. On a squatted document —
   one someone else created with, or re-pointed at, the victim's
   address — the verification mail reaches the victim, and one click
   would hand the victim's next sign-in that document (its local
   password, API key, data, and anything else planted on it). The
   reviewed list, applied:

   ```ts
   // Each entry was reviewed by an operator: the document AND the
   // address confirmed to belong to its owner today. Never build this
   // list from `_verified`.
   const reviewed: { id: string | number; email: string }[] = [/* … */]
   for (const entry of reviewed) {
     const doc = await payload.findByID({ collection: 'users', id: entry.id, overrideAccess: true })
     if (doc.email.toLowerCase() !== entry.email.toLowerCase()) {
       continue // the email changed since the review: re-review it
     }
     await payload.update({
       collection: 'users',
       id: entry.id,
       data: { linkable: true, linkableEmail: doc.email },
       overrideAccess: true,
     })
   }
   ```

   Anything else stays unproven: its address owner's sign-in is
   refused (logged) until the collision is resolved.

   The migration importer (`@payload-auth-link/migrate`) already
   grants `linkable` + `linkableEmail` from verified emails and is
   unaffected. A refused link whose provisioning then collides with
   the existing document now logs
   `provisioning refused: the email is held by an existing document
that is not proven to own it` and answers a typed 401 (it used to
   surface as a storage error). Resolve such a collision as an operator:
   confirm who created and owns the existing document, and rename or
   remove it when it is not the address owner's. Never resolve it by
   sending a verification mail, and grant the proof only for a
   document you confirmed is the address owner's own.

2. **A self-service email change resets the proof.** Changing a
   document's email in any write that is neither the plugin's
   provider-email resync nor a role manager's clears `linkable` and
   `linkableEmail`, and — on `auth.verify` hosts — `_verified`. Users
   who change their own email on a verify host must re-verify before
   local sign-in works again (Payload does not resend the
   verification mail by itself; trigger it from your app).

3. **Linking revokes earlier local sessions.** When a provider
   identity links to a document, Payload's `sessions` array for it is
   cleared (`auth.useSessions`, Payload's default), so a local JWT
   issued before the link is refused on its next request. Hosts with
   `useSessions: false` get the same outcome from the account-control
   gate, which now refuses `local-jwt` requests on provider-linked
   documents (401) unless `allowLocalCredentialsForLinkedDocs` is set.

4. **Organization governance.** With `organizations.enabled`:
   memberships can no longer change `organization` or `user` after
   create (REST writes to them are dropped; Local-API writes throw);
   role writes never exceed the caller's own org role (an `admin`
   cannot create, promote to, or edit an owner); the last active
   owner of an organization cannot be demoted or removed (`409`);
   `DELETE /api/organizations/:id` cascades the organization's
   memberships and invitations instead of failing; and every
   organization write, membership write, invite, and acceptance is
   refused (`403`) and audited while impersonating. Seed scripts that
   re-pointed memberships through the Local API must delete and
   re-create the row instead.

5. **Organization write scoping.** Also with `organizations.enabled`:
   - Bulk `PATCH`/`DELETE /api/organizations?where=…` only reaches
     organizations the caller manages (owns, for delete). A request
     body field no longer decides which organization authorizes the
     write.
   - Deleting an organization is owner-only. An org `admin` now gets
     `403`.
   - `verifiedDomains` can be written only by Payload role managers
     (`roleManagerRoles`), and not while impersonating. Org owners and
     admins who set domains through REST or the admin panel will see
     the field ignored. Review existing `verifiedDomains` entries once
     after upgrading, because before this release any organization
     creator could list any domain.
   - Removing or demoting an owner now writes the organization row
     first (it bumps `updatedAt`). This serializes concurrent owner
     removals.
   - Accepting an invitation after already joining the organization
     answers `409` instead of a storage validation error.

### Session verifier, logout, and redirect hardening

No schema change. Behavior changes that may need attention:

1. **`createSessionVerifier` requires `baseUrl` unless
   `NODE_ENV === 'development'`.** It used to fall back to the
   request's host headers on every runtime that was not `production`
   (test, staging, preview, unset). Those now throw
   `InvalidConfigError` at construction — pass `baseUrl` (or an
   absolute `sessionEndpoint`). In development the fallback ignores
   `X-Forwarded-Host`/`-Proto` unless you set `trustProxy: true`,
   only accepts `localhost`, `127.0.0.1`, and `[::1]` (extend with
   `allowedDevelopmentHosts`), and protocol-relative `sessionEndpoint`
   values throw. The verifier's fetch now times out after
   `timeoutMs` (default 5000) and no longer follows redirects; both
   fail closed. `resolveSessionUrl`'s host fallback now defaults to
   off, and `resolveOrigin` (core) honors forwarded headers only with
   `trustProxy`.
2. **`safeRedirectPath` returns the normalised path.** Dot segments
   resolve before the API-prefix and sign-in checks, so
   `/x/../api/...` and `/./sign-in` fall back, and a benign
   `/x/../account` comes back as `/account`.
3. **Logout expires more cookies.** `DELETE /api/auth-link/session`
   also expires Better Auth's `dont_remember` and cookie-cache
   `session_data` cookies, the `__Secure-`/plain counterpart of every
   name, and the configured `legacySessions` names. A logout that
   presents no session cookie (and no `Authorization`/`x-api-key`
   header) answers without querying any provider — still the
   idempotent `401` with the clearing cookies.
4. **Provider login view paths follow your config.** The break-glass
   form posts to `${routes.api}/${usersCollection}/login` and lands on
   `routes.admin`; set `admin.signInPath`/`admin.authBase` when your
   sign-in page or Better Auth mount differs from `/sign-in` and
   `/api/auth`. The import map needs no regeneration (same
   component, new props).
5. **React provider sequencing.** Only the newest session read writes
   state; `signOut` aborts in-flight reads. `fetchSession` accepts an
   optional `AbortSignal`.

## 0.10.x → 0.11.0 (recorded sign-in methods; opaque session handles)

Two changes to the server-session surface, both driven by the
post-release review (issues #79 and #80).

1. **Better Auth's own sign-in flows record their authentication
   method.** 0.10.1's assurance read the per-session
   `authenticationMethod` column, but only server-side mints wrote it —
   a user completing Better Auth's NATIVE two-factor sign-in got
   `mfa: 'unknown'` and `requireMfaForRoles` withheld their role. The
   provenance plugin now stamps the method on every sign-in flow it
   recognizes (`password`, `two-factor` on the verification endpoints,
   `oauth` callbacks, `magic-link`, `email-otp`, `passkey`); unknown
   paths still record nothing (fail closed). Apps on 0.10.1/0.7.1
   needing MFA roles through a custom step-up route can drop it after
   upgrading — the native flow now works. BA's 2FA-pending sign-in
   expires the session cookie, so a single-factor session is never
   relabelled: the second factor issues a FRESH session, recorded as
   `two-factor`.

2. **Session ids are opaque handles, never bearer tokens.**
   `listSessions` and `createSessionFor().sessionId` used to return
   the raw session token — a "sign out other sessions" page would have
   put a live credential for every session into page data. They now
   return the session ROW id; `revokeSession` resolves the id to the
   token server-side (BA's own logout internals, which revoke by
   token, are unaffected). `createSessionFor().token` is unchanged —
   the token still rides exactly where setting the cookie needs it.
   **`sessionCookie(token)` still takes the TOKEN** (the mint
   response's `token` field), not the id.

## 0.10.x → 0.10.1 (server-session API hardening; advisory GHSA-hxgq-9pww-59j4)

Four fixes to the server session API, all fail-closed.

1. **Minted sessions no longer claim MFA.** Session assurance now
   reads a per-session record of HOW the session came into being —
   the engine appends an internal plugin that adds one nullable
   `authenticationMethod` column to the session table (additive; rows
   that predate it read as "no recorded method"). A server-side mint
   records `server-mint` and reports `mfa: false` — it ran no 2FA
   challenge. The old read leaned on `user.twoFactorEnabled`
   (ENROLLMENT), so every mint for an enrolled user claimed a second
   factor that never ran. **`requireMfaForRoles` sites**: sign-in
   sessions now report `mfa: 'unknown'` until a flow records a
   method — the gate treats `'unknown'` as absent (fail-closed), so
   gated roles stay withheld for plain cookie sign-ins. To restore
   them, mint with the new `createSessionFor(userId, { mfaProof:
true })` — set it ONLY when the server has itself verified a
   second factor; the session then records `server-step-up` and
   reports `mfa: true`. **Schema note:** the engine adds the session
   column through Better Auth's own schema machinery; run your usual
   Payload push/migrations on upgrade (additive column, no data
   changes).
2. **One id type across mint/list/revoke — the session token.**
   `listSessions` and `createSessionFor` used to hand out session ROW
   ids while revocation deleted by TOKEN, so revoking a listed id
   deleted nothing and reported success. Both now return tokens (the
   id `createSessionFor` returns revokes directly), and revocation is
   verified in both directions: revoking an id with no session behind
   it is an ERROR (nothing was deleted), and a delete that leaves the
   row in place is an error too.
3. **The requested TTL is honored and the STORED expiry is audited.**
   The mint passed its expiry into Better Auth's `dontRememberMe`
   parameter slot (a truthy Date), so every minted session got the
   engine's default expiry (~24h) no matter what was requested — and
   the audit event recorded the requested value as if stored. The mint
   now passes the expiry through Better Auth's `override` (applied
   with `overrideAll`), and the audit event and returned `expiresAt`
   carry the expiry the provider actually stored.
4. **`'dev-only'` means development.** The `allowServerSessions`
   default enabled minting on every runtime that merely wasn't
   `production` — CI, test, staging, unset. It now enables minting
   ONLY when `NODE_ENV === 'development'`; every other runtime
   refuses with `ServerSessionsDisabledError`. Set `allowServerSessions:
true` explicitly where minting is intended outside development.

## 0.9.x → 0.10.0 (the server-session kit's correctness pass)

Fixes from the first production rehearsal (issues #68–#72). Three of
them change behaviour that previously "worked" by silently doing
nothing.

1. **`sessionCookie` is signed — and async.** Better Auth reads the
   session token cookie with `getSignedCookie` ONLY, so the
   server-session API's cookie must be `token.<HMAC signature>`.
   0.9.0 minted the raw token, which Better Auth refused (every
   bridge built on `createSessionFor().setCookie` or
   `authLinkServer.sessionCookie()` logged nobody in). The cookie is
   now built from the engine's own resolved context (secret, name,
   `Secure`/`SameSite`/`Path`/`Max-Age` attributes). **Type change:**
   `sessionCookie(token)` returns `Promise<string>` on
   `authLinkServer` and on the provider port — `await` it. A
   real-engine round trip (mint → setCookie → `getSession` resolves
   the user) pins the behaviour.

2. **`legacySessions` on the plugin now enforces agreement.** The
   plugin option never enabled anything — the provider ENGINE's
   `legacySessions` input is what honors legacy cookies. Wiring now
   throws `InvalidConfigError` when the plugin option is set but no
   engine declares a window, when the two disagree on `until` or
   `cookieNames`, or when a legacy cookie name collides with a
   current session cookie name. Engine-only configuration stays
   legal. If you set only the plugin option believing it bounded the
   window, move the window to `createBetterAuthEngine({
legacySessions })` (and keep the plugin option identical, if you
   want the assertion).

3. **`revokeAllForUser` revokes on every linked provider.** It used
   to walk only the first capable identity; a user linked to two
   providers kept the second provider's sessions. It now attempts
   every linked provider and throws if any fails.

4. **The provider login view actually renders.** The `loginView:
'provider'` registration was missing its `exportName`, so
   Payload's import map never resolved it (empty login page), and its
   provider link pointed at `/api/auth/sign-in`, which is not a
   Better Auth route. The view now registers as
   `@payload-auth-link/plugin/admin#ProviderLoginView` and signs in
   through Better Auth's own `POST /sign-in/email`; the break-glass
   local form is unchanged. **Apps enabling `admin: { loginView:
'provider' }` must regenerate the import map** (`payload
generate:importmap`) after upgrading — a stale map still renders
   an empty page.

5. **Stray debug output removed.** The server session API printed
   `DBG …` lines to stdout on every identity resolution; gone.

## 0.6.x → 0.7.0 (account controls on every strategy; provider-owned documents)

Three default-behaviour changes, all fail-closed. The full
credential-path matrix now lives in
[security-model.md](security-model.md).

1. **Suspension is enforced on every strategy, at request time.**
   Previously only the `auth-link` strategy checked `suspendedUntil`;
   a user with a local password (Payload's own `login` / local JWT /
   API key) kept working after being suspended. Now `beforeLogin`
   refuses the local sign-in (401), and a request-time gate on every
   collection and global refuses any request carrying a suspended
   account's local JWT or API key (401) — including `refresh-token`,
   and including GraphQL. Nothing to migrate; sites that suspended
   users get the behaviour the field always promised.

2. **`policies.requireMfaForRoles` now applies to local credentials.**
   Local sessions have no MFA proof, so a role listed in the policy is
   withheld from local-strategy sessions (JWT, API key) at request
   time — before access checks read the roles. Local login itself is
   NOT blocked; the session simply loses the gated role. The
   `/access` permission map is truthful for the users collection;
   host collections' maps can still overstate (their access functions
   are the host's) but no operation honors it.

3. **Provider-linked documents are provider-owned** (new default, new
   option `allowLocalCredentialsForLinkedDocs`, default `false`):
   once a document holds linked provider identities, local sign-in is
   refused (403) and the forgot/reset-password flow is refused (403,
   no token is issued) for it. A local password on such a document
   would bypass the provider's MFA, bans, rate limits, and
   revocation. Documents WITHOUT linked identities — operator
   accounts, imports not yet linked — keep local credentials and the
   recovery flow exactly as before. This affects the
   payload-auth migration runbook: an imported user's password works
   until their provider identity links; after that the provider owns
   the credential. Sites needing both credentials alive during a
   migration window set `allowLocalCredentialsForLinkedDocs: true`
   and remove it when the migration completes.

No schema changes; no backfill. The credential-path matrix test
(`integration-credential-paths.test.ts`) pins all three.

## 0.1.1 → 0.2.0

What changed in the database (and nothing else did — provider
collection shapes otherwise moved zero columns):

- **`users`** gains three optional governance fields: `phone`
  (text), `suspendedUntil` (date), `suspendReason` (text). All
  nullable and additive — safe on every adapter, every mode.
- **`aj-verification-tokens`** (Auth.js provider): `token` loses its
  standalone unique index; a new nullable unique `key` column
  identifies a token by its `(identifier, token-hash)` pair. This is
  the composite-key fix: the same OTP hash may now exist for two
  different identifiers. The `key` column is **nullable** — pre-fix
  releases shipped it `required`, which is what made upgraded
  databases unbootable (see below); 0.2.1+ accepts `NULL` keys and
  backfills lazily on write.
- **`ba-*` collections** (Better Auth provider): no shape change.

Verification tokens are **not** invalidated: existing rows keep
working (the adapter reads by `(identifier, token)` and tolerates
`NULL` keys). No data loss on any adapter.

**SQLite, dev-push (Payload `push: true`):** just boot the new
version. Adding a nullable column alters the table in place — no
data-loss prompt, no table rebuild. (0.2.0 exactly shipped `key` as
required; booting it hangs on drizzle's data-loss prompt and can
recreate the token table empty. Upgrade straight to 0.2.1+.)

**Postgres, dev-push:** same — the column adds in place and the
unique index swaps `token` → `key`. (0.2.0 exactly hung on the same
prompt; Postgres converged if you accepted, but the token table
emptied.)

**Production (migrations mode):** generate the migration yourself
(`payload.migrate:create`) and check it adds `key` as a **nullable**
column and drops the `token` unique index — `ADD COLUMN key TEXT`
without `NOT NULL`. On a non-empty table, a NOT NULL variant fails
outright (`column "key" contains null values`); a nullable one is a
no-loss step. See the [migrations recipe](#running-production-on-migrations-not-push).

**MongoDB:** schema drift cannot crash Mongo, but index lifecycle is
the trap: Payload's adapter never drops indexes, so the **stale
`token` unique index survives the upgrade** (silently keeping the
pre-0.2.0 "one row per token hash" constraint), and the added `key`
unique index builds in the background over rows without the field.
Fix with the idempotent reconciliation helper:

```ts
import { reconcileAuthJsMongoIndexes } from '@payload-auth-link/provider-authjs'

const report = await reconcileAuthJsMongoIndexes(payload)
// { status: 'reconciled', droppedStaleTokenIndex, backfilledKeys, keyIndex }
```

It backfills `key` (`JSON.stringify([identifier, tokenHash])`),
drops the stale `token` unique index, and reports (rather than
throws) when the `key` index build is still in flight. Run it once
per deployment after upgrading (idempotent; safe to re-run).
Already upgraded without it? The composite-key behavior silently
does not hold on your deployment until you run the reconciliation.

## 0.4.0 → 0.5.0 users, continued in 0.5.x → 0.6.0 (proof bound to the email)

Follow-up to the JIT-linking proof above: the `linkable` marker is now
bound to the email it was granted for (new `linkableEmail` field). The
proof holds only while the document email equals `linkableEmail`:

- Self-service email changes over REST on documents with linked
  identities are role-manager-only (stripped for non-managers), and
  self-service local passwords on plugin-managed documents are
  stripped — one document can no longer hold two independently owned
  credentials, and a local credential can no longer bypass Better
  Auth's MFA/bans/verification.
- The plugin's provider-email resync keeps the proof in step
  (repository `setEmail` moves both the email and the proof, with
  `overrideAccess`).
- Linking to a document that also holds a local password now warns
  (the hidden-field lookup that previously never fired is fixed).

**Backfill for existing `linkable: true` documents** (created by
0.5.0/0.5.1 without `linkableEmail`): set `linkableEmail = email` ONLY
where the email still matches the linked identity's email; treat
anything else as unproven (the admin users list shows which rows lack
the marker). Role managers can do it per user over REST; bulk
migrations via the Local API (see the migration runbook).

## 0.3.x → 0.5.0 (JIT-linking proof + users create/read defaults)

Two more fail-closed defaults on the users collection (see the
published advisory for the attack they close):

- **JIT linking requires proof of email ownership.** A verified
  provider identity is attached by email only to documents carrying
  the plugin's `linkable` marker (set automatically on
  plugin-managed and role-manager creates; role managers can toggle
  it) or, in that release, Payload's own verified flag (no longer
  proof since plugin 0.11.0). Documents created outside the plugin
  start unproven: their returning users are refused (401, with a
  logged reason) until the collision is resolved — the document
  renamed or removed, or the proof granted after a fresh
  verification of its current address (see "`_verified` is not
  linking proof" above). **Runbook note:** the payload-auth
  migration script marks imported users `linkable: true`.
- **Collection-level `create` defaults to role-manager-only** and
  **`read` to self + role managers** (no user enumeration) — both
  only where the host hasn't declared that access function itself.
  Hosts whose end users self-register through Payload REST/local
  forms (rather than through a provider) must declare
  `access: { create: ... }` or route registration through the
  provider.

Upgrade impact: default-behaviour change — non-managers can no
longer create users over REST or list other users; unproven
pre-existing documents are refused at JIT linking until marked.
Negative e2e specs cover the refusal, the proven/imported path, the
create block, and self-only listing on all six adapter/example
combos.

## 0.3.x → 0.4.0 (security default change)

The injected users-collection fields now fail closed
(security hardening). Previously, Payload's own defaults made every
authenticated user able to write every field of every user document —
including `roles`. The new default policy:

- **Writes** to `roles`, `phone`, `suspendedUntil`, `suspendReason`
  require the **role-manager roles** — the new `roleManagerRoles`
  option, defaulting to `['admin']`. If your configured `roles` have
  no `admin`, the plugin refuses to boot without an explicit
  `roleManagerRoles: [...]`. Editors holding a non-admin role must be
  named there or they lose the ability to edit roles in the admin
  panel.
- **Reads** of `suspendReason`, `suspendedUntil` and `identities` are
  role-manager only; `identities` writes are denied to REST and the
  admin panel entirely (the engine manages linking through the Local
  API, which is unaffected).
- The **admin panel** is no longer granted to "any signed-in user":
  the default grant is the role-manager roles. Declare
  `access: { admin: ... }` on your users collection to restore a
  wider policy — the plugin wraps your function with the
  impersonation deny and otherwise leaves it alone.
- Local-API writes (`overrideAccess`) — the plugin's engine paths and
  your own scripts — are never restricted by any of this.

If you depended on users editing their own profile fields, declare
those fields' access explicitly; the plugin never guesses a policy
for fields it did not inject. The negative behaviour is pinned by
`e2e/access.spec.ts` (non-admin escalation, admin-panel entry, field
stripping, manager writes) across all six adapter/example combos.

## 0.3.x → 0.4.0 (organization membership uniqueness)

The memberships collection gains a **compound unique index on
(user, organization)** (issue #21): two concurrent invite-accepts or
owner-bootstraps could previously both pass the check-then-insert and
land duplicate rows.

Upgrade impact:

- **Push mode (dev):** the new index is added on boot. Existing
  duplicate rows make the index build fail — dedupe first (keep the
  oldest row per `(user, organization)`), then boot.
- **Migrations mode:** generate the migration as usual; it must
  create the unique index AFTER your dedupe step. Creating a unique
  index over duplicates fails on SQLite and Postgres alike.
- Fresh installs are unaffected; the sequential duplicate checks
  remain (the index is the concurrency backstop, not the only guard).

Also in this line: `setEmail` now rewrites linked-identity rows that
carried the old address, so the admin view no longer shows a stale
identity email; `@payload-auth-link/next` exports
`checkAuthCookies(request, options)` — a composable form of the
optimistic middleware for apps that run their own `proxy.ts`
pipeline.

## 0.3.x → 0.4.0 (adopting existing roles fields; migration guide)

The plugin now **adopts** a compatible existing `roles` field on the
users collection instead of throwing: a Payload `select` with
`hasMany: true` whose options cover every configured role is taken
over — required-ness, the default, and the plugin's governed write
access are imposed; host options and labels survive. Incompatible
shapes fail at config time with the exact remediation, and
`rolesField: 'role'` remapping now works against an existing `role`
column. Coming from `payload-auth`? There is a runbook:
[migrating-from-payload-auth.md](migrating-from-payload-auth.md) — the
data move, the roles adoption, the `req.user` projection (it is the
session projection, not the full document), session/cookie policy,
and a script sketch.

Upgrade impact: config-time behavior — previously-throwing setups
with a compatible roles select now boot and adopt it; the adopted
field gains the role-manager write restriction (roleManagerRoles).

## 0.3.x → 0.4.0 (audible by default)

`authLink` now defaults to a **console logger** instead of a silent
one: session refusals (expired sessions, channels not admitted,
suspensions, provider errors, a session-shaped cookie that resolves
to nothing) and the impersonation audit print without
configuration. Consequences and opt-outs:

- To restore the old silence, pass `logger: nullLogger()` explicitly.
- Per-request "invalid session" residue (every logged-out page load
  hitting the session endpoint) logs at debug level, not warn —
  actionable refusals keep their warning, with reason, provider and
  channel.
- New `onAudit` option: a durable sink for impersonation audit
  events (called in addition to the logger). With an
  impersonation-capable provider, a silent logger and no `onAudit`,
  the plugin warns once at startup that audit events are dropped.

## 0.2.x → 0.3.0

Install-level changes — read before bumping:

- **`better-auth` and `@auth/core` moved from dependencies to
  peers.** The providers no longer install them for you. If you
  already import them (you almost certainly do — you configure the
  BA server or the Auth.js providers), add them explicitly:

  ```sh
  # Better Auth tree
  bun add better-auth@1.7          # validated band: >=1.7.6 <1.8.0
  # Auth.js tree
  bun add @auth/core@0.41          # validated band: >=0.41.0 <0.42.0
  ```

  Missing peers fail at install time with a clear "unmet peer" (npm)
  or auto-install-warn (bun) — not with a runtime module-not-found
  three frames deep. The narrow bands are the point: a fresh install
  can no longer resolve an upstream minor nobody validated. Widening
  is a compat patch away once the matrix proves the new version.

- **`payload` peers tightened to `^3.83.0 || 4.0.0-beta.0`.** 3.83.0
  is the bisected floor for the named-plugin and global-hook APIs the
  plugin uses; the v4 pin is the exact tested beta (no caret — v4
  canaries were silently inside the old range and broken).
- **Framework peers got honest floors:** `next` is now
  `^15.0.0 || ^16.0.0` (16 e2e-tested by the examples), and
  TanStack Start is `^1.140.2` (the first version with the
  `createMiddleware` types the adapter uses) with
  `@tanstack/react-router` `^1.170.0`.
- **Runtime version assertions** are live (see above). On a peer
  outside the band you get `UnsupportedVersionError` at boot —
  actionable, before any write.
- **Role-config safety:** removing a role from
  `authLink({ roles })` now stops granting it on the next session
  (stored values are filtered at read time), and the first boot
  after the change logs one aggregate warning naming the drifted
  values and affected user count. See the
  [role runbook](#changing-or-removing-roles) before trimming roles.

No database shape changes in this line: the collection snapshots are
byte-identical to 0.2.x (enforced by `bun run schema:check` from
here on — a PR that changes a shape must carry an `Upgrade impact:`
changeset section and an entry in this file, or CI fails).

## Rolling deploys and rollback (N and N−1)

The compatibility criterion, tested by the golden-DB suite on every
change: **the previous minor boots and serves core flows on the new
schema, and the new minor serves pre-migration rows.** Concretely,
during a rolling deploy or a rollback:

- 0.1.1 code on a 0.2.x database works — extra nullable columns are
  ignored, and old Auth.js token writes (`key` absent) are accepted
  by the nullable unique index. Rollback is data-safe.
- Caveat: an old pod cannot know fields it predates (e.g.
  `suspendedUntil`), so a suspended user keeps verifying on old pods
  until the rollout finishes. Finish rollouts promptly; that window
  is inherent to N/N−1.
- **Dev-push makes downgrades destructive** (Payload/drizzle prompts
  to delete the newer columns; accepting loses data, declining exits
  silently). Never roll back through a dev-push boot. Migrations
  mode boots old code read/write against the new schema safely
  (that is what the N−1 test proves).
- Schema changes follow expand → backfill → contract across two
  releases; a column that a previous minor cannot write against
  (NOT NULL without default, narrowed type) must never ship.

## Changing or removing roles

Roles are stored on user docs as plain slugs and validated for
**format** at the boundary, but grant only what the configured
`authLink({ roles })` allows (B11). When you remove or rename a
role, stored rows keep the old value until rewritten — so:

1. **Drain first.** Reassign every user holding the role to its
   replacement (admin panel or `payload.updateOne`) while the role
   is still configured.
2. **Then remove it** from `authLink({ roles })`.
3. **Boot and read the audit.** The first boot logs one aggregate
   warning — `N user doc(s) carry roles outside the configured set:
'editor' (2)` — if anything was missed. Sessions already stopped
   granting the removed role at that boot (reads filter it), and a
   user whose _only_ role was removed is denied a record entirely
   (never silently upgraded to the default role — same policy as
   corrupt roles).
4. Re-add the role to the config (temporarily) to drain properly if
   step 3 shows stragglers; clean rows keep the warning away on the
   next boot.

Renaming = add the new role, drain, remove the old one. The audit
runs on every boot (`onInit`) and costs one indexed query.

## Running production on migrations, not push

Dev-push (`push: true`) is for development: it makes destructive
choices interactively and makes downgrades lossy (above). Production
runs with `push: false` and explicit migrations:

1. Create the migration in your repo:

   ```sh
   payload.migrate:create   # or: bunx payload migrate:create
   ```

   Review the generated SQL before committing it. For the 0.1.1 →
   0.2.x move it must add `key` **nullable** (see above) and the
   optional governance columns — anything NOT NULL without a default
   is a bug in the migration, not in your database.

2. Run migrations as a deploy step, before new pods serve traffic:
   `payload.migrate` (or `bunx payload migrate`) in the release
   job. The expand→backfill→contract policy means migrations run
   cleanly while old-version pods still serve.
3. Keep the migration files in the repo — they are the record of
   how each release moves the database, and the artifact you attach
   to upgrade notes when you operate more than one environment.

The golden-DB tests (SQLite in `bun run check`; Postgres and Mongo
in the compat workflow) boot the previous release's seed under the
current code in both push and migrations modes, so a release that
would strand an upgraded database fails CI before it ships.

## 0.0.x → 0.1.0 (initial release)

First published line. No migration — but confirm before adopting:

- Packages are **ESM-only**. CJS `require()` of any entry (including
  `/cookies` subpaths) is unsupported; use ESM or dynamic import.
- The example's email-verification shortcuts
  (`requireEmailVerification: false`, immediate `emailVerified`
  stamps) are **local-dev-only**. Production must verify out-of-band.
- `payload.config.ts` collections for both providers are additive
  (`ba-*`, `aj-*`); the `users` extension adds `roles` +
  `identities` fields. No host migrations ship — your migration
  tooling owns schema changes (host-owned migrations only, per DNA).

## Session wire contract gains optional facts (PORT-4)

Additive only — no migration, and mixed versions keep working:

- **`SessionUser` and the plugin-level `Session` gain three optional
  fields**: `assurance` (`{ methods, mfa }`, how the session was
  proven), `actor` (`{ providerUserId }`, present only while an
  operator impersonates the user), and `organizationId` (the
  provider-native active tenant, when one is active). The session
  endpoint, the Payload auth strategy, the web verifier/`require*`
  helpers, and the React provider all carry them through.
- **Old payloads still parse.** A server that predates these fields
  simply omits them; clients see them as absent. Newer servers omit
  a field unless it is known — never `null`, never a fabricated
  default (a stray `null` for `actor`/`organizationId` is accepted
  and normalized to absent).
- **`'unknown'` assurance is data, not absence.** When the provider
  reported assurance but cannot tell the method or MFA state, the
  values serialize as `'unknown'`. Treat absent and `'unknown'`
  alike in policy: neither satisfies a requirement (fail closed) —
  but they stay distinguishable for diagnostics.
- **Malformed optional facts degrade, never nuke the user.** The
  client wire parser ignores unknown keys inside
  `assurance`/`actor` (forward compatibility with newer servers)
  and degrades a present-but-invalid optional
  fail-closed-for-policy (`assurance` to `'unknown'`,
  `actor`/`organizationId` to absent); core identity fields
  (`id`, `email`, `roles`) stay strict. An impersonation marker
  still cannot be laundered away server-side: authorization and
  audit use the plugin's own fail-closed extraction, where a
  present-but-malformed `actor` on `req.user` still denies and is
  audited as `actorKind: 'malformed-actor'`.

## Channel admission and impersonation completion (CAP-13a, CAP-8b)

- **`authLink({ admitChannels })` gates session channels.** It
  defaults to `['cookie']`: a live provider session presented on any
  other channel (`bearer`, `api-key`, `device`) is refused at
  verification with the typed `ChannelNotAdmittedError` (401),
  before any linking. Both shipped adapters report `cookie`, so
  existing behavior is unchanged. CSRF is unchanged too:
  state-changing endpoints still always require CSRF proof.
- **`Session.actor` and `SessionUser.actor` are now resolved.** The
  plugin looks the impersonating operator up by provider identity:
  a linked operator appears as
  `{ kind: 'payload-user', providerUserId, userId }` with the
  operator's Payload user id. An operator with no linked Payload
  user stays explicit: `{ kind: 'provider-only', providerUserId }`
  — fail-closed (the session still verifies and is audit-logged,
  but the provider id is never presented as a Payload id, and the
  unresolved state is logged as a warning). `parseSessionUser`
  accepts the legacy `{ providerUserId }` form and normalizes it to
  `provider-only`. `ProviderSession.actor` keeps the provider form.
- **Impersonated Payload operations are audited.** The plugin adds
  a `beforeOperation` hook to every collection and global that logs
  `impersonated operation` through `LoggerPort` with actor, target,
  operation, collection/global, and document id where named.
- **Impersonation is restricted by default (D5).** On the users
  collection the plugin now denies admin-panel access and writes to
  the roles field while an actor is present; reads are unaffected.
  For your own collections, `denyWhileImpersonating(ops?)` (plugin
  export) builds a matching `access` map — default denies `admin`,
  `create`, `update`, `delete`, and `unlock` while impersonating
  and allows reads — or gate on `isImpersonating(req)` inside your
  own access functions (fail-closed; `impersonationActorFromRequest`
  is for attribution only and returns `null` for a malformed actor
  that still denies).

## Hardening in the first release line (review backlog)

Behavior that tightened before first publish. Each change fails
closed, and none needs a data migration:

- **`authLink({ secret })` is deprecated and ignored.** Nothing in
  the plugin signs or encrypts: provider sessions are protected by
  the provider's own secret, and Payload auth by Payload's `secret`.
  The option stays optional so existing configs compile; delete it.
  `validateStartupConfig` (core) no longer accepts a `secret` key.
- **`safeRedirectPath` refuses sign-in and API destinations.** It
  falls back when the destination is the sign-in page (default
  `/sign-in`) or sits under `/api`. Pass
  `{ signInPath, apiPrefix }` to match custom mounts, or
  `{ signInPath: null }` where landing on sign-in is legitimate. It
  moved to core; `web`, `next` and `tanstack-start` re-export it
  unchanged.
- **`SignOutButton` narrows `redirectTo`** through
  `safeRedirectPath`. Off-origin and API destinations go to `/`.
- **`requireRoles` validates its role list first.** An invalid role
  (e.g. `'Admin'`) throws `InvalidRoleError`, and an empty list
  throws `InvalidConfigError`. Use `requireSessionUser` for "any
  signed-in user".
- **Wiring rejects illegal cookie attributes.** Provider session
  cookie names must be RFC 6265 tokens (checked at registration).
  Cookie `Domain`/`Path` values containing `;`, `,`, whitespace or
  control characters throw at serialization.
- **Auth.js `authorize` lowercases the email** exactly like
  registration, so `User@X.com` signs in. A corrupt stored
  `emailVerified` throws `AdapterMappingError`, and a gapped session
  chunk set is a failed read, never a joined token.
- **Clocks must be synchronized.** Session expiry has no skew
  leeway (see concepts).

## Future: WorkOS / Clerk adapters (post-v1)

Reserved registry ids, no packages yet. When they land they will be
new optional dependencies (`provider-workos`, `provider-clerk`)
following the same engine → port → collections shape — adopting one
is additive to the plugin options, never a rewrite.
