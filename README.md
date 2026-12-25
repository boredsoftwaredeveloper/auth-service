# auth-service

Identity provider for the boredsoftwaredeveloper services: an OAuth2 / OpenID Connect authorization server built on
Spring Authorization Server. It issues the ES256-signed JWTs (access and refresh tokens) that `api-gateway` relays and
that `profile-service` and `stream-service` validate.

There is no server-rendered UI. The login screen is an Angular route (`/login`) in `homepage-client`: an unauthenticated
`/oauth2/authorize` request is redirected there, the form posts to `POST /login` here with the CSRF token (fetched from
`GET /api/csrf`) in the `_csrf` field, and Spring then continues the saved authorize request. The app, the gateway and
this service must share one registrable domain (the cookies are same-site), so a domain move changes all three together.

Status: authorization server, token signing, client registration, sign-up with email verification, and account lockout
are in place. Password reset, a real email provider, refresh-token reuse detection and federated login follow in later
phases.

## Configuration

| Variable | Purpose |
|---|---|
| `AUTH_ISSUER` | Public base URL; the `iss` claim and OIDC discovery use it |
| `FRONTEND_URL` | Angular app base URL (hosts `/login`) |
| `GATEWAY_BASE_URL` | api-gateway base URL; `bored-web` redirect URI is `<this>/login/oauth2/code/bored` |
| `CSRF_COOKIE_NAME`, `SESSION_COOKIE_NAME` | Cookie names, default `__Host-XSRF-TOKEN` / `__Host-SESSION` (host-only, `Secure`, `Path=/`, so sibling subdomains cannot overwrite them). Browsers only accept `__Host-` cookies over https, so the `local` profile switches to `XSRF-TOKEN` / `SESSION` for plain-http runs |
| `JWT_KEY_CURRENT` / `JWT_KEY_PREVIOUS` | PKCS#8 PEM of the EC P-256 signing key (previous only during a rotation) |
| `BORED_WEB_CLIENT_SECRET` | Secret of the `bored-web` client; stored hashed |
| `SUPABASE_DB_HOST`, `AUTH_DB_USER`, `AUTH_DB_PASSWORD` | Postgres access as the dedicated `auth_svc` role, schema `iam` |
| `DB_SSL_MODE`, `DB_SSL_ROOT_CERT` | Default `verify-full` against the bundled Supabase root CA (`certs/supabase-ca.crt`); `SPRING_PROFILES_ACTIVE=local` switches to `sslmode=disable` for a local Postgres |
| `MAIL_ENABLED`, `MAIL_FROM` | Send real email through Brevo; `MAIL_FROM` must be on a domain authenticated in Brevo (default `no-reply@boredsoftwaredeveloper.xyz`) |
| `BREVO_SMTP_USER`, `BREVO_SMTP_KEY` | Brevo SMTP login and key (`smtp-relay.brevo.com:587`, STARTTLS) |
| `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET` | Sign-in with Google / GitHub. A provider is on only when both of its values are set (see [Sign in with Google and GitHub](#sign-in-with-google-and-github)); the ids are public, the secrets come from Secret Manager |

Data lives in schema `iam` (not exposed through the Supabase Data API). Flyway history table: `flyway_schema_history_auth`.

## Account API (used by the Angular app)

JSON under `/api`, public, CORS-enabled for the app origin. State-changing calls need the CSRF token: fetch it with
`GET /api/csrf` and send it in the `X-XSRF-TOKEN` header (the matching `HttpOnly` cookie is attached by the browser).
They must also come from the app's origin: a foreign `Origin` (or a cross-site `Sec-Fetch-Site`) gets a 403.

| Endpoint | Result |
|---|---|
| `GET /api/csrf` | 200 `{headerName, parameterName, token}` and sets the `__Host-XSRF-TOKEN` cookie; never cached |
| `POST /api/register` `{email, password}` | 202 whether or not the address is taken (no user enumeration); 400 for invalid input, a password outside 12-128 characters, or a breached password |
| `POST /api/verify-email` `{token}` | 204; 400 for an unknown, expired or already used link |
| `POST /api/verify-email/resend` `{email}` | 202, always |
| `POST /api/forgot-password` `{email}` | 202, always: the same answer for an unknown, unverified, social-only or disabled account (see [Password reset](#password-reset)) |
| `POST /api/reset-password` `{token, password}` | 204; 400 for an unknown, used or expired link, or a password the rules refuse (the link then stays usable) |

Five wrong passwords lock an account for 15 minutes (`bored.auth.accounts.*`); the counters are updated under a row lock, so
parallel attempts are all counted. Accounts cannot sign in until the email address is verified: the check runs only after
a correct password, so a wrong password gets the same generic error as an unknown address, and a correct one is sent
to `/login?error=unverified`. Registering an address that is still unverified replaces the earlier password and sends
a fresh link, so nobody can pre-register someone else's address and keep the account. A sign-in that was not started by
an OAuth authorize request (the login popup opened directly) is sent to the gateway's `/oauth2/authorization/bored`, which
starts the authorization-code flow and comes straight back with a code; a saved authorize request is always continued
first.

Verification emails are sent asynchronously after the transaction commits (Spring `@TransactionalEventListener` +
`@Async`), so mail latency cannot reveal whether an address is new, and a delivery failure never fails the request.
With `MAIL_ENABLED=true` they go out through Brevo's SMTP relay using Spring's `JavaMailSender`; otherwise
`LoggingEmailSender` only writes the link to the log at DEBUG level (local profile), so it never reaches production logs.
The SMTP connection verifies the relay's certificate and host name.

### Password reset

`POST /api/forgot-password` always answers `202` with the same body, whether or not the address has an account, and the
email goes out after the commit (like the verification email), so neither the answer nor its timing says who is
registered. Only an `ACTIVE` account is sent a link; a disabled or locked one gets nothing. An account that never
verified its address can reset too: the link proves the mailbox, so using it also verifies the address and replaces any
password a squatter set. An account that signs in only with Google or GitHub gets its first password this way.

The link is `<frontend>/reset-password?token=...`: 256 random bits, only the SHA-256 stored (`email_token`, purpose
`RESET_PASSWORD`), valid for `bored.auth.accounts.reset-ttl` (24 hours), usable once (the row is locked while it is
redeemed, so two parallel submissions cannot both win), and asking again replaces any link that was still unused. A
password the rules refuse (length, breached-password check) is a `400` and leaves the link usable; an unknown, used or
expired link, or one for an account that is no longer active, is the same `400` "invalid or has expired".

A reset ends everything the old password opened:

- **Token sessions.** The account's authorizations are deleted (no refresh token works any more) and each session id is
  denylisted (`/api/revoked-sessions`), so access tokens already issued are refused by the resource servers within about
  half a minute. This is `SessionRevocationService`, the same two steps taken when a refresh-token replay reveals theft.
- **Login cookies on the auth server.** These live in Redis without an index, so they cannot be listed per user. Instead
  every sign-in (the form, Google, GitHub) records its moment in the session (`AuthenticatedAtStrategy`), the reset sets
  `user_account.password_changed_at`, and `PasswordChangedFilter` (on both security chains) ends a session whose sign-in
  came before that moment: the request carries on as anonymous, so an authorize request goes to the login page. The
  moment of sign-in is used, not the moment the session was created: a session can start before the reset and be signed in
  after it. The value is cached for 30 seconds per instance (`PasswordEpochs`), so a normal request costs no database read;
  the instance that handled the reset evicts it after the commit, another instance notices within 30 seconds. A session
  from before the feature existed has no recorded moment and is ended on the first request after that account's first reset.
- The failure counter and any lock from wrong passwords are cleared, and the owner gets a "your password was changed" email.

Limits worth knowing: the reset link is valid for 24 hours, which is long (a shorter `reset-ttl` is safer; the link is
single-use and newest-only, and the owner is told by email whenever a password changes); the gateway's own session (the
`__Host-SESSION` cookie on the API host) is not listed either, but it holds only tokens, which the reset has just revoked,
so it is signed out at its next refresh; and email delivery depends on Brevo (a failure is logged as a warning and is
silent to the user by design, so the user can simply ask again). The service logs the account id of each request and
reset, never the email address; these lines become audit events when the audit framework exists.

### Rate limits

Per caller address (`bored.auth.rate-limit.*`): `POST /login` 10 per minute, `/api/register` 5 per
hour, `/api/verify-email/resend` 5 per hour, `/api/verify-email` 30 per hour, `/api/forgot-password` 5 per hour,
`/api/reset-password` 30 per hour, and starting a Google or GitHub sign-in
(`/oauth2/authorization/*`, any method) 20 per minute. A blocked login post or provider sign-in start is redirected to
`/login?error=throttled`; the JSON endpoints answer `429` with `Retry-After`. The filter runs before the CSRF and origin
checks. Each account also receives at most 3 follow-up verification emails per hour (resends and re-registrations)
and 3 reset emails per hour, so nobody can mail-bomb an address or use up the daily Brevo quota.

Counts are kept in two tiers (`TieredRateLimiter`). Each instance counts in memory first; an instance never counts more
than all instances together, so a local refusal is always correct and costs no Redis call. Requests that pass go on to
the shared Redis count (`RedisRateLimiter`, one atomic Lua script per call), so all Cloud Run instances see one number
and deploys no longer reset it. Redis is used only when `REDIS_HOST` is set and `SPRING_AUTOCONFIGURE_EXCLUDE` is empty
(Cloud Run sets both, plus `REDIS_PORT`, `REDIS_SSL_ENABLED` and the `REDIS_PASSWORD` secret); otherwise it is memory only.
Redis also holds the login sessions (see below); apart from those it holds only these counters, under hashed keys
`rl:<rule>:<hash of the caller>` that expire with their window.
If Redis is slow (3 s timeout) or down, the instance's own limits apply and Redis is skipped for 30 seconds, so
limits degrade to per-instance and never to "none".

The caller address is the **last** `X-Forwarded-For` entry (the one Cloud Run's front end appended; earlier entries are
client-controlled), counted with `trusted-proxy-hops` (1). Spring's forwarded-header filter would strip that header
and set the remote address from the *first* entry, so `ForwardedHeaderConfig` records the raw header first.

### Login sessions

The auth server's own browser session (the `__Host-SESSION` cookie: the saved authorize request, then the signed-in
user, between the Angular form post and the redirect back to `/oauth2/authorize`) is a Spring Session. With Redis
switched on (see above) it lives there, under keys `auth:session:sessions:<id>`, and expires with
`server.servlet.session.timeout` (30 minutes idle). The gateway keeps its sessions in the same Redis under the default
`spring:session` namespace, so the two never mix. The default (non-indexed) repository is used because it never calls
`CONFIG`, which Upstash blocks, and nothing looks sessions up by user. Without Redis (local runs and most tests) Spring
Boot, which prefers Redis whenever it is available, uses the `SPRING_SESSION` tables in the database instead. Either way
the cookie is written by Spring Session, which honours `X-Forwarded-Proto`, so it is `Secure` behind Cloud Run's TLS
termination (`CsrfCookieIT`); Tomcat's own sessions would not be, and browsers reject a `__Host-` cookie without `Secure`.

Redis is therefore a sign-in dependency: if it is down or over its monthly command quota (500,000 on the Upstash free
plan), sign-in fails. Setting `SPRING_AUTOCONFIGURE_EXCLUDE` to the two Redis auto-configurations listed in
`application.yml` moves sessions back to the database and the rate limits to memory without a code change (sessions in
progress start again); clear it to switch Redis back on. `RedisSessionFlowIT` runs the whole authorization-code flow
against a Redis container.

### Sign in with Google and GitHub

Off until a provider has both halves of its credentials (`GOOGLE_CLIENT_ID` + `GOOGLE_CLIENT_SECRET`, `GITHUB_CLIENT_ID` +
`GITHUB_CLIENT_SECRET`). With none set the endpoints do not exist (`SocialLoginDisabledIT`), and a provider with only one
half stays off (a plain property condition would count an empty variable as set). The Angular login page links to
`<issuer>/oauth2/authorization/google` (or `github`); the provider authenticates the person and sends the browser to
`<issuer>/login/oauth2/code/<provider>`, which is the callback to register with the provider. It is built from
`AUTH_ISSUER`, not from the incoming request, so it is always the registered address.

Which account a provider sign-in belongs to (`SocialLoginService`):

1. An identity that is already linked (`iam.federated_identity`, keyed by the provider and the provider's own id for the
   person, never the email) signs in as its account, even if the address at the provider has changed.
2. Otherwise the provider must vouch for the address: `email_verified` in Google's ID token, or the primary address GitHub
   marks as verified (read from `/user/emails`; the public profile email is ignored). A missing or unverified address is
   refused and nothing is stored.
3. An existing active account with that address gets the identity linked. If nobody had verified that address, the account
   becomes verified and **its password is removed**: whoever registered the address with a password only they know must
   not keep access (the same reasoning as re-registration above).
4. With no account for the address a new one is created, with the `USER` role only and no password.

A disabled or locked account never signs in this way. A temporary lock from wrong passwords does not apply: it guards
password guessing, and this sign-in uses no password. Every refusal ends on `/login?error=sso`, the same page and
message whatever the reason, so it never shows which accounts exist (the reason is only logged), and the session is
ended.

After that the session is what a password sign-in leaves: a plain Spring `User` named by the account id, so token
issuing and logout work unchanged, plus an `AMR_FED` marker that makes tokens carry `amr: ["fed"]` instead of
`["pwd"]`. The provider's own access token is used once to read the profile and then dropped. `SocialLoginFlowIT` runs
the real flow for both providers against a stand-in (`FakeOAuthProvider`), including the account rules, refresh and
logout.

Setup: a Google Cloud OAuth client (type web application, consent screen published with the scopes `openid`, `email` and
`profile`) and a GitHub OAuth App, each with the callback above. Put the ids in the environment and the secrets in
Secret Manager.

## Refresh-token reuse and session revocation

Refresh tokens rotate (`reuseRefreshTokens(false)`). `ReuseDetectingAuthorizationService` records the SHA-256 of every
token that is rotated out (`iam.consumed_refresh_token`). If such a token is presented again:

- within `bored.auth.tokens.refresh-grace` (10 s) it is simply refused (`invalid_grant`): two requests refreshing at the
  same moment is a race, not theft, and the session keeps working;
- after that the authorization is deleted and its session id is denylisted, so neither the thief nor the owner can
  refresh again.

`iam.revoked_session` is the denylist (the `sid` claim of access tokens, kept for 16 minutes: the access-token
lifetime plus skew). `GET /api/revoked-sessions` returns the active ids as `{"sids": [...]}`; it is public because the
ids are random identifiers that say nothing about who the session belonged to, and it may be cached for 5 seconds.
Resource servers poll it (common-lib validator) so a revoked session is refused everywhere within about 30 seconds.
Logout, account disabling and role changes will call `RevocationService.revokeSession` as well. An hourly job purges old
rows.

## Run

```bash
./gradlew clean check      # tests + JaCoCo coverage gate (90%); integration tests need Docker (Testcontainers)
```

Requires Java 21. Shared code comes from `common-lib` (GitHub Packages, version in `gradle.properties`); bump PRs are
opened automatically on each common-lib release. Locally, set `gpr.user` / `gpr.key` or run `publishToMavenLocal` in common-lib.

## Code quality

- **SonarQube Cloud** analyses `master` and every pull request automatically (Automatic Analysis, through its GitHub app).
  The `SonarCloud Code Analysis` check is required on `master`, so a failing quality gate blocks the merge.
  Test coverage is enforced in CI by the JaCoCo gate (90%) inside `./gradlew check`, not by Sonar.
- **CodeRabbit** reviews pull requests using the organization's central config in
  [boredsoftwaredeveloper/coderabbit](https://github.com/boredsoftwaredeveloper/coderabbit).

## Layout

```
src/main/java/dev/bored/auth/        application + config
src/test/java/dev/bored/auth/        tests
.github/workflows/ci.yml             build + test on every push and pull request
Dockerfile                           multi-stage image, port 8083
```
