# Architecture

This document describes the runtime architecture for LiteLogin: a multi-tenant OAuth 2.1 / OpenID Connect identity provider built on AWS Lambda and DynamoDB. The tables, keys and access patterns are specified in [Datamodel.md](Datamodel.md).

This repository contains:
- the identity provider itself
- the background jobs it depends on
- a basic admin API
- the `litelogin` CLI, which calls that API

## Goals

- **Serverless.** There are no servers or containers to manage, and costs scale with requests (close to zero when idle).
- **Multi-tenant.** Many orgs, clients and login hosts share one deployment. Each request is scoped to a tenant by the login host it arrives on.
- **Low latency.** Every request is a handful of single-item DynamoDB reads. Configuration reads are cached in memory.
- **Secure by default.** Signing keys never leave KMS and every stored credential is hashed. Sessions, authorization codes and refresh tokens are revoked immediately. Access tokens that were already issued stay valid until they expire (see [Revocation guarantees](#revocation-guarantees)).

## Components

```mermaid
flowchart LR
    Browser["Browser"]
    RP["Relying party (backend)"]
    CLI["litelogin CLI"]

    subgraph Edge
        CF["CloudFront + WAF"]
    end

    subgraph Compute
        AuthFn["Auth Lambda"]
        AdminFn["Admin Lambda"]
        Worker["Worker Lambda"]
        Rotate["Key rotation Lambda"]
        ConsoleFn["Console Lambda (optional)"]
    end

    subgraph Data
        Config[("Config table")]
        Session[("Session table")]
    end

    KMS["KMS (signing keys)"]
    SES["SES (email)"]
    SQS["SQS (job continuation)"]
    Sched["EventBridge Scheduler"]

    Browser --> CF
    RP --> CF
    CF -->|"login hosts"| AuthFn
    CF -->|"console host"| ConsoleFn
    ConsoleFn --> Config
    ConsoleFn --> Session

    AuthFn --> Config
    AuthFn --> Session
    AuthFn -->|"Sign"| KMS
    AuthFn --> SES

    CLI -->|"SigV4 (IAM)"| AdminFn
    AdminFn --> Config
    AdminFn --> Session
    AdminFn --> SES

    Config -->|"DynamoDB Streams"| Worker
    Worker <--> SQS
    Worker --> Config
    Worker --> Session

    Sched -->|"reconciler"| Worker
    Sched --> Rotate
    Rotate --> KMS
    Rotate --> Config
```

| Component | Responsibility |
| -- | -- |
| CloudFront | TLS termination for default and custom login hosts, WAF, forwarding the viewer's host to Lambda, and caching discovery and JWKS responses |
| AWS WAF | Rate limiting per IP on credential endpoints, AWS managed rule sets, optional bot control |
| Auth Lambda | Every browser-facing and OIDC endpoint (see [Endpoints](#endpoints)) |
| Admin Lambda | Basic management API for orgs, pools, clients, login hosts and users (see [Admin API](#admin-api)), on its own function URL with IAM authentication |
| `litelogin` CLI | Command-line client for the admin API, including bootstrapping a new deployment |
| Worker Lambda | Background jobs (revocation cleanup, pool deletion, custom domain onboarding and removal). Config table changes start them; a scheduled reconciler retries any that stall. |
| Key rotation Lambda | Signing key rotation on a schedule (see "Rotate signing keys" in the data model) |
| Console Lambda | The optional admin console, on its own CloudFront distribution (see [Admin console](#admin-console)) |
| DynamoDB | Config table (orgs, clients, pools, users, hosts, keys) and Session table (sessions, codes, refresh tokens, one-time tokens) |
| DynamoDB Streams | Change feed on the Config table that triggers the Worker Lambda, whether the change came from the Auth Lambda or the Admin Lambda |
| KMS | Asymmetric RSA signing keys. Private keys never leave KMS. |
| SES | Verification, password reset and email change messages |
| SQS | Continuation queue for jobs too large for one invocation (e.g. deleting a large pool), with a dead-letter queue |
| EventBridge Scheduler | Triggers key rotation and the Worker's reconciler |

## Request routing

### Login hosts and TLS

- **Hosts belong to orgs.** Every org has a default host, `{label}.login.example.com`, created with it; it can add custom hosts. A host serves one user pool, and the org's clients on that pool can be put on it. A host is the sign-on boundary: its sessions, session lifetimes and choice of identity providers are shared by every client on it, while each client keeps its own redirect URIs, scopes, grants, PKCE setting, token lifetimes and credentials (Datamodel.md, Decision 8). Who can register and whether passkeys are on are the pool's, the same on each of its hosts (Decision 10). Pages, emails, passkeys and authenticator apps show the org's name; hosts have no theme yet.
- **Default hosts** (`*.login.example.com`) are served by one CloudFront distribution with a wildcard ACM certificate.
- **Custom hosts** (e.g. `login.acme.com`) need a certificate each. Use CloudFront's multi-tenant distributions (CloudFront SaaS Manager): each custom host becomes a distribution tenant with its own managed certificate. The customer adds one CNAME, to the routing endpoint of the connection group that serves the tenants. The certificate is validated over HTTP through that CNAME (CloudFront serves the validation token), so certificate validation doubles as the domain-ownership check. The multi-tenant distribution serves requests just as the default hosts' distribution does: same origin, origin secret, policies, host function and WAF. Custom hosts are optional: a deployment can leave out the multi-tenant distribution (`custom_hosts = false`, as Lean does), and then the Admin API refuses to add them.
- **When a custom host is verified:** the host becomes `verified` only when both checks pass: the certificate has been issued, and the CNAME resolves to LiteLogin. A valid certificate alone doesn't prove that traffic will route correctly.
- **Removing a custom host:** only a host with no clients left can be removed (an org's default host can't be). It's set to `removing` and stops serving within the config cache's lifetime (30 seconds). The Worker then disables its CloudFront tenant, deletes it once the change has deployed (the reconciler calls back for that), deletes its managed certificate (CloudFront leaves it behind once it's no longer in use), and deletes the host items last, so a failed removal can't leave orphaned resources behind.
- Before relying on it, check the per-account limits on tenants and certificates against the expected number of custom domains.

### Forwarding the login host

The data model resolves every request from its host. Lambda never sees the viewer's `Host` header directly, so:

1. A CloudFront Function on viewer request copies the normalized `Host` into `x-litelogin-host`, overwriting any value the viewer sent.
2. The Auth Lambda reads the host only from `x-litelogin-host`, and never from `Host` or `X-Forwarded-Host`.

### Origin: Lambda function URLs

- **Origin:** CloudFront forwards to Lambda function URLs. API Gateway would add cost and latency without adding anything we need, because routing happens inside the function and WAF runs at CloudFront.
- **Why not OAC:** CloudFront Origin Access Control isn't used here. With OAC, function URLs require the viewer to send a SHA-256 hash of every POST body, and browsers submitting login forms don't.
- **Locking down the URLs:** function URLs use `AuthType: NONE`. CloudFront adds a secret origin header (`X-Litelogin-Origin-Secret`), and the Lambda rejects any request without it, so the function URL can't be called directly to bypass WAF.
  - Terraform generates two secrets, `a` and `b`, and CloudFront sends the active one. The Lambda accepts both, so the secret rotates without downtime: replace the inactive secret, deploy, switch `active_origin_secret` to it, and deploy again.
  - The Lambda's environment holds only the secrets' SHA-256 hashes, so its configuration doesn't hold anything that lets you call it directly.
  - The secret isn't in Secrets Manager. CloudFront's origin configuration holds it in plain text anyway, and refreshing a Secrets Manager secret value needs `GetSecretValue`, which the read-only plan role doesn't have.

### Caching at the edge

| Path | CloudFront cache |
| -- | -- |
| `/.well-known/openid-configuration` | 5 minutes, keyed on host |
| `/.well-known/jwks.json` | 5 minutes, same response for every host |
| `/token`, `/userinfo` | Not cached (responses are `no-store`). CloudFront forwards `Authorization` only as part of a cache key, so these paths have a cache policy that includes it. |
| Everything else | Not cached; cookies, query strings and the headers the Lambda uses are forwarded |

## Endpoints

All of these are served by the Auth Lambda on every login host.

| Endpoint | Method | Purpose |
| -- | -- | -- |
| `/.well-known/openid-configuration` | GET, OPTIONS | Discovery; `issuer = https://{host}` |
| `/.well-known/jwks.json` | GET, OPTIONS | Public signing keys |
| `/authorize` | GET | Start authorization; reuse the session or show login |
| `/login` | GET, POST | Login form |
| `/register` | GET, POST | Registration form (if the pool's `registration_enabled`) |
| `/verify-email` | GET | Confirm an email verification link |
| `/password/forgot` | GET, POST | Request a password reset |
| `/password/reset` | GET, POST | Complete a password reset |
| `/token` | POST, OPTIONS | Authorization code and refresh token grants |
| `/userinfo` | GET, POST, OPTIONS | User claims for an access token |
| `/logout` | GET, POST | RP-initiated logout |
| `/account/*` | GET, POST | Signed-in user: change password, change email (confirmed by a link to the new address), list sessions, sign one out, sign out everywhere; list, rename and remove passkeys |
| `/passkey/login/options`, `/passkey/login` | POST | Sign in with a passkey (if the pool's `passkeys_enabled`) |
| `/passkey/register/options`, `/passkey/register` | POST | Signed-in user: add a passkey |
| `/federation/start?idp=…` | GET | Start signing in through one of the host's identity providers: redirect to the provider |
| `/federation/callback` | GET | Return from the provider: exchange the code, then sign the user in or up |

**CORS:**
- `/.well-known/*` is public and allows any origin.
- `/token` and `/userinfo` allow only the origins in the request's client's `allowed_origins`. These are configured separately from `redirect_uris`, because a redirect URI isn't an origin (native apps, for example, use custom schemes).
- Preflight `OPTIONS` requests carry no `client_id`, so they're allowed for the `allowed_origins` of every client on the login host. The response to the request itself then allows only its own client's origins. Requests from any other origin get no CORS headers.

The admin API is served separately by the Admin Lambda (see [Admin API](#admin-api)). It isn't reachable on login hosts.

### Passkeys

Passkeys (WebAuthn) are an extra way to sign in; users keep their passwords. A pool turns them on with `passkeys_enabled`. Ceremonies are verified by `github.com/go-webauthn/webauthn`.

- **Relying party:** the login host itself, e.g. `login.acme.com`. A passkey works only on the host it was made on, so one made on an org's default host doesn't work on its custom domain. Sharing a parent domain would let one org's pages ask for passkeys made on another's.
- **Options:** discoverable credentials (resident keys) are required, so sign-in needs no email first. User verification is required, so the device's biometric or PIN makes a passkey sign-in two factors in one step. Attestation isn't requested.
- **Script:** the login and account pages, when the host allows passkeys, carry one small embedded script, allowed by the CSP's nonce (`script-src 'nonce-…'; connect-src 'self'`). Other pages, and hosts without passkeys, have no `script-src`. Without JavaScript the pages work as before, password only.
- **Endpoints:** the script posts forms (with the CSRF token) to `/passkey/*` and gets JSON back. Each ceremony has a challenge that lasts 5 minutes and works once.
- **Adding one:** needs a sign-in within the last 10 minutes, or the password, so a stolen session can't add the thief's passkey. The user is emailed whenever a passkey is added. A user can have up to 20.
- **Signing in:** the passkey's user handle is the user ID. The user must be in the host's pool, active, and verified if the pool requires it. The password lockout doesn't apply. A signature counter that goes backwards (other than 0, which synced passkeys always report) is refused as a possible clone.
- **`amr` and `acr`:** a passkey sign-in is `amr` `["pop", "user", "mfa"]` and `acr` `phr`. `pop` is proof of possession of a key (OpenID EAP ACR Values 1.0), which leaves open whether the key is in hardware: without attestation LiteLogin can't tell. `user` and `mfa` are RFC 8176: user verification is required and checked, so the device and the biometric or PIN that unlocks it are two factors. `phr` (phishing-resistant) is the same register's `acr`. Sessions, codes and refresh families recorded before this say `hwk` or `swk` instead, and tokens issued from them say `["pop", "user", "mfa"]`.
- **Removing one** signs the user out everywhere else (it increments `auth_version`), since sessions and tokens aren't linked to the passkey they came from, and the usual reason is a lost device.

### Two-factor sign-in

Users can turn on two-factor sign-in with an authenticator app (TOTP, RFC 6238). A password sign-in then also takes a code from the app, or one of the user's recovery codes. A passkey sign-in already takes two factors (the device, and the biometric or PIN that unlocks it), so it doesn't ask for a code.

- **Parameters:** HMAC-SHA-1, 6 digits, a 30-second step, a 160-bit secret: what every authenticator app supports. Apps that don't support other values ignore them and show wrong codes, so none is configurable. One step either side of the current one is accepted, for clock drift.
- **Each code works once:** the TOTP item records the last step a code was accepted for, and a code is accepted only for a later one, with a conditional write.
- **The secret** is the one credential LiteLogin must read back, so it's encrypted with its own KMS key, which only the Auth Lambda may use, bound by the encryption context to the user. The local development server uses AES-GCM with a fixed key.
- **Setting it up** is on the account page. Like adding a passkey, it needs a sign-in within the last 10 minutes or the password. The page shows a QR code (inline SVG, drawn on the server: no script and no image request) and the key as text; one code from the app turns it on. That ends the user's other sessions, which signed in without it, and this browser gets a new session that counts as two-factor. The user gets 10 recovery codes, shown once, and an email.
- **Recovery codes** are 120 random bits each, stored as SHA-256 hashes (a slow hash is needed only below 112 bits, NIST SP 800-63B-4), and each works once.
- **Signing in:** a correct password doesn't start a session. It starts a pending sign-in (`MFA#`, named by a `__Host-` cookie, 5 minutes) and goes to `/login/2fa`, which takes the app's code or a recovery code; only then does the session start, and the browser continues to the pending `/authorize` request. The pending sign-in ends if the user is disabled, signed out everywhere or has their password reset in between.
- **Wrong codes:** 5 end a sign-in. 10 in a row, across sign-ins, pause the second step for 15 minutes, and the user is emailed: whoever is trying has their password. Every sign-in needs the password, so the account-wide count is what bounds guessing; the WAF's rate limit on `/login` covers `/login/2fa` too. A recovery code used to sign in is emailed about, with how many are left.
- **Sensitive changes** (password, email, adding or removing a passkey, new recovery codes, turning two-factor sign-in off) take a second factor within the last 10 minutes, not just the password: a session that signed in with both factors or a passkey has one; otherwise the account page asks the user to confirm it's them with a code, which renews the session for that. Users without two-factor sign-in keep the rules they had (the password, or a recent sign-in for a passkey).
- **Turning it off** ends every other session and emails the user; so does getting new recovery codes, which replace the old ones at once.
- **A password reset** changes the password, never signs in, and leaves two-factor sign-in on: the next sign-in still takes a code. Email alone isn't a way past the second factor.
- **`amr` and `acr`:** a password sign-in with an app code is `["pwd", "otp", "mfa"]`, with a recovery code `["pwd", "mfa"]`; both are `urn:litelogin:acr:mfa`.
- **Requiring it for a pool** (`mfa_required`): every sign-in must take two factors, a passkey or a password and a code. A user without two-factor sign-in sets it up at their next password sign-in, before any session starts, and then continues to the client; they must have verified their email first, so whoever registered an address first can't bind their authenticator to it. Users can't turn it off in such a pool.
- **Turning the requirement on** takes effect within 30 seconds (the Auth Lambda's configuration cache), and is checked lazily: a session or refresh token from a password-only sign-in stops counting at its next use (the session is ignored, so `/authorize` asks for a sign-in and `prompt=none` returns `login_required`; the refresh token returns `invalid_grant`). Nothing has to be revoked in bulk.
- **An administrator reset** (`DELETE /v1/users/{user}/mfa`, `litelogin user reset-2fa`) is for a user who lost both their app and recovery codes. It turns two-factor sign-in off, ends every session and refresh token, and emails the user, through the org's default host or `?host=`. Anyone who can call the Admin API can do it, like everything else there (see ThreatModel.md); it's in the audit log.

### Social sign-in

Social sign-in lets users sign in and register with an identity provider: any OpenID Connect provider found by discovery (Google, Microsoft Entra, GitLab, Okta…), and later GitHub and Apple. It's being built in phases ([issue #37](https://github.com/litelogin/litelogin/issues/37) has the design). OpenID Connect providers work, for signing in and up and for linking from the account page; GitHub and Apple providers can be configured but aren't shown yet.

- **Each org registers its own app** with each provider, so the provider's consent screen shows the org's name. There's no shared app.
- **Providers belong to a pool** (`/v1/pools/{pool}/idps`), because the identities they vouch for are the pool's users. Each login host lists which of its pool's providers its sign-in page shows (`idps`, at most 10). A provider can't be deleted while a host lists it.
- **Callback URLs:** the provider redirects to `https://{host}/federation/callback` on the host the sign-in started on, since sessions are host-only. Every host's URL must be registered with the provider; the Admin API lists them in `callback_urls`.
- **Secrets** (OIDC and GitHub client secrets, Apple's signing key) must be read back, so they're encrypted with their own KMS key, bound by the encryption context (`purpose=idp_secret`, the pool and the provider). The Admin and Console Lambdas may only encrypt with the key, and the Auth Lambda only decrypt, so what takes secrets can never show them again. The local development servers use AES-GCM with a fixed key.
- **The sign-in page** shows a plain link per provider (`/federation/start?idp=…`, carrying the pending `/authorize` request), so it needs no script and no change to the CSP.
- **Starting** stores a federation state (`FED#`, 10 minutes, works once): the provider, a nonce, the PKCE verifier and the pending request. The `state` sent to the provider is a random token, stored hashed. A second random token goes in a `__Host-litelogin_fed` cookie (`SameSite=Lax`), stored hashed in the state too: the callback must come from the browser that started the sign-in, so an attacker can't get a victim signed in to the attacker's account (login CSRF).
- **The callback** uses up the state (on the same host), checks the cookie, exchanges the code with PKCE and the org's client secret, and verifies the ID token: an RS256 or ES256 signature by one of the provider's keys, `iss`, `aud` (and `azp`), `exp`, `iat` and the nonce.
- **Calls to providers** go through an HTTP client that allows only HTTPS, follows no redirects, times out after 10 seconds, reads at most 1 MiB, and connects only to public addresses: the dialer checks the address it actually connects to, after DNS resolution, and refuses private, loopback, link-local (the instance metadata service) and other special-purpose ranges. Issuer URLs come from org admins, so this keeps them from reaching anything inside AWS. Discovery documents and keys are cached for an hour; an unknown key ID refetches the keys at most once a minute.
- **Finding the user:** the provider's `sub` identifies the account at the provider, and an identity item links it to one user of the pool. The first sign-in creates the user, if the pool's `registration_enabled` allows it, with the email from the ID token and no password. `email_verified` counts only for providers the org marks `trust_email_verified` (off by default: turn it on for providers that verify every address they vouch for, such as Google and Apple). For Microsoft Entra issuers it's read from the `xms_edov` optional claim (the domain's owner verified it) instead, since Entra's `email` is whatever the account's admin typed. Otherwise LiteLogin sends its own verification email, and pools that require a verified email (or two factors) wait for it, as for passwords. The email is never synced afterwards. An identity that created its user with an unverified email is marked unproven, and a password reset (which proves the email) removes it, so someone who signed up first with another person's email at a provider loses the account when its owner takes it back.
- **Never linked automatically:** if the email already belongs to a user, the provider account isn't linked to them, and the page says only that no account is linked and to sign in another way, whether or not the email exists. Otherwise whoever controls the email at any provider an org configures could take over the account. Users link existing accounts themselves, from the account page.
- **Evidence of two factors:** a provider's `mfa_amr` and `mfa_acr` list the `amr` and `acr` values in its ID token that count as two factors. None count by default, not even `mfa`: the org decides whether it trusts the provider's second factor. With evidence, the sign-in counts as two factors. Without it, the pool's two-factor rules apply as they do to passwords: a user with an authenticator app gives a code (`/login/2fa`), and in a pool with `mfa_required` a user without one sets it up first.
- **`amr` and `acr`:** a social sign-in is `["fed"]` and `urn:litelogin:acr:fed`; with the provider's evidence of two factors `["fed", "mfa"]`, and with an app code `["fed", "otp", "mfa"]` (a recovery code `["fed", "mfa"]`), all three `urn:litelogin:acr:mfa`. Clients that need a strong sign-in should check `acr` or `amr`: a provider account is only as strong as the provider's own sign-in.
- **Linking from the account page:** a signed-in user links one account per provider of the host. Like adding a passkey, it takes the current password unless the user signed in within 10 minutes (and a fresh second factor with two-factor sign-in), so a stolen session can't link the thief's provider account. The federation state (`purpose=fed_link`) also holds the session, user and `auth_version` that started it: the callback must come back to that session, unrevoked, as well as the browser. A provider account links to at most one user of the pool, and linking ends no session. The user gets an email either way.
- **Unlinking** ends every session and refresh token, as removing a passkey does, since some may have come from the provider, and emails the user. The account page refuses to remove the last way to sign in (no password, no other linked account and no passkey), checked in the same transaction, so concurrent unlinks can't both win; removing the last passkey of a user without a password or a linked account is refused the same way (`passkey_count` on the user). An administrator can (`DELETE /v1/users/{user}/identities/{idp}`, `litelogin user identity unlink`); the user can still reset their password by email.
- **Users without a password** sign in only through a linked account (or "Forgot your password?", which proves they control the email and sets one). Where the account page asks others for their password (changing the email, adding a passkey, linking, turning on two-factor sign-in), it takes a sign-in within the last 10 minutes instead; on an older session, "Confirm it's you" signs in again through a linked account (`purpose=fed_confirm`), which must be the account linked to this user, and renews the session. It asks the provider for a new sign-in (`prompt=login`, `max_age=0`) and requires the ID token's `auth_time` to be after the confirmation started, so a session still open at the provider isn't enough. They can set a password (`/account/password/set`) on a recent session, which ends every other session, as changing one does.

## Protocol

LiteLogin implements the OAuth 2.1 authorization code flow and OpenID Connect Core. The rules below are enforced by the access patterns in [Datamodel.md](Datamodel.md).

### Clients

| Requirement | Public client | Confidential client |
| -- | -- | -- |
| PKCE (`S256`) | Required | Required, unless the client opts out (`require_pkce=false`) |
| Client secret | None | Required (`client_secret_basic` or `client_secret_post`) |
| Redirect URI matching | Exact string match | Exact string match |
| Authorization code | Single use, 60-second lifetime | Single use, 60-second lifetime |
| Refresh tokens | Rotated on every use | Rotated on every use |

Authorization codes are bound to the client, the redirect URI, the PKCE challenge, the issuer and the user's `auth_version`. `state` is returned unchanged, and `nonce` is copied into the ID token. The implicit and password grants aren't supported.

- **Authorization responses** carry `iss` (RFC 9207). Errors are redirected to the client only once `client_id` and `redirect_uri` are known to be valid; before that, they're shown on a page.
- **Scopes:** scopes the client isn't allowed are dropped rather than rejected (RFC 6749 §3.3), and the token response says what was granted. `openid` is required.
- **Refresh tokens** are issued to every client whose `grant_types` include `refresh_token`; `offline_access` isn't required.
- **Signing in during authorization:** without a usable session, `/authorize` sends the browser to `/login`, carrying the request's query. After signing in, the browser returns to the same `/authorize` request. `prompt=login` and `max_age` are removed at that point, since the user just signed in.
- **`prompt`:** `none` and `login` are supported. There's no consent screen: clients are configured by the operator, so `consent` is accepted and has no effect.
- **RP-initiated logout:** `/logout` checks `id_token_hint` and `client_id` against the host's client, and `post_logout_redirect_uri` against its registered URIs. The user confirms before being signed out, so another site can't sign them out with a link.
- **Pages' `form-action`** allows the client's redirect and post-logout redirect URI origins, because browsers apply it to the redirects that follow a form submission. The account page also allows the authorization endpoint origins (from discovery) of the providers it offers to link or confirm with, since those forms end there.

### Sign-in flow

One authorization code sign-in, from `/authorize` through login and the code exchange at `/token`, then a refresh. It follows `authorize`, `login`, `exchangeCode` and `refresh` in `internal/web/oidc.go` and `internal/web/flows.go`. CloudFront forwards every request to the Auth Lambda; the diagram shows it once per hop.

```mermaid
sequenceDiagram
    autonumber
    participant App as App (relying party)
    participant B as Browser
    participant CF as CloudFront
    participant L as Auth Lambda
    participant DB as DynamoDB
    participant K as KMS

    App->>B: Redirect to /authorize (client_id, redirect_uri, state, PKCE challenge, scope)
    B->>CF: GET /authorize
    CF->>L: Forward, with the login host in x-litelogin-host
    L->>DB: Read the client, read the session named by the cookie
    alt No usable session
        L-->>B: 303 to /login, carrying the request's query
        B->>CF: POST /login (email, password)
        CF->>L: Forward
        L->>DB: Check the user and password hash, create the session
        L-->>B: Set the session cookie, 303 back to /authorize (prompt=login and max_age removed)
        B->>CF: GET /authorize (same request)
        CF->>L: Forward
        L->>DB: Read the session
    end
    L->>DB: Store the authorization code (hashed, single use, 60-second lifetime)
    L-->>B: 303 to redirect_uri with code, state and iss
    B->>App: GET redirect_uri?code=...
    App->>CF: POST /token (code, code_verifier, redirect_uri, client authentication)
    CF->>L: Forward
    L->>DB: Look the code up by its hash and redeem it once, creating a refresh token family if the client has the refresh_token grant
    L->>K: Sign the access token, and the ID token with the openid scope
    L-->>App: access_token, id_token, refresh_token

    Note over App,L: Later, when the access token has expired
    App->>CF: POST /token (grant_type=refresh_token)
    CF->>L: Forward
    L->>DB: Rotate the refresh token (a reused one revokes the whole family)
    L->>K: Sign new tokens
    L-->>App: New access_token and refresh_token
```

The app checks the tokens locally with the keys from `/.well-known/jwks.json`, so it doesn't call LiteLogin again until the refresh.

### Tokens

| | Access token | ID token | Refresh token |
| -- | -- | -- | -- |
| Format | JWT, `typ: at+jwt` (RFC 9068) | JWT (OIDC Core) | Opaque random value |
| Signing | RS256, `kid` in header | RS256, `kid` in header | Not signed; stored hashed |
| Lifetime | `access_token_ttl` (default 15 minutes) | `id_token_ttl` (default 15 minutes) | `refresh_token_ttl`, capped by the family's lifetime |
| Claims | `iss`, `sub`, `aud`, `client_id`, `scope`, `exp`, `iat`, `jti`, `auth_time`, `acr` | `iss`, `sub`, `aud`, `azp`, `exp`, `iat`, `auth_time`, `nonce`, `acr`, `amr`; plus `email` and `email_verified` with the `email` scope | n/a |
| Validated by | The relying party, locally with the JWKS | The relying party, locally with the JWKS | LiteLogin only |

- **Minimal claims:** access tokens carry no email or profile data. Relying parties that need it call `/userinfo` or read the ID token.
- **How the user signed in:** `acr` is one value a client can check without interpreting `amr`: `phr` for a passkey, `urn:litelogin:acr:mfa` for two factors, `urn:litelogin:acr:pwd` for a password, `urn:litelogin:acr:fed` for an identity provider. Discovery lists them in `acr_values_supported`. Access tokens carry `acr` and `auth_time` too (RFC 9068 §2.2.1), so a resource server can ask for a stronger or more recent sign-in (RFC 9470). `acr_values` in an authorization request isn't acted on yet.
- **Audience:** `aud` is the client ID for both token types until resource indicators (RFC 8707) are supported.
- **No `auth_version` claim:** relying parties can't check it, so it isn't included.

### Revocation guarantees

| What is revoked | When it takes effect |
| -- | -- |
| Browser session | Immediately |
| Unredeemed authorization code | Immediately |
| Refresh token family | Immediately |
| Access token or ID token already issued | When it expires, at most `access_token_ttl` later |

Access tokens are validated locally by relying parties, so LiteLogin can't revoke one before it expires. That's why the default lifetime is short. A token introspection endpoint (RFC 7662) would allow immediate revocation for relying parties willing to make an online check. It isn't part of v1.

## Admin API

A basic JSON management API. It implements the "Admin" access patterns in [Datamodel.md](Datamodel.md), including their transactions and `version` conditions.

### Access

- **Its own function URL, with IAM auth.** The Admin Lambda has its own function URL with `AuthType: AWS_IAM`, and isn't behind CloudFront. Every request must be SigV4-signed by an IAM principal that has `lambda:InvokeFunctionUrl` on the function.
- **Callers:**
  - the CLI uses the operator's AWS credentials
  - other management tools use an IAM role
  - a caller in another AWS account is allowed through the function's resource-based policy
- **Why IAM:**
  - There's no bootstrap problem: the first org can be created with AWS credentials before any LiteLogin user exists.
  - There's no API secret to issue or rotate.
  - Access is controlled the same way as the rest of the AWS account.
- **Audit logging:** every request that changes data logs the caller's IAM principal ARN, taken from the function URL request context.

### Who it's for

The admin API is for deployment operators.
- **Full access:** any IAM principal allowed to call it can manage every org. There are no per-org grants, and IAM authentication isn't tenant authorization.
- **Tools enforce their own permissions:** a tool that serves per-org administrators must decide what each of its users can do before it calls the admin API.
- **Granting and revoking access:** both happen in IAM, either on the principal's policy or on the function's resource-based policy.

### Service and permissions

`internal/admin` has two layers. `admin.Service` has one method per operation, with its validation and permission checks; the Admin API's handlers only read the request, call the service and write JSON. Another front end, such as the planned web console, can call the same service in its own process.

- **Every call has a principal.** An operator manages the deployment and every org. Any other principal manages only the orgs it's given. Every Admin API caller is an operator.
- **Operators only:** creating, listing, suspending and reactivating orgs, and listing signing keys.
- **Other orgs' resources don't exist.** A principal that asks for a client, user, pool, host or identity provider in an org it doesn't manage gets the same not-found error as for one that doesn't exist, and nothing changes. The service finds the org from the resource itself, not from the request.
- **No extra reads for operators.** The checks that need to read a resource to find its org skip the read for operators, so the Admin API reads the same items as before.
- **Tested for every method.** `internal/admin/service_test.go` calls every method on another org's resources and checks that it fails and the org is unchanged, and fails if a new method isn't in it.

### Resources

| Resource | Operations |
| -- | -- |
| `/v1/orgs` | Create (with its default pool and default login host), list (oldest first) |
| `/v1/orgs/{org}` | Get, update, suspend, reactivate |
| `/v1/orgs/{org}/pools` | Create, list |
| `/v1/pools/{pool}` | Get, update, delete (asynchronous; returns `202`) |
| `/v1/pools/{pool}/idps` | Create an identity provider for social sign-in, list |
| `/v1/pools/{pool}/idps/{idp}` | Get (with the callback URLs to register with the provider), update, delete (not while a host shows it) |
| `/v1/orgs/{org}/clients` | Create on an existing login host of the org (returns the client secret once), list |
| `/v1/clients/{client}` | Get, update, disable, enable, delete |
| `/v1/clients/{client}/secret` | Rotate (returns the new secret once) |
| `/v1/clients/{client}/hosts` | List the client's login hosts |
| `/v1/orgs/{org}/hosts` | List, add a custom host |
| `/v1/hosts/{host}` | Get (including verification status), update settings (identity providers, session lifetimes), remove (a custom host with no clients) |
| `/v1/hosts/{host}/clients` | List the host's clients |
| `/v1/hosts/{host}/clients/{client}` | Add (`PUT`, idempotent) or remove (`DELETE`; not the client's last host) |
| `/v1/pools/{pool}/users` | Create (with an initial password, or by emailing a password-set link), list, search by `email_prefix` |
| `/v1/users/{user}` | Get, update, disable, enable, delete |
| `/v1/users/{user}/sessions` | List, revoke all (increments `auth_version`) |
| `/v1/users/{user}/passkeys` | List; remove one (`DELETE /v1/users/{user}/passkeys/{passkey}`, which also revokes the user's sessions) |
| `/v1/users/{user}/mfa` | Reset (`DELETE`): turns two-factor sign-in off, revokes the user's sessions, and emails them |
| `/v1/users/{user}/identities` | List the user's linked provider accounts; unlink one (`DELETE /v1/users/{user}/identities/{idp}`, which also revokes the user's sessions, and may remove their last way to sign in) |
| `/v1/keys` | List signing keys and their status |

### Conventions

- **Versioning:** the API is versioned in the path (`/v1`). Changes within a version are additive only.
- **Optimistic locking:** `GET` returns the item's `version` as an `ETag`. Updates must send `If-Match`, and a mismatch returns `412`.
- **Pagination:** list endpoints take `limit` and an opaque `cursor`. The cursor is the encoded DynamoDB `LastEvaluatedKey`, bound to its listing (e.g. the pool and `email_prefix`) and signed with a KMS HMAC key, so callers can't change it or use it for another listing. The key never leaves KMS. The org and user lists are paginated; the other lists (an org's pools, clients and hosts, a host's clients, a client's hosts, signing keys) are small and return every item, and they gain a `next_cursor` the same way if they grow.
- **Idempotency:** create requests and other important changes accept an `Idempotency-Key` header. A retry with the same key and body returns the original response, so a lost response can't create a duplicate. Keys are scoped per caller and kept for 24 hours. The CLI sends one on every create. Client secrets aren't stored with the response: a replayed "create client" response has no secret, and the caller rotates it if the original response was lost.
- **Errors:** JSON `{ "error": "<code>", "message": "<text>" }` with standard HTTP status codes. A missing `If-Match` is `428`, a stale one `412`, and unknown request fields are rejected with `400`, so a misspelled field fails instead of being ignored.
- **Actions:** suspend, reactivate, disable, enable and rotate-secret are `POST` to a sub-path (e.g. `POST /v1/clients/{client}/disable`). They accept `If-Match` but don't require it. Revoking a user's sessions is `DELETE /v1/users/{user}/sessions`.
- **Secrets are returned only once.** Client secrets appear only in create and rotate responses, and are stored only as hashes. Password hashes are never returned. Identity providers' secrets are write-only: responses say only whether one is set (`client_secret_set`, `apple_private_key_set`).

## CLI

The `litelogin` CLI lives in this repository and is a thin client for the admin API. It signs requests with the standard AWS credential chain (`--profile`, environment variables, IAM Identity Center). It finds the admin API URL from `--endpoint`, a config file, or the deployed stack's outputs.

```sh
# Bootstrap a new deployment: an org (with its default pool and default
# login host, acme.login.example.com) and a client on that host.
# Prints the issuer URL, client ID and client secret.
litelogin init --org "Acme" --client "Acme Portal" --redirect-uri https://app.acme.com/callback

# A second client on the same host: one sign-in serves both.
litelogin client create --org {org} --host acme.login.example.com --name "Mobile app" --type public --redirect-uri com.acme.app:/callback
litelogin pool update {pool} --registration=false
litelogin host add --org {org} login.acme.com
litelogin host status login.acme.com
litelogin host add-client login.acme.com {client}
litelogin idp create --pool {pool} --id google --type oidc --name Google --issuer https://accounts.google.com --client-id {id} --client-secret-file secret.txt
litelogin host update acme.login.example.com --idps google
litelogin user create --pool {pool} --email admin@acme.com --invite
litelogin user revoke-sessions {user}
```

## Admin console

A web console for operators who don't use the CLI (#52), at `https://console.{default_host_domain}`. It's optional: the environment's `console` variable turns it on (SelfHosting.md, "Admin console"). Locally it runs with `make run-console`.

- **Deployment.** The Console Lambda (`cmd/console`) is behind its own CloudFront distribution, with the default hosts' wildcard certificate and the same origin secret check as the Auth Lambda. On CloudFront's Free plan the distribution has a plan and a web ACL of its own; otherwise it shares the login hosts' web ACL. Pages aren't cached; static files, at content-hashed paths, are. `console` is a reserved host label, so no org can take `console.{default_host_domain}` as a login host.
- **Least privilege.** The Console Lambda reads and writes the Config table. In the Session table (IAM `dynamodb:LeadingKeys` conditions) it may touch its own `CONSOLE_LOGIN` and `CONSOLE_SESSION` items, add invite tokens (`OTT#`, `PutItem` only), and query GSI1 for a user's sessions, whose index holds no token. So it can't read a login-host session's or token's item, or end one except by signing the user out everywhere (`auth_version`). It sends invites and two-factor reset notices through SES, from the environment's address only, as the Admin Lambda does, and shares the Admin API's cursor key. It may encrypt with the identity providers' secrets key (`purpose=idp_secret` only), as the Admin Lambda may, so the console can take a provider's secret but never read one back.
- **The client secret** is in an SSM SecureString, read at every sign-in, so rotating it takes effect at once. `litelogin console rotate-secret` sets it without showing it. Terraform doesn't manage the parameter: reading it would put the secret in the state, which the plan role can read.
- **Same service, no API calls.** The console's pages (`internal/console`) call `admin.Service` in their own process, as the Admin API's handlers do. There's no HTTP call to the Admin Lambda and no second copy of its logic.
- **A client of LiteLogin.** The console is a confidential client on the console org's login host. It signs admins in with the authorization code flow, PKCE and a nonce, with a state bound to the browser by a cookie, and verifies the ID token's signature, issuer, audience and expiry.
- **Every console admin is an operator.** Any active user of the console org's pool can sign in, and manages every org. The console checks the user's pool on every request, so a token for another client or pool never gives access. Roles limited to some orgs come later: `admin.Service` already checks a `Principal` limited to a list of orgs.
- **Its own sessions.** A console session is an opaque `__Host-` cookie backed by a `CONSOLE_SESSION` item (Datamodel.md, "Admin console sign-in"): 8 hours at most, and 1 hour idle. The user is read on every request, so disabling an admin, or signing them out everywhere, ends their console session at once. Signing out ends the console session, then the login host's (RP-initiated logout).
- **Server-rendered pages with htmx.** Pages are `html/template`, and work without JavaScript. htmx 4 is embedded, and `TestHTMXHash` checks it against its published SHA-384. Links are boosted (`hx-boost:inherited`), and a request with `HX-Request-Type: partial` gets only the page's content block. Static files are served at content-hashed paths that can be cached for good.
- **Strict CSP.** `default-src 'none'`, with scripts, styles and fetches from the console only: no inline script or style, and no `unsafe-eval`. The htmx features that evaluate JavaScript (`hx-on`, trigger filters, `js:` values) can't run, and a test fails on any template that uses them, or an inline script, style or event handler.
- **CSRF.** Every POST must pass `http.CrossOriginProtection` (Sec-Fetch-Site or Origin) and carry the double-submit token from its `__Host-` cookie. Pages use only GET and POST.
- **Navigation.** Every page has a sidebar. Its org switcher (a `<details>`, so it works without JavaScript) names the org the page is in, and the links below it are that org's sections: Applications, Users, User pools, Login hosts and Settings. Switching orgs opens the same section in the other org. A page's breadcrumbs start at its section, not at the orgs. The org comes from the URL, or from the object it names (every application, pool, login host and user is in one org), never from a cookie, so two browser tabs can show two orgs and a link opens the same org for anyone. A cookie remembers only the last org viewed, which `/` opens. The deployment's pages (Orgs, Admins, Signing keys) are at the bottom of the sidebar, apart from any org. Destructive dialogs name the org.
- **Pages.** Orgs, an org's applications, users, login hosts and user pools. For the deployment: the signing keys, with the same rotation check as `litelogin status`, and the console's admins, who are the console org's users, invited and disabled like any user. An org is created from the Orgs page with its default user pool and login host, as `litelogin org create` does. An org's Settings section has its ID, name and description, and a Danger zone to suspend it (with its name typed) or reactivate it. The console's own org can't be suspended from the console, since that would sign every admin out; the CLI still can. An application has tabs (Quickstart, Settings, Tokens, Credentials, Login hosts, Danger zone), each a page of its own whose form sends only that tab's fields, with the client's `version`. A save that crosses another admin's lists what they changed and keeps this admin's input. A client secret is shown once, on the page that creates or rotates it. Destructive actions confirm in a server-rendered `<dialog open>`; deleting needs the application's name typed. An action that can't be done, such as removing an application's last login host, is disabled with the reason beside it. An org's Users section lists one pool's users at a time, searched by the start of their email: the org's only pool, or the one chosen from a list when it has several. Users are created there with a password or an emailed invite. A user pool is created from the User pools section, and has two tabs: Details, with its settings and deleting it, and Identity providers, with the callback URLs to register at a provider. The pool's old Users tab redirects to the Users section. A provider is added by choosing its type, then filling in that type's fields; its page has its settings, a form to replace its secret (a secret is only ever said to be set, and a form shown again after an error never carries it back), and deleting it with its ID typed, which is disabled while a login host shows it. A pool can't be deleted while an application or login host uses it, and the page says which. Deleting runs in the Worker; meanwhile the Details tab's status box polls every 5 seconds (`hx-trigger="every 5s"`), and the server stops the polling by sending the box back without the trigger once the pool is gone. A login host has tabs (Sign-in options, Sessions, Applications, Endpoints, Danger zone). A custom host is added from the Login hosts section; its Endpoints tab shows the CNAME record to create, and while it's pending or being removed its page has a status box that polls, as a deleting pool's does. An org's default host, and a host with applications on it, can't be removed, and the Danger zone says why. The Console Lambda gets the custom hosts' CNAME target as the Admin Lambda does; without it, the page says the deployment doesn't serve custom domains. A user has tabs too (Profile, Security, Linked accounts, Sessions, Danger zone): marking the email verified, setting a password, resetting two-factor sign-in, removing passkeys, unlinking accounts, signing out everywhere, disabling and deleting (with the email typed). A password is never sent back to the page.
- **Audit log.** Every POST is logged as `console audit`, with the admin's user ID and email.

## Management integration

The admin API is the contract between LiteLogin and every management tool, including the CLI.

- **No direct table access.** Management tools don't write to the tables. The data model stays internal to LiteLogin, so it can change without breaking them.
- **Tools handle their own users.** A tool with its own users authenticates them, decides what each one is allowed to do, and calls the admin API with its IAM role.
- **Background work runs off the change stream.** The Worker Lambda consumes the Config table's DynamoDB stream, so it doesn't matter whether a change came from the Auth Lambda or the Admin Lambda:

  | Change in the Config table | Worker action |
  | -- | -- |
  | User `auth_version` increases (or user deleted) | Revocation cleanup |
  | Pool `status` set to `deleting` | Pool deletion |
  | Login host created with `status=pending` | Start custom domain onboarding and verification |
  | Login host set to `status=removing` | Remove its CloudFront tenant, then delete the host items |

- **Changes reach the Auth Lambda through cache expiry.** It caches config for 30–60 seconds, so admin changes take effect within that time (see [Configuration caching](#configuration-caching)).

## Lambda design

- **One function per trust boundary.** The Auth Lambda handles all public endpoints behind an internal router: one deployment, shared warm caches, and fewer cold starts. The admin, worker and rotation functions are separate because they need different IAM permissions.
- **Least-privilege IAM:**

  | Function | DynamoDB | KMS | Other |
  | -- | -- | -- | -- |
  | Auth | Read/write both tables | `Sign` on signing keys; `Encrypt`/`Decrypt` on the two-factor key; `Decrypt` on the identity provider key | `ses:SendEmail` |
  | Admin | Read/write Config table; on the Session table, query GSI1 and read/write `OTT` and `IDEMPOTENCY` items | `GenerateMac`/`VerifyMac` on its cursor key; `Encrypt` on the identity provider key | `ses:SendEmail` |
  | Worker | Read/write both tables, including Config GSI2; read the Config table stream | None | `sqs:SendMessage`/`ReceiveMessage`/`DeleteMessage` on its continuation queue; CloudFront tenant management |
  | Key rotation | Read/write `KEYS` items | `CreateKey` (`RSA_2048` and `SIGN_VERIFY` only, with this environment's tags), `GetPublicKey`, `ScheduleKeyDeletion` | None |

  Signing keys are created at runtime, so their ARNs aren't known to Terraform. Every key is tagged `litelogin-purpose=token-signing` and `litelogin-environment=<env>`, and the KMS permissions in this table are scoped by those tags. `kms:Sign` is also limited to `RSASSA_PKCS1_V1_5_SHA_256`.

- **arm64 (Graviton).** It's cheaper per millisecond than x86.
- **Memory sized for argon2id.** Password hashing is the most expensive operation, and Lambda CPU scales with memory. The starting parameters are m = 19 MiB, t = 2, p = 1 (the OWASP minimum). The target is a password verification of about 50–150 ms. Measured on arm64 with `scripts/bench-argon2.sh` (median of 20 verifications):

  | Memory | 1 at a time | 4 at once |
  | -- | -- | -- |
  | 512 MB | 181 ms | 583 ms |
  | 1024 MB | 76 ms | 244 ms |
  | 1769 MB | 60 ms | 181 ms |
  | 3008 MB | 51 ms | 110 ms |

  The Auth Lambda uses 1024 MB: the cheapest size within the target (1769 MB is faster but costs about a third more per login). An execution environment handles one request at a time, so the concurrent column only matters for background work. Each login holds one hash's memory (19 MiB), which easily fits.
- **In-memory caches,** per execution environment:
  - Config items (`LOGIN_HOST`, `ORG`, `CLIENT`, `POOL`): 30–60 seconds
  - The active signing key ID: 5 minutes. A stale value is harmless, because a retired key stays in the JWKS until every token it signed has expired.
- **Timeouts:** 10 seconds for the Auth and Admin Lambdas. Background functions get longer timeouts, sized to their job.
- **Cold starts:** keep dependencies small. If p99 latency matters, add provisioned concurrency to the Auth Lambda.

### Configuration caching

Caching is a performance optimization with a bounded delay. It isn't a security mechanism, so which reads are cached is an explicit policy:

| Data | Cached? | A change takes effect |
| -- | -- | -- |
| Login host, org, client and pool items, including their `status` | Yes, 30–60 seconds | Within the cache time. Suspending an org, disabling a client, removing a host and deleting a pool are therefore not instant. |
| User `status` and `auth_version` | Never (strongly consistent read on every use) | Immediately |
| Sessions, codes, refresh tokens, one-time tokens | Never | Immediately |
| Signing keys | Yes, 5 minutes | Rotation is designed around this delay |

If a deployment needs instant client or org disablement, shorten the cache time for those items. Disabling caching entirely costs two extra reads per request.

## Background jobs

| Job | Trigger | Notes |
| -- | -- | -- |
| Revocation cleanup | Config stream: user `auth_version` increased or user deleted | Deletes stale sessions and refresh families through GSI1, in batches of 500. A job that runs short of time continues through the SQS continuation queue from its cursor. Deletes are idempotent, so retrying is safe. |
| Pool deletion | Config stream: pool `status` set to `deleting` | Deletes the pool's users in bounded batches, using the SQS continuation queue to carry on across invocations. Re-running a batch is harmless, because every delete is conditional and missing items are skipped. |
| Custom domain onboarding | Config stream: login host created with `status=pending` | Creates the CloudFront tenant and certificate. Safe to re-run: an existing tenant for the host is reused. |
| Custom domain verification | Reconciler | Marks a `pending` host `verified` once its certificate has been issued and its CNAME points to LiteLogin |
| Custom domain removal | Config stream: login host set to `status=removing` | Deletes the CloudFront tenant and certificate, then deletes the host items |
| Reconciler | EventBridge Scheduler, every 5 minutes | Queries Config GSI2 for outstanding work. Retries stalled jobs, checks pending hosts, and records `work_attempts` and `work_last_error`. |
| Signing key rotation | EventBridge Scheduler (e.g. daily check, rotate every 90 days) | Prepare, activate and remove, as described in the data model |

- **Stream processing:** the stream's event source mapping uses filter criteria, so the Worker is only invoked for the changes above. It also has a failure destination (an SQS dead-letter queue) and bisects batches on error, so one bad record can't block the stream.
- **The stream isn't the source of truth.** Outstanding work is recorded on the item itself (a `pending` or `removing` host, a `deleting` pool) and indexed in Config GSI2. The stream is only the fast path. If a stream record is lost, for example in a Worker outage longer than the 24-hour stream retention, the reconciler still finds and finishes the work.
- **Revocation cleanup isn't reconciled.** If its stream record is lost, stale sessions and refresh families are already invalid through `auth_version`, and TTL deletes them.
- **Dead-letter queues:** every queue has one, with an alarm.
- **Revocation never waits on a job.** It is the synchronous `auth_version` increment.

## Data

- **Capacity:** on-demand for both tables.
- **Config table:** point-in-time recovery and deletion protection enabled. DynamoDB Streams enabled with `NEW_AND_OLD_IMAGES`, so the Worker can see what changed.
- **Session table:** TTL on `expires_at`; deletion protection enabled. Point-in-time recovery is optional, since restoring stale sessions has little value.
- **Encryption:** set by `table_encryption`, which follows `setup`.
  - `"customer-managed"` (Full): both tables, their streams and their backups are encrypted with a KMS key of the deployment. Reading the data needs permission to use the key as well as DynamoDB permissions, and scheduling the key's deletion makes the tables and every backup unreadable, which guarantees the data is gone when a deployment is removed. The key has KMS's default key policy, so who can use it is decided by IAM, like the tables themselves. CloudTrail records the key's use by DynamoDB, but DynamoDB caches table keys, so that doesn't show who read which item; CloudTrail data events on the tables do, with either setting.
  - `"aws-owned"` (Lean): DynamoDB's AWS owned key, at no charge ($1 a month less). The data is still encrypted at rest, and access is controlled by IAM alone.
- **Region:** a single Region, us-east-1, for both configuration and authentication state. Multi-region isn't a simple infrastructure upgrade: single-use codes and refresh token rotation depend on strongly consistent reads and conditional writes in one place. A multi-region design would need its own decisions:
  - a home region per tenant or session
  - regional failover behavior
  - what happens to codes and refresh tokens in flight during a failover

## Email

- Send through SES from the Auth Lambda, inline with the request, after the database write has committed.
- **If sending fails,** the request fails, but the data it wrote (such as a new user) remains, and a retry recovers:
  - Retrying registration for an unverified user re-sends the verification email.
  - Password reset and email change can be requested again.
- **If SES failures become a problem,** move to an outbox: the one-time-token item doubles as the outbox record, and the Worker sends the email from a Session table stream. It isn't needed so far.
- Sender: `no-reply@<default host domain>`, with a `mail.` MAIL FROM subdomain. Per-org sending domains would need SES domain verification for each org, which isn't supported.
- Configure an SES configuration set, and handle bounces and complaints so the account's sending reputation is protected.
- New accounts start in the SES sandbox, so production access must be requested before real users sign up (SelfHosting.md).

## Security

- **Edge:**
  - WAF rate-based rules per IP on `/login`, `/register`, `/password/*`, `/passkey/*`, `/federation/*` and `/token`, plus AWS managed rule groups.
  - TLS 1.2 minimum.
  - HSTS on every host.
- **Cookies:**
  - The session cookie is host-only, with `HttpOnly`, `Secure` and `SameSite=Lax`, using the `__Host-` prefix.
  - Every POST form carries a CSRF token tied to the session or a pre-login cookie.
- **Response headers:**
  - A strict `Content-Security-Policy` on HTML pages, plus `frame-ancestors 'none'` to prevent clickjacking. Pages run no scripts, except the passkey script (see "Passkeys").
  - `Cache-Control: no-store` on all `/token` responses and authenticated pages.
- **Secrets:** there are no long-lived credentials in environment variables. The Auth Lambda holds only the origin secret's hashes (see "Origin: Lambda function URLs").
- **Logging:** never log passwords, tokens, codes, cookies or client secrets. Log hashed identifiers instead.
- **Threats:** ThreatModel.md maps each threat to its control and where it's implemented.

### Supply chain

- **Pinned inputs:** the Go toolchain (`go.mod`, enforced by the Makefile), modules (`go.sum`), Terraform providers (lock files), third-party GitHub Actions (by commit SHA), and tools and images (by version and digest). Dependabot proposes updates as pull requests.
- **Vulnerability checks:** `govulncheck` runs in CI on every change.
- **Build once:** the pipeline builds the Lambda packages once per commit and deploys those files, checked against their SHA-256 checksums, to every environment. Builds are reproducible: `make package` from a clean clone of the commit produces the same bytes.
- **Code signing:** each environment has an AWS Signer profile. Terraform signs every package with it and deploys the signed copy, and the functions' code signing configuration is set to `Enforce`, so Lambda rejects code the profile didn't sign, whoever uploads it.

## Observability

- **Logs:** structured JSON with a request ID, org ID and client ID on every line. Use CloudWatch Logs with a retention policy.
- **Metrics** (CloudWatch embedded metric format):
  - logins succeeded and failed
  - passkeys added, and passkey sign-ins succeeded and failed (including suspected clones)
  - lockouts
  - tokens issued, and token issuance failures
  - refresh token reuse detected
  - authorization code reuse detected
  - refresh rotation failures
  - KMS `Sign` failures and throttling
  - DynamoDB conditional check failures, by access pattern
  - email send failures
  - age of the oldest outstanding item in Config GSI2
  - custom domain onboarding duration
- **Latency** of token exchange, password verification (for tuning argon2id) and KMS `Sign` is written to the log as plain fields, not metrics: the dashboard reads percentiles over the log with CloudWatch Logs Insights, which costs nothing until queried, where a metric costs $0.30 a month (Cost.md).
- **Security events aren't errors.** A wrong password, an invalid code or a reused token is an expected security event: count it in a metric, but don't fail the Lambda invocation or log it as an error. A KMS signing failure or a DynamoDB error is an error.
- **Alarms:**
  - Lambda errors and throttles
  - DynamoDB throttles
  - KMS failures and throttling
  - dead-letter queue depth
  - outstanding work older than 1 hour
  - spikes in refresh token reuse
- **Tracing:** AWS X-Ray on the Auth Lambda, when `tracing` is set. It's off by default: traces cost $5 per million requests (Cost.md).
- **Where:** each environment has a dashboard named after it, and every alarm notifies one SNS topic (`litelogin-<env>-alarms`); set `alarm_email` to subscribe an address. The work age alarm also fires if the reconciler stops reporting.
- **Reduced monitoring** (Lean's `metrics = "alarmed"`, `dashboard = false` and `lambda_logs = "failures"`, for small deployments): only the metrics alarms watch (refresh token reuse, KMS `Sign` failures and work age) are metrics, and the others are log fields; one alarm covers every function's throttles; there's no dashboard; and Lambda logs no `platform.start` or `platform.report` line for a successful invocation (system log level `WARN`). The same alarms fire (Cost.md).

## Quotas

| Service | Quota |
| -- | -- |
| KMS | Cryptographic operations per second for RSA `Sign` (shared per account and Region) |
| Lambda | Account concurrency (new accounts can start at 10) |
| SES | Sending rate and daily quota; leaving the sandbox |
| CloudFront | Distribution tenants and certificates, for custom domains |
| WAF | Rate-based rule granularity and minimum evaluation window |

SelfHosting.md says which to raise before deploying, and test/load/README.md what the target load needs.

## Environments and deployment

- **One environment per AWS account,** all in us-east-1, because CloudFront's certificates and WAF web ACLs must be there. `infra/modules/environment` defines a whole environment, and each `infra/envs/<environment>` root module calls it.
- **Everything is infrastructure as code,** except what LiteLogin creates at runtime: signing keys and custom hosts' CloudFront tenants.
- **The pipeline builds once and deploys the same signed packages everywhere** (see [Supply chain](#supply-chain)), then runs key rotation and smoke tests in each environment.

## Technology

| Area | Choice |
| -- | -- |
| Language | Go, one module for every Lambda and the CLI |
| Lambda runtime | `provided.al2023` on arm64: static `bootstrap` binaries built with `CGO_ENABLED=0` and `-tags lambda.norpc` |
| AWS SDK | AWS SDK for Go v2 |
| Lambda integration | `aws-lambda-go`, behind an adapter that turns function URL events into `net/http` requests |
| HTTP routing | The standard library's `net/http.ServeMux` |
| HTML | `html/template`, with templates and assets embedded |
| Password hashing | argon2id (`golang.org/x/crypto/argon2`) |
| JWT | Signing: an RS256 signer that calls KMS `Sign`. Verification: `go-jose` |
| CLI | `cobra`, with requests signed by the SDK's SigV4 signer |
| Infrastructure | Terraform / OpenTofu |
| CloudFront Function | JavaScript (`cloudfront-js-2.0`), the only code not in Go |

## Known limitations

- **Custom domain scale.** Custom hosts are tenants of one CloudFront multi-tenant distribution (CloudFront SaaS Manager), within its quotas for tenants and certificates. Beyond them, the fallback would be more distributions.
- **One Region.** An environment runs in us-east-1 only; there's no multi-Region failover.
- **Passwords, social sign-in and passkeys.** Social sign-in is being built: OpenID Connect providers work, but GitHub and Apple don't yet, and an existing account can't be linked to a provider yet. A passkey works only on the login host it was made on.
