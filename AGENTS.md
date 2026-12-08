# AGENTS.md

Guidance for AI coding agents that **use** gofortify in an application, and for agents that **change** this repository. Human-oriented documentation is in `README.md`.

## What gofortify is (and is not)

A Go library that issues and validates JWT access/refresh token pairs, with:

- a revocation blacklist (`redis`, `memory`, or a custom driver),
- incident-time protection (tokens issued before the stored incident time are rejected),
- optional cookie binding of access tokens (ATV, "access token verifier").

It does **not** provide HTTP middleware, cookie handling, CSRF protection, rate limiting, roles/scopes, `aud` validation, or refresh token rotation. The application must build those.

## Using gofortify in an application

Import path (v2 and later):

```go
import "github.com/iqbalatma/gofortify/v2" // package name: gofortify
```

### 1. Configure once at startup

Configuration comes only from environment variables, read once by `LoadJWTConfig()` (a process-wide singleton; later calls return the first call's result). Always check the error.

```go
if err := gofortify.LoadJWTConfig(); err != nil {
    log.Fatal(err) // unknown driver, invalid JWT_REDIS_DB, or redis unreachable
}
```

| Variable | Default | Notes |
|---|---|---|
| `JWT_ISSUER_SERVER` | `http://localhost:8080` | Written to `iss` and **required to match** on decode. Changing it invalidates all existing tokens. Services that accept each other's tokens must share this value. |
| `JWT_SIGNING_METHOD` | `HS256` | Only this algorithm is accepted on decode. `HS*`, `RS*`, `PS*`, `ES*`, `EdDSA`. |
| `JWT_SECRET_KEY` | — | HMAC secret, or PEM private key for asymmetric algorithms. Required. |
| `JWT_PUBLIC_KEY` | — | PEM public key, asymmetric algorithms only. |
| `JWT_ACCESS_TOKEN_TTL` | `30` | Minutes. |
| `JWT_REFRESH_TOKEN_TTL` | `10080` | Minutes. |
| `JWT_BLACKLIST_DRIVER` | — | `redis` or `memory`. Leave empty only if you call `SetBlacklist` yourself. |
| `JWT_REDIS_HOST` / `JWT_REDIS_PORT` / `JWT_REDIS_PASSWORD` / `JWT_REDIS_DB` | — / — / — / `0` | Used by the `redis` driver; redis is pinged at startup. |
| `JWT_BLACKLIST_INCIDENT_TIME_KEY` | `jwt_incident` | Blacklist key that stores the incident time. |

Use the `redis` driver whenever more than one instance runs or revocations must survive a restart. The `memory` driver is per-process and is wiped on restart (which also starts a new incident, logging everyone out).

### 2. Implement `Subject`

```go
type User struct{ ID string }

func (u *User) GetSubjectKey() string { return u.ID } // becomes the `sub` claim
```

### 3. Issue a token pair (login)

`Encode(subject, tokenType, iuc, iua, jti, pti) (token, atv, err)`

- `jti` and `pti` must be non-empty (`ErrEmptyTokenIdentifier`). Generate fresh UUIDs per pair, and make each token's `pti` the other token's `jti`; that link is what lets `Revoke` kill both.
- `iuc` (is using cookie): `true` for browsers. The access token then carries a SHA-256 hash of a random verifier, and the raw verifier (`atv`) is returned. `false` for mobile/CLI clients (no cookie binding).
- `atv` is only non-empty for access tokens. Put it in an `HttpOnly; Secure; SameSite` cookie. Never return it in a JSON body or anywhere JavaScript can read it.
- `iua` (user agent) is stored but **not checked** during validation.

```go
accessJTI, refreshJTI := uuid.NewString(), uuid.NewString()

access, atv, err := gofortify.Encode(user, gofortify.AccessToken, true, r.UserAgent(), accessJTI, refreshJTI)
if err != nil { /* 500, or 503 if errors.Is(err, gofortify.ErrBlacklistUnavailable) */ }
refresh, _, err := gofortify.Encode(user, gofortify.RefreshToken, true, r.UserAgent(), refreshJTI, accessJTI)
if err != nil { /* same */ }

http.SetCookie(w, &http.Cookie{
    Name: "atv", Value: atv, Path: "/",
    HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode,
    MaxAge: accessTTLMinutes * 60,
})
// return access (and refresh) to the client
```

`Encode` reads the blacklist (incident time), so it fails with `ErrBlacklistUnavailable` while redis is down.

### 4. Validate requests

```go
token := r.Header.Get("Authorization") // "Bearer <jwt>" or "<jwt>"

var atv *string
if c, err := r.Cookie("atv"); err == nil {
    atv = &c.Value
}

payload, err := gofortify.ValidateAccessToken(&token, atv)
if err != nil {
    // see "Mapping errors" below
}
userID := payload.SUB
```

- `ValidateAccessToken`, `ValidateRefreshToken` and `Revoke` take `*string` and **overwrite it in place** (the `Bearer ` prefix is stripped). Pass a copy if the original value is still needed.
- Pass `nil` for `atv` when the cookie is absent; a cookie-bound token then fails with `ErrMissingRequiredAccessTokenVerifierCookie`. Tokens issued with `iuc=false` ignore `atv`.
- Each validation reads the blacklist (one redis round trip for the incident time, one for the `jti`).
- Use `ValidateRefreshToken(&token)` only on the refresh endpoint; using the wrong token type returns `ErrInvalidTokenType`.

### 5. Refresh and logout

There is no built-in rotation. Implement rotation by revoking the presented refresh token before issuing a new pair:

```go
rt := refreshToken
payload, err := gofortify.ValidateRefreshToken(&rt)
if err != nil { /* 401 */ }

rt = refreshToken
if _, err := gofortify.Revoke(&rt); err != nil { /* 503 */ } // also revokes the paired access token

// look up the user by payload.SUB, then issue a new pair as in step 3
```

Logout: call `Revoke` with either token of the pair; it blacklists that token's `jti` for its remaining lifetime and its `pti` for the longest configured TTL, so both stop working. Also clear the `atv` cookie.

### Mapping errors

| Error | Suggested response |
|---|---|
| `ErrExpiredToken` | 401: expired, revoked, or issued before the incident time |
| `ErrInvalidTokenType` | 401 |
| `ErrMissingRequiredAccessTokenVerifierCookie`, `ErrInvalidAccessTokenVerifier` | 401 |
| `jwt.ErrTokenSignatureInvalid`, `jwt.ErrTokenInvalidIssuer`, `jwt.ErrTokenMalformed`, other errors from `Decode` | 401 |
| `ErrBlacklistUnavailable` | 503: the store could not be read or written; validation fails closed |
| `ErrBlacklistNotConfigured` | 500: no driver configured (startup bug) |
| `ErrEmptyTokenIdentifier` | 500: caller bug in `Encode` |
| `ErrConfigNotLoaded` | 500: `LoadJWTConfig` was never called |

Compare with `errors.Is`; store errors are wrapped.

### Custom blacklist driver

Set `JWT_BLACKLIST_DRIVER` empty and call `gofortify.SetBlacklist(myDriver)` after `LoadJWTConfig()`.

```go
type Blacklist interface {
    Get(key string) (any, error) // (nil, nil) when the key does not exist
    Set(key string, value any, expired time.Duration) error // expired == 0 means no expiry
    Delete(key string) error
}
```

Return a non-nil error from `Get` **only** when the store could not be read. Returning `nil, nil` for a failed read makes gofortify think the store was wiped and start a new incident, which logs out every user. `Get` must return the incident time as either `int64` or a decimal `string`.

## Working on this repository

- Go module `github.com/iqbalatma/gofortify/v2` (v2 uses the `/v2` import path), single package at the repo root; `cmd/main.go` is a runnable example (`go run ./cmd`, memory driver, EdDSA).
- Before finishing a change, run:
  ```bash
  gofmt -l .
  go vet ./...
  go test -race ./...
  ```
- Tests live in `gofortify_test.go`. `setup(t)` installs an HS256 config and a `flakyBlacklist` (memory driver that can simulate `Get`/`Set` failures). Override the incident-time clock with `nowFunc` rather than sleeping.
- `Config` and the blacklist are package globals; tests set them directly instead of going through `LoadJWTConfig`, whose `sync.Once` cannot be reset.
- Invariants to keep:
  - a failed blacklist read never writes the incident key;
  - validation fails closed (`ErrBlacklistUnavailable`) when the store is unreachable;
  - `Decode` pins the signing method and issuer and requires `exp`;
  - pair tokens are blacklisted for the longest TTL, not the revoked token's remaining lifetime;
  - the ATV hash stays a fast hash with constant-time comparison (the verifier is a random UUID, so bcrypt adds cost without security).
- `Blacklist`, `Encode`, the `Validate*` functions and `Revoke` are public API; changing their signatures is a breaking change and needs a new major or minor version and a README update.
- Keep `README.md` and this file in sync with behaviour changes.
