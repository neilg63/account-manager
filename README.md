# account-manager

User accounts for [Laravel for Rust](https://github.com/laravel/rust) applications, stored in
PostgreSQL. It is the Laravel port of the axum + SurrealDB `account-management` crate, and it
is a Laravel *package*: a library crate with a service provider that brings its own models,
migrations, routes and console commands, so several applications can share it.

It leans on the framework wherever the framework already does the job:

| Need | Provided by |
| --- | --- |
| Browser sessions, remember cookie, CSRF | Laravel's session guard (`Auth<User>`) |
| Password hashing | Laravel hashing (bcrypt, `BCRYPT_ROUNDS`) |
| Google / GitHub / Microsoft login | `laravel::auth::social` |
| Password reset links | `laravel::auth::Passwords` |
| Sending codes by email and SMS | `laravel::mail` and `laravel::sms` (provider chosen by `MAIL_MAILER` / `SMS_SENDER`) |
| Rate limiting | `laravel::rate_limit` and `Throttle` |
| Encrypting TOTP secrets | `laravel::crypt::Encrypted` |

What the package adds: accounts with an email address and/or mobile number, verification codes
with a registration id, TOTP, personal and service API tokens, OAuth 2 client credentials,
roles, groups, scoped permissions (`any` / `some` / `own`) and a route guard.

## Layout

`src` follows the Laravel application skeleton, so the code is where a Laravel developer
expects it:

| Directory | Holds |
| --- | --- |
| `config` | `AccountsConfig`, read from the environment |
| `console` | `accounts:grant-role`, `accounts:prune`, `accounts:purge-deleted`, `accounts:sms-test`, and the schedule |
| `events` | `UserRegistered`, `IdentifierVerified`, `UserActivated`, `UserLoggedIn`, `UserDeleted`, `UserRestored` |
| `http/handlers` | `auth`, `account`, `admin` |
| `http/middleware` | `Guard` and `guard` |
| `listeners` | An audit trail of those events in the application log |
| `models` | `User`, `VerificationCode`, `Role`, `Group`, `ApiToken`, `OauthClient` and their pivots |
| `routes` | `web`, `api`, plus `signup` and `shared`, which both of them mount |
| `services` | Not in the skeleton: permissions (`authz`), `codes`, `sms`, `tokens`, `totp` and the session user provider |

It stays a package: `lib.rs` holds the service provider where an application has `app.rs`,
and `src/bin/app.rs` is the small host application.

To react to an event in your application, write a listener for it:

```rust
use account_manager::events::UserActivated;
use laravel::event::{Event, listener};

#[listener]
pub async fn send_welcome(event: Event<UserActivated>) -> laravel::Result<()> {
    // ...
    Ok(())
}
```

## Using it in an application

```toml
# Cargo.toml of the application
account-manager = { path = "../account-manager" }
```

```rust
// src/app.rs
use account_manager::AccountsServiceProvider;

Application::configure()
    .with_providers(|providers| {
        providers.add(AccountsServiceProvider);
    })
    // Only the application may register guards, so this one line is yours to add.
    .with_auth(|auth, _| account_manager::register_auth(auth))
```

The package creates the `users` table, so delete the skeleton's own users migration and `User`
model, and use `account_manager::User` instead. Then:

```bash
cargo run -- migrate
```

```bash
cargo run -- accounts:grant-role you@example.com superadmin
```

The second command is how the first administrator comes to exist; after that, roles are
managed over HTTP. `accounts:prune` (scheduled daily) deletes expired codes and access tokens.

## Running it on its own

`src/bin/app.rs` is a minimal host application, for trying the package out:

```bash
cargo run --features app -- migrate
```

```bash
cargo run --features app -- serve
```

Copy `.env.example` to `.env` first and run `cargo run --features app -- key:generate`. Mail
and SMS go to the log until you configure a provider, and they are queued, so run
`cargo run --features app -- queue:work` to see them.

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `ACCOUNTS_REQUIRE_EMAIL_VERIFICATION` | `true` | An account stays `pending` until its email is confirmed |
| `ACCOUNTS_REQUIRE_PHONE_VERIFICATION` | `true` | The same for its mobile number |
| `ACCOUNTS_REQUIRE_REGISTRATION_ID` | `false` | `/auth/verify` insists on the id from `/auth/register` |
| `ACCOUNTS_CODE_TTL` | `15` | Minutes a code is valid |
| `ACCOUNTS_CODE_MAX_ATTEMPTS` | `5` | Wrong guesses before a code is spent |
| `ACCOUNTS_OAUTH_TOKEN_TTL` | `3600` | Default lifetime of an OAuth access token, in seconds |
| `ACCOUNTS_HOME` | `/` | Where a social login lands |
| `ACCOUNTS_TOTP_ISSUER` | app name | Name shown in authenticator apps |

Social login uses the framework's variables (`GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, and so
on) with the callback URL `{APP_URL}/auth/{provider}/callback`.

## Routes

Browser routes are in the `web` group (session and CSRF protection). Everything a client
without cookies needs is also under `/api`, authenticated with `Authorization: Bearer <token>`.

| Route | Purpose |
| --- | --- |
| `POST /auth/register`, `POST /api/auth/register` | Create an account; sends a code per identifier; returns `registration_id` |
| `POST /auth/verify`, `/api/auth/verify` | Confirm `{registration_id?, kind, value, code}` or a `codes` list |
| `POST /auth/resend`, `/api/auth/resend` | Send a fresh code |
| `POST /auth/login`, `POST /auth/logout` | Session login with `{identifier, password, code?, remember?}` |
| `POST /api/auth/token` | The same credentials for a 30-day personal token |
| `GET /auth/{provider}/redirect`, `/callback` | Social login |
| `POST /auth/forgot-password`, `POST /auth/reset-password`, `GET /auth/reset-password/{token}` | Password reset (the POSTs are also under `/api/auth`) |
| `POST /account/mfa/totp`, `POST .../confirm`, `DELETE /account/mfa/totp` | Authenticator app |
| `POST /account/password` | Change password |
| `POST /account/tokens`, `DELETE /account/tokens/{id}` | Personal API tokens (session only) |
| `POST /api/oauth/token` | OAuth 2 client-credentials grant (Basic or form credentials) |
| `GET /account/me`, `GET /api/me` | Who the credential is |
| `/account/groups...`, `/api/groups...` | Groups and members |
| `/account/admin/...`, `/api/admin/...` | Users (including delete and restore), roles, OAuth clients, service tokens |

`cargo run --features app -- route:list` prints every route. Package errors are JSON:
`{"error": "invalid_code", "message": "That code is not valid."}`. Validation errors use
Laravel's own `{"message", "errors"}` shape with a `422`.

## Guarding your own routes

```rust
use account_manager::{Guard, guard};

route.middleware(guard(Guard::session().or_api_key().roles(["editor", "admin"]))).group(|route| {
    route.get("/reports", reports::index);
});
route.post("/hooks/sync", hooks::sync).middleware(guard(Guard::oauth2().scope("sync:write").ip(["10.0.0.0/8"])));
route.get("/metrics", metrics::show).middleware(guard(Guard::api_key().trusted_ip(["127.0.0.1"])));
```

- `session`, `api_key` and `oauth2` are alternatives; `Guard::any()` accepts all three, `Guard::public()` none.
- `ip` restricts every caller. `trusted_ip` lets those addresses in with no credential.
- `roles` applies to users (a superadmin passes), `scope` to service tokens and OAuth clients, `perm` to everyone.

Inside a handler, `account_manager::require_principal(&request).await?` returns the
`Principal`, and the record-level rules are `user.ensure_act(Action::Edit, &record)?` and
`user.list_filter("blog_posts", Action::View)` for any type that implements `Resource`.

## Permissions

A permission is `{group}__{action}_{scope}`: `user_accounts__edit_any`, `..._some` (limited to
contexts such as `("group", "editors")`, or the dynamic `@member` / `@managed`), `..._own`.
Roles hold permissions, users hold roles, and everyone signed in has the `authenticated` role.
Token scopes use the same keys (`*` and `prefix*` wildcards allowed); scopes of your own
should be written `name:action`, such as `reports:read`.

## SMS providers

Laravel for Rust 0.4 has a fixed list of SMS senders (`telnyx` and `log`) and no way to register
another. So text messages go through the package's own gateway when `ACCOUNTS_SMS_CONFIG` names
a provider file; without it they still go through `laravel::sms`.

```ini
ACCOUNTS_SMS_CONFIG=config/sms.toml
CM_PRODUCT_TOKEN=...
```

```toml
use = ["cm", "twilio"]          # tried in order until one accepts the message
from = "Example"

[[routes]]                       # optional: other providers for some calling codes
prefixes = ["31", "49"]
use = ["cm-whatsapp", "cm"]

[providers.cm]
url = "https://gw.messaging.cm.com/v1.0/message"
auth = { type = "header", name = "X-CM-PRODUCTTOKEN", value = "${CM_PRODUCT_TOKEN}" }
success = { path = "errorCode", equals = 0, allow_missing = true }
json = { messages = { msg = [{ from = "{{from}}", to = [{ number = "{{to_00}}" }], body = { type = "auto", content = "{{text}}" } }] } }
```

The file may be TOML, JSON or YAML; `config/sms.example.*` has CM.com (live, trial and
WhatsApp), Twilio, Telnyx and one example of each authentication type.

| `auth.type` | What it does |
| --- | --- |
| `none` (default) | Nothing added; put the credentials in the body or URL as `${NAME}` |
| `bearer` | `Authorization: Bearer <token>` |
| `basic` | HTTP basic authentication |
| `header` | An API key in a header you name |
| `query` | An API key in the query string (the URL is kept out of logs) |
| `oauth2` | Client credentials: fetches a token from `token_url`, caches it until it nears expiry |
| `login` | A sign-in request you describe; reads a token from its JSON answer, caches it, and sends it in a header you choose |

For `oauth2` and `login`, a `401` or `403` on a message makes the gateway sign in again once.
Tokens are kept in the application cache, so use a shared `CACHE_STORE` with several servers.

| Placeholder | Value |
| --- | --- |
| `${NAME}` | An environment variable, read when the file is loaded; a missing one is an error |
| `{{to}}`, `{{to_digits}}`, `{{to_00}}` | `+447700900123`, `447700900123`, `00447700900123` |
| `{{from}}`, `{{text}}`, `{{id}}` | The sender, the message, a unique id per message |
| `{{token}}` | In an `auth` block, the token it obtained |

Each provider takes `url`, `method`, `headers`, `query`, one of `json` / `form` / `body`,
`timeout_secs`, `success` (for APIs that answer `200` on failure) and `message_id_path`.

Try a configuration with `accounts:sms-test <number> [--provider name]`. Your own code can
send through the same gateway with `account_manager::sms::send(to, text)` or `queue(to, text)`.

## Deleting accounts

Deleting is separate from `status`. `status` (`pending`, `active`, `suspended`) says whether an
account may sign in; `deleted_at` says whether it still exists as far as the application is
concerned. A deleted account keeps its status and gets it back when restored.

Laravel for Rust 0.7 only provides the column (`table.soft_deletes()`); it has no model-level
soft deletes, so the package implements them:

| Piece | What it does |
| --- | --- |
| `user.soft_delete().await?` | Sets `deleted_at`, revokes the account's API tokens, drops its pending codes. The row, roles and group memberships stay |
| `user.restore().await?` | Clears `deleted_at`; `409 identifier_taken` if a live account now has its email, mobile or social login |
| `User::live()`, `User::find_live(id)`, `User::not_deleted()` | Queries that leave deleted accounts out. `User::query()` and `User::find` still see them, so use these in your own code |
| `AccountUsers` | The session guard's user provider. It never returns a deleted account, so old sessions and remember cookies stop working, in your own `Authenticated<User>` handlers too |
| `DELETE /admin/users/{id}` | Soft delete (`user_accounts__delete_any`, `_some` or `_own`) |
| `POST /admin/users/{id}/restore` | Restore (`user_accounts__delete_any`) |
| `GET /admin/users?deleted=only` or `with` | List deleted accounts (`user_accounts__delete_any`) |
| `accounts:purge-deleted --days 30` | Permanently deletes accounts soft-deleted that long ago; the foreign keys remove their tokens, roles and memberships |

The unique indexes on `email`, `phone` and `(provider, provider_id)` only cover live rows
(`WHERE deleted_at IS NULL`), so a deleted account's identifiers can be registered again.
`accounts:purge-deleted` is not scheduled; run it or schedule it yourself if you want one.

## Tests

`cargo test` runs the flows in `tests/flows.rs` against the PostgreSQL in `DATABASE_URL`. The
framework gives each test a numbered copy of the database and rolls every test back.

## Differences from the SurrealDB crate

- Browser sessions replace the EdDSA JWT and refresh-token pair. API clients get a personal token from `POST /api/auth/token`.
- OAuth access tokens are opaque and stored hashed, not JWTs, so revoking a client is immediate.
- Passwords are bcrypt (the framework's hasher), not Argon2id.
- Codes are delivered by the framework's mail and SMS drivers, which replaces the JSON/YAML/TOML `HttpSender`. Another provider is a custom mailer or SMS sender registered with the framework.
- Guards are route middleware built with `Guard`; there is no `#[guard]` attribute macro.
- Not ported: plans, profiles, runtime settings stored in the database (now environment variables), role rule trees, group-to-group relations, the token usage log, and the OpenID discovery document.
