//! What a signed-in user does to their own account. `me` and the token list work with a
//! session or a personal token; the rest need a session.

use laravel::auth::Auth;
use laravel::hash::{self, Password};
use laravel::model::update;
use laravel::prelude::*;
use laravel::time::{Timestamp, ToSpan};
use laravel::validation::ValidRequest;
use serde_json::{Value, json};

use crate::authz::{CurrentUser, Principal, require_principal};
use crate::config::AccountsConfig;
use crate::error::{fail, invalid, not_found};
use crate::http::handlers::auth::{Login, throttled_credentials};
use crate::models::{ApiToken, User};
use crate::tokens::{self, NewToken};
use crate::totp;

async fn session_user(request: &Request) -> laravel::Result<CurrentUser> {
    let principal = require_principal(request).await?;
    let user = principal.require_user()?;
    user.require_session()?;
    Ok(user.clone())
}

/// `GET /account/me` and `GET /api/me`: who the credential is, with roles and permissions.
pub async fn me(request: Request) -> laravel::Result<Json<Value>> {
    Ok(Json(require_principal(&request).await?.summary()))
}

/// `POST /account/mfa/totp`: starts enrolment. The secret only counts once a code confirms it.
pub async fn totp_enroll(request: Request) -> laravel::Result<Json<Value>> {
    let current = session_user(&request).await?;
    if current.user.has_totp() {
        return Err(fail(StatusCode::CONFLICT, "mfa_already_enabled", "An authenticator app is already set up. Remove it first."));
    }
    let mut user = current.user;
    let secret = totp::generate_secret();
    update!(user { totp_secret: secret.clone(), totp_confirmed_at: None::<Timestamp> }).await?;

    let config = laravel::config();
    let accounts = config.section::<AccountsConfig>();
    let issuer = if accounts.totp_issuer.is_empty() { config.app.name.clone() } else { accounts.totp_issuer.clone() };
    let label = user.email.clone().or(user.phone.clone()).unwrap_or_else(|| user.name.clone());
    Ok(Json(json!({ "secret": secret, "otpauth_url": totp::otpauth_url(&issuer, &label, &secret) })))
}

#[laravel::input]
#[validate(anyone)]
pub struct TotpCode {
    #[validate(required, digits(6))]
    code: String,
}

fn check_totp(user: &User, code: &str) -> laravel::Result<()> {
    let Some(secret) = &user.totp_secret else {
        return Err(invalid("mfa_not_started", "Start authenticator setup first."));
    };
    if totp::verify(secret, code) { Ok(()) } else { Err(invalid("invalid_mfa_code", "That authenticator code is not valid.")) }
}

/// `POST /account/mfa/totp/confirm`: from now on, logging in needs a code.
pub async fn totp_confirm(input: ValidRequest<TotpCode>) -> laravel::Result<Json<Value>> {
    let mut user = session_user(input.request()).await?.user;
    check_totp(&user, &input.code)?;
    update!(user { totp_confirmed_at: laravel::now() }).await?;
    Ok(Json(json!({ "status": "enabled" })))
}

/// `DELETE /account/mfa/totp`: needs a current code.
pub async fn totp_disable(input: ValidRequest<TotpCode>) -> laravel::Result<Json<Value>> {
    let mut user = session_user(input.request()).await?.user;
    check_totp(&user, &input.code)?;
    update!(user { totp_secret: None::<String>, totp_confirmed_at: None::<Timestamp> }).await?;
    Ok(Json(json!({ "status": "disabled" })))
}

#[laravel::input]
#[validate(anyone)]
pub struct ChangePassword {
    current_password: Option<Password>,
    #[validate(required, password)]
    password: Password,
}

/// `POST /account/password`: changing the password signs the user out of their other devices.
/// An account created through a social login has no password yet and may set one.
pub async fn change_password(auth: Auth<User>, input: ValidRequest<ChangePassword>) -> laravel::Result<Json<Value>> {
    let user = session_user(input.request()).await?.user;
    if let Some(stored) = &user.password {
        let matches = match &input.current_password {
            Some(current) => hash::check(current, stored).await,
            None => false,
        };
        if !matches {
            return Err(invalid("invalid_password", "The current password is not correct."));
        }
    }
    auth.update_password(&input.password).await?;
    Ok(Json(json!({ "status": "updated" })))
}

#[laravel::input]
#[validate(anyone)]
pub struct NewTokenInput {
    #[validate(required, max_length(120))]
    pub name: String,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub allowed_ips: Vec<String>,
    #[validate(min_value(1), max_value(3650))]
    pub expires_in_days: Option<i64>,
}

impl NewTokenInput {
    pub fn into_new(self) -> NewToken {
        NewToken {
            name: self.name,
            scopes: self.scopes,
            allowed_ips: self.allowed_ips,
            expires_at: self.expires_in_days.map(|days| (laravel::now() + (days * 24).hours()).into()),
        }
    }
}

pub fn token_json(token: &ApiToken, plain: &str) -> Value {
    json!({ "token": plain, "token_type": "Bearer", "id": token.id, "name": token.name, "kind": token.kind,
            "scopes": token.scopes, "allowed_ips": token.allowed_ips, "expires_at": token.expires_at })
}

/// `POST /account/tokens`: a personal API token. The plain token is only shown here.
pub async fn create_token(input: ValidRequest<NewTokenInput>) -> laravel::Result<(StatusCode, Json<Value>)> {
    let current = session_user(input.request()).await?;
    current.ensure("api_tokens__create_own")?;
    let (form, _) = input.into_parts();
    let (token, plain) = tokens::create_personal_token(&current.user, form.into_new()).await?;
    Ok((StatusCode::CREATED, Json(token_json(&token, &plain))))
}

/// `GET /account/tokens`
pub async fn list_tokens(request: Request) -> laravel::Result<Json<Value>> {
    let principal = require_principal(&request).await?;
    let user = principal.require_user()?;
    user.ensure("api_tokens__view_own")?;
    let tokens = ApiToken::query().filter(ApiToken::user_id.eq(user.id())).latest(ApiToken::created_at).get().await?;
    Ok(Json(json!({ "data": tokens })))
}

/// `DELETE /account/tokens/{id}`
pub async fn revoke_token(Params(id): Params<i64>, request: Request) -> laravel::Result<Json<Value>> {
    let current = session_user(&request).await?;
    current.ensure("api_tokens__delete_own")?;
    let token = ApiToken::query()
        .filter(ApiToken::id.eq(id) & ApiToken::user_id.eq(current.id()))
        .first()
        .await?
        .ok_or_else(|| not_found("No such token."))?;
    tokens::revoke_token(token).await?;
    Ok(Json(json!({ "status": "revoked" })))
}

/// `POST /api/auth/token`: for clients without a cookie jar. Trades an identifier and password
/// (and authenticator code) for a personal token.
pub async fn issue_token(input: ValidRequest<Login>) -> laravel::Result<(StatusCode, Json<Value>)> {
    let user = throttled_credentials(&input.identifier, &input.password, input.code.as_deref(), input.request().ip()).await?;
    let new = NewToken { name: "API login".into(), expires_at: Some((laravel::now() + (30 * 24).hours()).into()), ..NewToken::default() };
    let (token, plain) = tokens::create_personal_token(&user, new).await?;
    crate::events::UserLoggedIn { user_id: user.id, method: "api_key".into() }.dispatch().await?;
    let mut body = token_json(&token, &plain);
    body["user"] = json!(user);
    Ok((StatusCode::CREATED, Json(body)))
}

#[laravel::input]
struct TokenRequest {
    grant_type: Option<String>,
    client_id: Option<String>,
    client_secret: Option<String>,
    scope: Option<String>,
}

/// `POST /api/oauth/token`: the OAuth 2 client-credentials grant. The client sends its id and
/// secret as HTTP Basic credentials or as form fields.
pub async fn oauth_token(request: Request) -> laravel::Result<Response> {
    let form: TokenRequest = request.parse()?;
    if form.grant_type.as_deref() != Some("client_credentials") {
        return Err(fail(StatusCode::BAD_REQUEST, "unsupported_grant_type", "Only the client_credentials grant is supported."));
    }
    let basic = request
        .header("authorization")
        .and_then(|header| header.strip_prefix("Basic "))
        .and_then(|encoded| data_encoding::BASE64.decode(encoded.trim().as_bytes()).ok())
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .and_then(|pair| pair.split_once(':').map(|(id, secret)| (id.to_owned(), secret.to_owned())));
    let (client_id, secret) = match (basic, form.client_id, form.client_secret) {
        (Some(pair), _, _) => pair,
        (None, Some(id), Some(secret)) => (id, secret),
        _ => return Err(fail(StatusCode::UNAUTHORIZED, "invalid_client", "Send the client id and secret.")),
    };
    let token = tokens::client_credentials_grant(&client_id, &secret, form.scope.as_deref(), request.ip()).await?;
    Ok(Json(token).into_response().with_header("cache-control", "no-store"))
}

/// A principal that holds `permission`, for the admin handlers.
pub async fn authorize(request: &Request, permission: &str) -> laravel::Result<Principal> {
    let principal = require_principal(request).await?;
    principal.ensure(permission)?;
    Ok(principal)
}
