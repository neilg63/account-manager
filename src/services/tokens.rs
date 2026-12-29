//! Static API tokens and OAuth 2 client credentials. Only SHA-256 hashes are stored; the
//! plain token is shown once, when it is created.

use std::net::IpAddr;

use laravel::db::Json;
use laravel::model::{create, update};
use laravel::prelude::*;
use laravel::time::{Timestamp, ToSpan};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::authz::{AuthMethod, CurrentUser, Principal, ServiceAccount};
use crate::error::{fail, invalid};
use crate::models::{ApiToken, OauthAccessToken, OauthClient, User};

pub const PERSONAL_PREFIX: &str = "acct_pat_";
pub const SERVICE_PREFIX: &str = "acct_svc_";
pub const OAUTH_PREFIX: &str = "acct_oat_";
pub const SECRET_PREFIX: &str = "acct_sec_";

pub fn sha256_hex(text: &str) -> String {
    hex::encode(Sha256::digest(text.as_bytes()))
}

/// `*` covers everything, `user_accounts__*` a prefix, anything else one key.
pub fn scope_matches(scope: &str, key: &str) -> bool {
    scope == "*" || scope == key || scope.strip_suffix('*').is_some_and(|prefix| key.starts_with(prefix))
}

pub fn parse_cidr(text: &str) -> Option<(IpAddr, u8)> {
    let (addr, bits) = match text.split_once('/') {
        Some((addr, bits)) => (addr.trim().parse::<IpAddr>().ok()?, bits.trim().parse::<u8>().ok()?),
        None => {
            let addr = text.trim().parse::<IpAddr>().ok()?;
            (addr, if addr.is_ipv4() { 32 } else { 128 })
        }
    };
    (bits <= if addr.is_ipv4() { 32 } else { 128 }).then_some((addr, bits))
}

pub fn cidr_contains(net: IpAddr, bits: u8, ip: IpAddr) -> bool {
    match (net, ip) {
        (IpAddr::V4(net), IpAddr::V4(ip)) => bits == 0 || (u32::from(net) ^ u32::from(ip)) >> (32 - bits as u32) == 0,
        (IpAddr::V6(net), IpAddr::V6(ip)) => bits == 0 || (u128::from(net) ^ u128::from(ip)) >> (128 - bits as u32) == 0,
        _ => false,
    }
}

/// An empty list allows every address.
pub fn ip_allowed(allowed: &[String], ip: IpAddr) -> bool {
    allowed.is_empty() || allowed.iter().filter_map(|cidr| parse_cidr(cidr)).any(|(net, bits)| cidr_contains(net, bits, ip))
}

fn check_cidrs(list: &[String]) -> laravel::Result<()> {
    match list.iter().find(|cidr| parse_cidr(cidr).is_none()) {
        Some(bad) => Err(invalid("invalid_ip_range", format!("`{bad}` is not an IP address or CIDR range."))),
        None => Ok(()),
    }
}

fn invalid_token() -> laravel::Error {
    fail(StatusCode::UNAUTHORIZED, "invalid_token", "The token is unknown, expired or revoked.")
}

fn ip_refused() -> laravel::Error {
    fail(StatusCode::FORBIDDEN, "ip_not_allowed", "This credential can't be used from your address.")
}

#[derive(Debug, Default)]
pub struct NewToken {
    pub name: String,
    pub scopes: Vec<String>,
    pub allowed_ips: Vec<String>,
    pub expires_at: Option<Timestamp>,
}

/// A personal token acts as its user, narrowed to its scopes. Returns the row and the plain token.
pub async fn create_personal_token(user: &User, new: NewToken) -> laravel::Result<(ApiToken, String)> {
    store_token(Some(user.id), "personal", PERSONAL_PREFIX, new).await
}

/// A service token acts as an integration: it may do exactly what its scopes name.
pub async fn create_service_token(new: NewToken) -> laravel::Result<(ApiToken, String)> {
    store_token(None, "service", SERVICE_PREFIX, new).await
}

async fn store_token(user_id: Option<i64>, kind: &str, prefix: &str, new: NewToken) -> laravel::Result<(ApiToken, String)> {
    check_cidrs(&new.allowed_ips)?;
    let plain = format!("{prefix}{}", laravel::str::random(40));
    let token = create!(ApiToken {
        user_id,
        kind,
        name: new.name,
        token_hash: sha256_hex(&plain),
        scopes: Json(new.scopes),
        allowed_ips: Json(new.allowed_ips),
        expires_at: new.expires_at,
    })
    .await?;
    Ok((token, plain))
}

pub async fn revoke_token(mut token: ApiToken) -> laravel::Result<()> {
    update!(token { revoked_at: laravel::now() }).await?;
    Ok(())
}

#[derive(Debug, Default)]
pub struct NewClient {
    pub name: String,
    pub scopes: Vec<String>,
    pub allowed_ips: Vec<String>,
    pub token_ttl: Option<i32>,
}

/// Registers an OAuth 2 client. Returns the row and the plain client secret.
pub async fn create_oauth_client(new: NewClient, default_ttl: i32) -> laravel::Result<(OauthClient, String)> {
    check_cidrs(&new.allowed_ips)?;
    let secret = format!("{SECRET_PREFIX}{}", laravel::str::random(40));
    let client = create!(OauthClient {
        client_id: format!("cid_{}", laravel::str::random(24)),
        secret_hash: sha256_hex(&secret),
        name: new.name,
        scopes: Json(new.scopes),
        allowed_ips: Json(new.allowed_ips),
        token_ttl: new.token_ttl.unwrap_or(default_ttl).clamp(60, 86_400),
    })
    .await?;
    Ok((client, secret))
}

#[derive(Debug, Serialize)]
pub struct AccessToken {
    pub access_token: String,
    pub token_type: &'static str,
    pub expires_in: i32,
    pub scope: String,
}

/// The OAuth 2 client-credentials grant. `scope` narrows the token to some of the client's
/// scopes; asking for one the client doesn't hold is `invalid_scope`.
pub async fn client_credentials_grant(client_id: &str, secret: &str, scope: Option<&str>, ip: IpAddr) -> laravel::Result<AccessToken> {
    let bad_client = || fail(StatusCode::UNAUTHORIZED, "invalid_client", "Unknown client or wrong secret.");
    let client = OauthClient::first_where(OauthClient::client_id.eq(client_id)).await?.ok_or_else(bad_client)?;
    if client.revoked_at.is_some() || client.secret_hash != sha256_hex(secret) {
        return Err(bad_client());
    }
    if !ip_allowed(&client.allowed_ips, ip) {
        return Err(ip_refused());
    }
    let scopes: Vec<String> = match scope.map(str::trim).filter(|scope| !scope.is_empty()) {
        None => client.scopes.to_vec(),
        Some(requested) => {
            let requested: Vec<String> = requested.split_whitespace().map(str::to_owned).collect();
            if let Some(extra) = requested.iter().find(|wanted| !client.scopes.iter().any(|held| scope_matches(held, wanted))) {
                return Err(fail(StatusCode::BAD_REQUEST, "invalid_scope", format!("The client doesn't hold the scope `{extra}`.")));
            }
            requested
        }
    };
    let plain = format!("{OAUTH_PREFIX}{}", laravel::str::random(48));
    create!(OauthAccessToken {
        oauth_client_id: client.id,
        token_hash: sha256_hex(&plain),
        scopes: Json(scopes.clone()),
        expires_at: laravel::now() + i64::from(client.token_ttl).seconds(),
    })
    .await?;
    Ok(AccessToken { access_token: plain, token_type: "Bearer", expires_in: client.token_ttl, scope: scopes.join(" ") })
}

/// Turns a bearer token into a principal. The token's row, owner and client are read on every
/// request, so revoking any of them takes effect at once.
pub async fn authenticate_bearer(token: &str, ip: IpAddr) -> laravel::Result<Principal> {
    let now = crate::now();
    if token.starts_with(OAUTH_PREFIX) {
        let access = OauthAccessToken::first_where(OauthAccessToken::token_hash.eq(sha256_hex(token))).await?.ok_or_else(invalid_token)?;
        if access.expires_at <= now {
            return Err(invalid_token());
        }
        let client = OauthClient::find(access.oauth_client_id).await?.ok_or_else(invalid_token)?;
        if client.revoked_at.is_some() {
            return Err(invalid_token());
        }
        if !ip_allowed(&client.allowed_ips, ip) {
            return Err(ip_refused());
        }
        return Ok(Principal::Service(ServiceAccount { name: client.name, method: AuthMethod::OAuth2, scopes: access.scopes.to_vec() }));
    }
    if !(token.starts_with(PERSONAL_PREFIX) || token.starts_with(SERVICE_PREFIX)) {
        return Err(invalid_token());
    }
    let mut row = ApiToken::first_where(ApiToken::token_hash.eq(sha256_hex(token))).await?.ok_or_else(invalid_token)?;
    if row.revoked_at.is_some() || row.expires_at.is_some_and(|expires| expires <= now) {
        return Err(invalid_token());
    }
    if !ip_allowed(&row.allowed_ips, ip) {
        return Err(ip_refused());
    }
    // One write a minute per token is enough to show it is in use.
    if row.last_used_at.is_none_or(|used| used + 1.minutes() < now) {
        update!(row { last_used_at: now }).await?;
    }
    match row.user_id {
        Some(user_id) => {
            let user = User::find_live(user_id).await?.filter(User::is_active).ok_or_else(invalid_token)?;
            let current = CurrentUser::load(user, AuthMethod::ApiKey, Some(row.scopes.to_vec())).await?;
            Ok(Principal::User(Box::new(current)))
        }
        None => Ok(Principal::Service(ServiceAccount { name: row.name, method: AuthMethod::ApiKey, scopes: row.scopes.to_vec() })),
    }
}
