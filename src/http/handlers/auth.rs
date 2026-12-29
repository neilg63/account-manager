//! Registration, verification, login, logout, social login and password resets. These run in
//! the `web` group, because they use the session.

use laravel::auth::social::{self, Provider};
use laravel::auth::{Auth, Passwords};
use laravel::config::Section;
use laravel::hash::{self, Password, PasswordHash};
use laravel::model::{create, update};
use laravel::prelude::*;
use laravel::rate_limit::{self, Limit};
use laravel::validation::{ValidRequest, invalid};
use serde_json::{Value, json};

use crate::codes::{self, KIND_EMAIL, KIND_PHONE};
use crate::config::AccountsConfig;
use crate::error::{fail, invalid as invalid_error};
use crate::events::{IdentifierVerified, UserActivated, UserLoggedIn, UserRegistered};
use crate::models::{STATUS_ACTIVE, STATUS_PENDING, STATUS_SUSPENDED, User};
use crate::tokens::sha256_hex;
use crate::totp;

/// Keeps a leading `+` and the digits, and checks the result is an E.164 number.
pub fn normalize_phone(raw: &str) -> Option<String> {
    let digits: String = raw.chars().filter(char::is_ascii_digit).collect();
    let valid = raw.trim().starts_with('+') && (7..=15).contains(&digits.len()) && !digits.starts_with('0');
    valid.then(|| format!("+{digits}"))
}

pub async fn find_by_identifier(identifier: &str) -> laravel::Result<Option<User>> {
    let identifier = identifier.trim();
    if identifier.contains('@') {
        return User::live().filter(User::email.eq(identifier.to_lowercase())).first().await;
    }
    match normalize_phone(identifier) {
        Some(phone) => User::live().filter(User::phone.eq(phone)).first().await,
        None => Ok(None),
    }
}

#[laravel::input]
#[validate(anyone)]
pub struct Register {
    #[validate(required, max_length(255))]
    name: String,
    #[transform(lowercase)]
    #[validate(email, max_length(255))]
    email: Option<String>,
    #[validate(max_length(32))]
    phone: Option<String>,
    #[validate(required, password)]
    password: Password,
}

/// `POST /auth/register`: creates the account and sends a code to each identifier that must be
/// verified. The response's `registration_id` ties the later `/auth/verify` calls to this sign-up.
pub async fn register(config: Section<AccountsConfig>, Valid(form): Valid<Register>) -> laravel::Result<(StatusCode, Json<Value>)> {
    let phone = match &form.phone {
        Some(raw) => match normalize_phone(raw) {
            Some(phone) => Some(phone),
            None => invalid!(phone => "Enter the mobile number in international format, such as +447700900123."),
        },
        None => None,
    };
    if form.email.is_none() && phone.is_none() {
        invalid!(email => "Enter an email address or a mobile number.");
    }
    if let Some(email) = &form.email
        && User::live().filter(User::email.eq(email)).exists().await?
    {
        invalid!(email => "That email address is already registered.");
    }
    if let Some(phone) = &phone
        && User::live().filter(User::phone.eq(phone)).exists().await?
    {
        invalid!(phone => "That mobile number is already registered.");
    }

    let mut pending = Vec::new();
    if let Some(email) = form.email.as_deref().filter(|_| config.require_email_verification) {
        pending.push((KIND_EMAIL, email.to_owned()));
    }
    if let Some(phone) = phone.as_deref().filter(|_| config.require_phone_verification) {
        pending.push((KIND_PHONE, phone.to_owned()));
    }
    let registration_id = format!("reg_{}", laravel::str::random(32));
    let user = create!(User {
        name: &form.name,
        email: form.email.clone(),
        phone: phone.clone(),
        password: &form.password,
        status: if pending.is_empty() { STATUS_ACTIVE } else { STATUS_PENDING },
        registration_hash: sha256_hex(&registration_id),
    })
    .await?;
    for (kind, target) in &pending {
        codes::issue(&user, kind, target, &config).await?;
    }
    UserRegistered { user_id: user.id }.dispatch().await?;
    if pending.is_empty() {
        UserActivated { user_id: user.id }.dispatch().await?;
    }

    let pending: Vec<Value> = pending.iter().map(|(kind, target)| json!({ "kind": kind, "value": target })).collect();
    Ok((
        StatusCode::CREATED,
        Json(json!({ "registration_id": registration_id, "user_id": user.id, "status": user.status, "pending": pending })),
    ))
}

#[laravel::input]
pub struct CodeEntry {
    #[validate(required, one_of(["email", "phone"]))]
    kind: String,
    #[validate(required)]
    value: String,
    #[validate(required)]
    code: String,
}

#[laravel::input]
#[validate(anyone)]
pub struct Verify {
    registration_id: Option<String>,
    #[validate(one_of(["email", "phone"]))]
    kind: Option<String>,
    value: Option<String>,
    code: Option<String>,
    /// Several identifiers at once, instead of `kind`, `value` and `code`.
    #[serde(default)]
    codes: Vec<CodeEntry>,
}

/// `POST /auth/verify`: confirms one identifier, or several with `codes`. Once every required
/// identifier is confirmed the account becomes `active` and may log in.
pub async fn verify(config: Section<AccountsConfig>, Valid(form): Valid<Verify>) -> laravel::Result<Json<Value>> {
    let mut entries: Vec<(String, String, String)> = form.codes.into_iter().map(|entry| (entry.kind, entry.value, entry.code)).collect();
    if let (Some(kind), Some(value), Some(code)) = (form.kind, form.value, form.code) {
        entries.push((kind, value, code));
    }
    if entries.is_empty() {
        invalid!(code => "Send `kind`, `value` and `code`, or a `codes` list.");
    }
    if config.require_registration_id && form.registration_id.is_none() {
        invalid!(registration_id => "The registration id from the sign-up response is required.");
    }
    let registration_hash = form.registration_id.as_deref().map(sha256_hex);
    let bad_code = || invalid_error("invalid_code", "That code is not valid.");

    let mut verified = Vec::new();
    let mut account: Option<User> = None;
    for (kind, value, code) in entries {
        let value = if kind == KIND_PHONE { normalize_phone(&value).ok_or_else(bad_code)? } else { value.trim().to_lowercase() };
        rate_limit::attempt(&format!("accounts:verify:{value}"), Limit::per_minute(10)).await??;
        let Some(mut user) = find_by_identifier(&value).await? else { return Err(bad_code()) };
        // A wrong registration id is refused before the code is looked at, so it can't be used
        // to burn another person's attempts.
        if let Some(hash) = &registration_hash
            && user.registration_hash.as_ref() != Some(hash)
        {
            return Err(bad_code());
        }
        codes::consume(&user, &kind, &value, &code, &config).await?;
        if kind == KIND_EMAIL {
            update!(user { email_verified_at: laravel::now() }).await?;
        } else {
            update!(user { phone_verified_at: laravel::now() }).await?;
        }
        IdentifierVerified { user_id: user.id, kind: kind.clone(), value: value.clone() }.dispatch().await?;
        verified.push(json!({ "kind": kind, "value": value }));
        account = Some(user);
    }

    let mut user = account.expect("at least one code was checked");
    let email_done = user.email.is_none() || user.email_verified_at.is_some() || !config.require_email_verification;
    let phone_done = user.phone.is_none() || user.phone_verified_at.is_some() || !config.require_phone_verification;
    if user.status == STATUS_PENDING && email_done && phone_done {
        update!(user { status: STATUS_ACTIVE, registration_hash: None::<String> }).await?;
        UserActivated { user_id: user.id }.dispatch().await?;
    }
    Ok(Json(json!({ "user_id": user.id, "status": user.status, "verified": verified })))
}

#[laravel::input]
#[validate(anyone)]
pub struct Resend {
    registration_id: Option<String>,
    #[validate(required, one_of(["email", "phone"]))]
    kind: String,
    #[validate(required)]
    value: String,
}

/// `POST /auth/resend`: sends a fresh code. The answer is the same whether or not the
/// identifier belongs to an account.
pub async fn resend(config: Section<AccountsConfig>, Valid(form): Valid<Resend>) -> laravel::Result<(StatusCode, Json<Value>)> {
    let value = if form.kind == KIND_PHONE { normalize_phone(&form.value).unwrap_or_default() } else { form.value.trim().to_lowercase() };
    rate_limit::attempt(&format!("accounts:resend:{value}"), Limit::per_minute(3)).await??;
    if let Some(user) = find_by_identifier(&value).await? {
        let already = if form.kind == KIND_EMAIL { user.email_verified_at.is_some() } else { user.phone_verified_at.is_some() };
        let id_matches = match (&form.registration_id, config.require_registration_id) {
            (Some(id), _) => user.registration_hash == Some(sha256_hex(id)),
            (None, required) => !required,
        };
        if !already && id_matches {
            codes::issue(&user, &form.kind, &value, &config).await?;
        }
    }
    Ok((StatusCode::ACCEPTED, Json(json!({ "status": "sent" }))))
}

/// Checks an identifier, password and (when the account has one) authenticator code.
pub async fn check_credentials(identifier: &str, password: &Password, code: Option<&str>) -> laravel::Result<User> {
    let bad = || fail(StatusCode::UNAUTHORIZED, "invalid_credentials", "These credentials do not match our records.");
    let user = find_by_identifier(identifier).await?.ok_or_else(bad)?;
    let Some(stored) = &user.password else { return Err(bad()) };
    if !hash::check(password, stored).await {
        return Err(bad());
    }
    match user.status.as_str() {
        STATUS_PENDING => return Err(fail(StatusCode::FORBIDDEN, "verification_required", "Verify your email address or mobile number first.")),
        STATUS_SUSPENDED => return Err(fail(StatusCode::FORBIDDEN, "account_suspended", "This account has been suspended.")),
        _ => {}
    }
    if user.has_totp() {
        let Some(code) = code else {
            return Err(fail(StatusCode::UNAUTHORIZED, "mfa_required", "Send the code from your authenticator app as `code`."));
        };
        if !totp::verify(user.totp_secret.as_deref().map(String::as_str).unwrap_or_default(), code) {
            return Err(fail(StatusCode::UNAUTHORIZED, "invalid_mfa_code", "That authenticator code is not valid."));
        }
    }
    Ok(user)
}

/// Five failed logins a minute for one identifier from one address.
pub async fn throttled_credentials(identifier: &str, password: &Password, code: Option<&str>, ip: std::net::IpAddr) -> laravel::Result<User> {
    let limit = Limit::per_minute(5);
    let key = format!("accounts:login:{}|{ip}", identifier.trim().to_lowercase());
    rate_limit::check(&key, limit).await??;
    match check_credentials(identifier, password, code).await {
        Ok(user) => {
            rate_limit::clear(&key).await?;
            Ok(user)
        }
        Err(error) => {
            rate_limit::hit(&key, limit).await?;
            Err(error)
        }
    }
}

#[laravel::input]
#[validate(anyone)]
pub struct Login {
    /// An email address or a mobile number.
    #[validate(required)]
    pub identifier: String,
    #[validate(required)]
    pub password: Password,
    /// The authenticator code, for accounts with TOTP switched on.
    pub code: Option<String>,
    #[serde(default)]
    pub remember: bool,
}

/// `POST /auth/login`: starts a session (and a remember cookie with `remember`).
pub async fn login(auth: Auth<User>, input: ValidRequest<Login>) -> laravel::Result<Json<Value>> {
    let user = throttled_credentials(&input.identifier, &input.password, input.code.as_deref(), input.request().ip()).await?;
    auth.login(&user).remember(input.remember).await?;
    UserLoggedIn { user_id: user.id, method: "session".into() }.dispatch().await?;
    Ok(Json(json!({ "user": user })))
}

/// `POST /auth/logout`
pub async fn logout(auth: Auth<User>) -> laravel::Result<Json<Value>> {
    auth.logout().await?;
    Ok(Json(json!({ "status": "logged_out" })))
}

/// `GET /auth/{provider}/redirect`: sends the browser to Google, GitHub, Microsoft or a
/// provider the application added.
pub async fn social_redirect(Params(provider): Params<Provider>) -> laravel::Result<Redirect> {
    social::redirect(provider)
}

/// `GET /auth/{provider}/callback`: signs the user in, creating or linking the account.
pub async fn social_callback(Params(provider): Params<Provider>, auth: Auth<User>, config: Section<AccountsConfig>) -> laravel::Result<Redirect> {
    let profile = social::user(provider).await?;
    let user = find_or_create_social_user(&profile).await?;
    if user.status == STATUS_SUSPENDED {
        return Err(fail(StatusCode::FORBIDDEN, "account_suspended", "This account has been suspended."));
    }
    auth.login(&user).remember(true).await?;
    Ok(Redirect::to(config.home.clone()))
}

async fn find_or_create_social_user(profile: &social::User) -> laravel::Result<User> {
    // The provider's id for the user comes first: it stays the same when their email changes.
    let linked = User::live().filter(User::provider.eq(&profile.provider) & User::provider_id.eq(&profile.id)).first().await?;
    if let Some(user) = linked {
        return Ok(user);
    }
    // Only an address the provider confirmed may link to, or create, an account.
    let Some(email) = profile.verified_email() else {
        return Err(fail(StatusCode::FORBIDDEN, "email_unverified", "The provider didn't confirm your email address."));
    };
    let email = email.to_lowercase();
    if let Some(mut user) = User::live().filter(User::email.eq(&email)).first().await? {
        if user.email_verified_at.is_none() {
            // Someone else may have registered this address with a password of their choosing.
            update!(user { password: None::<PasswordHash>, email_verified_at: laravel::now() }).await?;
        }
        if user.provider.is_none() {
            update!(user { provider: &profile.provider, provider_id: &profile.id }).await?;
        }
        if user.status == STATUS_PENDING {
            update!(user { status: STATUS_ACTIVE, registration_hash: None::<String> }).await?;
        }
        return Ok(user);
    }
    create!(User {
        name: profile.name.as_deref().unwrap_or(&email),
        email: &email,
        email_verified_at: laravel::now(),
        provider: &profile.provider,
        provider_id: &profile.id,
        status: STATUS_ACTIVE,
    })
    .await
}

#[laravel::input]
#[validate(anyone)]
pub struct ForgotPassword {
    #[transform(lowercase)]
    #[validate(required, email)]
    email: String,
}

/// `POST /auth/forgot-password`: emails a reset link through Laravel's password broker.
pub async fn forgot_password(passwords: Passwords<User>, Valid(form): Valid<ForgotPassword>) -> laravel::Result<Json<Value>> {
    passwords.send_reset_link(&form.email).await?;
    Ok(Json(json!({ "status": "If that email has an account, we've sent it a reset link." })))
}

#[laravel::query]
pub struct ResetLink {
    #[default]
    email: String,
}

/// `GET /auth/reset-password/{token}`: where the emailed link lands. It answers with the token
/// and email for the application's own reset form to post back.
#[laravel::auth::page(reset_password)]
pub async fn show_reset_password(passwords: Passwords<User>, Params(token): Params<String>, Query(ResetLink { email }): Query<ResetLink>) -> laravel::Result<Json<Value>> {
    let valid = passwords.validate(&email, &token).await?.is_some();
    Ok(Json(json!({ "token": token, "email": email, "valid": valid })))
}

#[laravel::input]
#[validate(anyone)]
pub struct ResetPassword {
    #[validate(required)]
    token: String,
    #[transform(lowercase)]
    #[validate(required, email)]
    email: String,
    #[validate(required, password)]
    password: Password,
}

/// `POST /auth/reset-password`: stores the new password, which logs the user out everywhere.
pub async fn reset_password(passwords: Passwords<User>, Valid(form): Valid<ResetPassword>) -> laravel::Result<Json<Value>> {
    passwords.reset(&form.email, &form.token, &form.password).await?;
    Ok(Json(json!({ "status": "Your password has been reset." })))
}
