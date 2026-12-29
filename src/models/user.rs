//! The account itself, with soft deletion (`deleted_at`), which is separate from `status`.

use laravel::auth::social::Provider;
use laravel::auth::{Authenticatable, RememberToken};
use laravel::crypt::Encrypted;
use laravel::db::{Builder, Condition};
use laravel::hash::PasswordHash;
use laravel::mail::Address;
use laravel::model::{model, update};
use laravel::prelude::StatusCode;
use laravel::time::Timestamp;

use crate::events::{UserDeleted, UserRestored};
use crate::models::{ApiToken, VerificationCode};

pub const STATUS_PENDING: &str = "pending";
pub const STATUS_ACTIVE: &str = "active";
pub const STATUS_SUSPENDED: &str = "suspended";

/// An account. Register the session guard for it in the host application:
/// `auth.session::<laravel::model::Users<account_manager::User>>()`.
#[model]
#[derive(Authenticatable)]
pub struct User {
    pub id: i64,
    pub name: String,
    pub email: Option<String>,
    pub phone: Option<String>,
    pub email_verified_at: Option<Timestamp>,
    pub phone_verified_at: Option<Timestamp>,
    #[serde(skip)]
    pub password: Option<PasswordHash>,
    #[serde(skip)]
    pub remember_token: Option<RememberToken>,
    pub provider: Option<Provider>,
    pub provider_id: Option<String>,
    #[default]
    pub status: String,
    #[serde(skip)]
    pub totp_secret: Option<Encrypted<String>>,
    pub totp_confirmed_at: Option<Timestamp>,
    #[serde(skip)]
    pub registration_hash: Option<String>,
    /// When the account was soft-deleted. Independent of `status`.
    pub deleted_at: Option<Timestamp>,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

impl User {
    pub fn is_active(&self) -> bool {
        self.status == STATUS_ACTIVE
    }

    pub fn has_totp(&self) -> bool {
        self.totp_confirmed_at.is_some() && self.totp_secret.is_some()
    }

    /// The condition that leaves soft-deleted accounts out: `User::query().filter(User::not_deleted())`.
    pub fn not_deleted() -> Condition {
        User::deleted_at.is_null()
    }

    /// A query over the accounts that aren't deleted. The framework has no soft-delete support
    /// of its own, so `User::query()` and `User::find` still see deleted rows: use this instead.
    pub fn live() -> Builder<User> {
        User::query().filter(User::not_deleted())
    }

    /// Finds an account by id, unless it is deleted.
    pub async fn find_live(id: i64) -> laravel::Result<Option<User>> {
        User::live().filter(User::id.eq(id)).first().await
    }

    pub fn is_deleted(&self) -> bool {
        self.deleted_at.is_some()
    }

    /// Marks the account deleted and keeps the row. From then on it can't log in, its sessions
    /// and remember cookies stop resolving, and its API tokens are revoked for good. Its email
    /// address, mobile number and social login become free for a new account.
    pub async fn soft_delete(&mut self) -> laravel::Result<()> {
        if self.is_deleted() {
            return Ok(());
        }
        let user_id = self.id;
        update!(ApiToken::query().filter(ApiToken::user_id.eq(user_id) & ApiToken::revoked_at.is_null()) { revoked_at: laravel::now() }).await?;
        VerificationCode::query().filter(VerificationCode::user_id.eq(user_id)).delete().await?;
        let user = self;
        update!(user { deleted_at: laravel::now() }).await?;
        UserDeleted { user_id }.dispatch().await?;
        Ok(())
    }

    /// Brings a deleted account back with the status, roles and groups it had. Fails with `409`
    /// when a live account has since taken its email address, mobile number or social login.
    pub async fn restore(&mut self) -> laravel::Result<()> {
        if !self.is_deleted() {
            return Ok(());
        }
        let mut taken = None::<Condition>;
        let mut add = |condition: Condition| {
            taken = Some(match taken.take() {
                Some(existing) => existing | condition,
                None => condition,
            })
        };
        if let Some(email) = &self.email {
            add(User::email.eq(email));
        }
        if let Some(phone) = &self.phone {
            add(User::phone.eq(phone));
        }
        if let (Some(provider), Some(provider_id)) = (&self.provider, &self.provider_id) {
            add(User::provider.eq(provider) & User::provider_id.eq(provider_id));
        }
        if let Some(taken) = taken
            && User::live().filter(taken).exists().await?
        {
            return Err(crate::error::fail(StatusCode::CONFLICT, "identifier_taken", "Another account now uses this account's email address, mobile number or social login."));
        }
        let user_id = self.id;
        let user = self;
        update!(user { deleted_at: None::<Timestamp> }).await?;
        UserRestored { user_id }.dispatch().await?;
        Ok(())
    }
}

impl From<&User> for Address {
    fn from(user: &User) -> Self {
        Address::new(user.email.as_deref().unwrap_or_default()).with_name(&user.name)
    }
}

