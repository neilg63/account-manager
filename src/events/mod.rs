//! Events the package dispatches, for the host application to listen to.
//!
//! ```ignore
//! use account_manager::events::UserActivated;
//! use laravel::event::{Event, listener};
//!
//! #[listener]
//! pub async fn send_welcome(event: Event<UserActivated>) -> laravel::Result<()> {
//!     // ...
//!     Ok(())
//! }
//! ```

use laravel::event::Event;

/// An account was created by `POST /auth/register`. It may still be `pending`.
#[derive(Event)]
pub struct UserRegistered {
    pub user_id: i64,
}

/// An email address or mobile number was confirmed with a code. `kind` is `email` or `phone`.
#[derive(Event)]
pub struct IdentifierVerified {
    pub user_id: i64,
    pub kind: String,
    pub value: String,
}

/// A pending account became `active`: every required identifier is verified.
#[derive(Event)]
pub struct UserActivated {
    pub user_id: i64,
}

/// A password login succeeded. `method` is `session` or `api_key` (the token login).
#[derive(Event)]
pub struct UserLoggedIn {
    pub user_id: i64,
    pub method: String,
}

/// An account was soft-deleted.
#[derive(Event)]
pub struct UserDeleted {
    pub user_id: i64,
}

/// A soft-deleted account was restored.
#[derive(Event)]
pub struct UserRestored {
    pub user_id: i64,
}
