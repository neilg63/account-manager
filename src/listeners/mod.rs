//! The package's own listeners: an audit trail in the application log.

use laravel::event::{Event, listener};

use crate::events::{IdentifierVerified, UserActivated, UserDeleted, UserLoggedIn, UserRegistered, UserRestored};

#[listener]
pub async fn log_registered(event: Event<UserRegistered>) {
    tracing::info!(user_id = event.user_id, "Account registered");
}

#[listener]
pub async fn log_verified(event: Event<IdentifierVerified>) {
    tracing::info!(user_id = event.user_id, kind = %event.kind, "Identifier verified");
}

#[listener]
pub async fn log_activated(event: Event<UserActivated>) {
    tracing::info!(user_id = event.user_id, "Account activated");
}

#[listener]
pub async fn log_logged_in(event: Event<UserLoggedIn>) {
    tracing::info!(user_id = event.user_id, method = %event.method, "Logged in");
}

#[listener]
pub async fn log_deleted(event: Event<UserDeleted>) {
    tracing::info!(user_id = event.user_id, "Account deleted");
}

#[listener]
pub async fn log_restored(event: Event<UserRestored>) {
    tracing::info!(user_id = event.user_id, "Account restored");
}
