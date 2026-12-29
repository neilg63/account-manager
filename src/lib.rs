//! User accounts for Laravel for Rust applications.
//!
//! The source is laid out like a Laravel application (`config`, `console`, `events`, `http`,
//! `listeners`, `models`, `routes`), plus `services` for the logic behind the handlers.

pub mod config;
mod console;
pub mod error;
pub mod events;
pub mod http;
pub mod listeners;
pub mod models;
pub mod routes;
pub mod services;


use laravel::config::{Config, Env};
use laravel::container::Registrar;
use laravel::foundation::ServiceProvider;
use laravel::prelude::*;
use serde_json::json;

pub use authz::{Action, AuthMethod, ContextRef, CurrentUser, ListFilter, Principal, Resource, principal, require_principal};
pub use config::AccountsConfig;
pub use http::middleware::{Guard, guard};
pub use services::{authz, codes, sms, tokens, totp, users};
pub use error::AccountError;
pub use models::User;
pub use users::AccountUsers;

/// The current time as a `Timestamp`. It follows the framework's clock, so tests can travel in time.
pub(crate) fn now() -> laravel::time::Timestamp {
    laravel::now().into()
}

laravel::db::migrations!(fn migrations = "database/migrations");

/// Registers the session guard for [`User`] and the package's password reset page. Call it from
/// the host application's `with_auth`, since only the application may register guards:
///
/// ```ignore
/// Application::configure()
///     .with_providers(|providers| { providers.add(AccountsServiceProvider); })
///     .with_auth(|auth, _| account_manager::register_auth(auth))
/// ```
///
/// An application with its own reset page registers the guard itself instead:
/// `auth.session::<account_manager::AccountUsers>()`. Don't use `laravel::model::Users<User>`: it
/// would keep resolving soft-deleted accounts from their old sessions.
pub fn register_auth(auth: &mut laravel::auth::AuthConfig) {
    auth.session::<users::AccountUsers>();
    auth.discover(env!("CARGO_CRATE_NAME"));
}

pub struct AccountsServiceProvider;

impl ServiceProvider for AccountsServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        app.discover(env!("CARGO_CRATE_NAME"));
        app.migrations().add(migrations());
        app.events().discover(env!("CARGO_CRATE_NAME"));
        app.routing().web(routes::web::routes).api(routes::api::routes);

        let errors = app.errors();
        errors.dont_report::<AccountError>();
        errors.dont_flash(["code", "token", "client_secret"]);
        errors.render(|error: &AccountError, _request, status| {
            let body = json!({ "error": error.code, "message": error.message });
            Some((status, Json(body)).into_response())
        });
    }
}
