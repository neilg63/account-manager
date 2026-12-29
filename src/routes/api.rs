use laravel::http::middleware::Throttle;
use laravel::prelude::*;

use super::{shared, signup};
use crate::http::handlers::account;

/// Token endpoints for clients that have no session.
pub fn routes(route: &mut Router) {
    route.prefix("/auth").group(|route| {
        signup::routes(route);
        route.post("/token", account::issue_token);
    });
    route.post("/oauth/token", account::oauth_token).middleware(Throttle::per_minute(60).bucket("accounts-oauth"));
    shared::routes(route);
}
