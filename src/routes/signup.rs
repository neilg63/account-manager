use laravel::http::middleware::Throttle;
use laravel::prelude::*;

use crate::http::handlers::auth;

/// Sign-up and password recovery need no session, so they are mounted in both groups:
/// `/auth/...` for browsers (with CSRF protection) and `/api/auth/...` for other clients.
pub fn routes(route: &mut Router) {
    route.post("/register", auth::register).middleware(Throttle::per_minute(10).bucket("accounts-register"));
    route.post("/verify", auth::verify);
    route.post("/resend", auth::resend);
    route.post("/forgot-password", auth::forgot_password).middleware(Throttle::per_minute(6).bucket("accounts-forgot"));
    route.post("/reset-password", auth::reset_password);
}
