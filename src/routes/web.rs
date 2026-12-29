use laravel::prelude::*;

use super::{shared, signup};
use crate::http::handlers::{account, auth};

/// Sign-up, login, social login, password resets and the session-only account actions.
pub fn routes(route: &mut Router) {
    route.prefix("/auth").group(|route| {
        signup::routes(route);
        route.post("/login", auth::login);
        route.post("/logout", auth::logout);
        route.get("/reset-password/{token}", auth::show_reset_password);
        route.get("/{provider}/redirect", auth::social_redirect);
        route.get("/{provider}/callback", auth::social_callback);
    });
    route.prefix("/account").group(|route| {
        route.post("/mfa/totp", account::totp_enroll);
        route.post("/mfa/totp/confirm", account::totp_confirm);
        route.delete("/mfa/totp", account::totp_disable);
        route.post("/password", account::change_password);
        route.post("/tokens", account::create_token);
        route.delete("/tokens/{id}", account::revoke_token);
    });
    // The endpoints that also exist under /api, here with the session.
    route.prefix("/account").group(shared::routes);
}
