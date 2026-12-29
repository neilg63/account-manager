//! The session guard's user provider. It differs from the framework's `model::Users<User>` in
//! one way that matters: it never returns a soft-deleted account, so a deleted user's existing
//! session and remember cookie stop working everywhere, including in the host application's
//! own `Authenticated<User>` handlers.

use laravel::auth::UserProvider;
use laravel::container::singleton;
use laravel::hash::PasswordHash;
use laravel::model::update;

use crate::http::handlers::auth::find_by_identifier;
use crate::models::User;

#[singleton]
pub struct AccountUsers;

impl UserProvider for AccountUsers {
    type User = User;

    async fn find(&self, id: &i64) -> laravel::Result<Option<User>> {
        User::find_live(*id).await
    }

    /// An email address or a mobile number.
    async fn find_for_login(&self, login: &str) -> laravel::Result<Option<User>> {
        find_by_identifier(login).await
    }

    async fn update_password(&self, user: &User, password: &PasswordHash) -> laravel::Result<()> {
        let mut user = user.clone();
        update!(user { password: password.clone() }).await?;
        Ok(())
    }

    async fn update_remember_token(&self, user: &User, token: &str) -> laravel::Result<()> {
        let mut user = user.clone();
        update!(user { remember_token: token.to_owned() }).await?;
        Ok(())
    }
}
