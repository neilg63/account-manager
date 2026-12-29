use laravel::console::{Console, command};
use laravel::model::create;

use crate::http::handlers::auth::find_by_identifier;
use crate::models::{Role, RoleUser};

/// Give an account a role, such as the first superadmin.
#[command("accounts:grant-role")]
pub async fn grant_role(
    /// The account's email address or mobile number.
    identifier: String,
    /// The role's key: superadmin, admin, or one you created.
    role: String,
    console: &mut Console,
) -> laravel::Result<()> {
    let Some(user) = find_by_identifier(&identifier).await? else {
        return Err(laravel::Error::msg(format!("no account has the identifier `{identifier}`")));
    };
    let Some(found) = Role::first_where(Role::key.eq(&role)).await? else {
        return Err(laravel::Error::msg(format!("there is no role `{role}`")));
    };
    if RoleUser::query().filter(RoleUser::user_id.eq(user.id) & RoleUser::role_id.eq(found.id)).exists().await? {
        console.info(format!("{} already has the role `{role}`.", user.name));
        return Ok(());
    }
    create!(RoleUser { role_id: found.id, user_id: user.id }).await?;
    console.success(format!("{} now has the role `{role}`.", user.name));
    Ok(())
}
