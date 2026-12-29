use laravel::console::{Console, command};

/// Permanently delete accounts that were soft-deleted long enough ago.
#[command("accounts:purge-deleted")]
pub async fn purge_deleted(
    /// Only purge accounts deleted at least this many days ago.
    #[arg(long, default_value_t = 30)]
    days: i64,
    console: &mut Console,
) -> laravel::Result<()> {
    use laravel::time::ToSpan;

    use crate::models::User;
    let cutoff: laravel::time::Timestamp = (laravel::now() - (days.max(0) * 24).hours()).into();
    // A real DELETE: the foreign keys remove the accounts' tokens, roles and memberships.
    let purged = User::query().filter(User::deleted_at.lt(cutoff)).delete().await?;
    console.success(format!("Permanently deleted {purged} accounts."));
    Ok(())
}
