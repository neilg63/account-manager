use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .alter("users", |table| {
            // Set when an account is deleted. It is separate from `status`: a deleted account
            // keeps whatever status it had, and gets it back when it is restored.
            table.soft_deletes();
            table.drop_unique(["email"]);
            table.drop_unique(["phone"]);
            table.drop_unique(["provider", "provider_id"]);
        })
        .await?;
    // Uniqueness only binds live accounts, so a deleted account doesn't reserve its email
    // address, mobile number or social login for ever.
    tx.query("CREATE UNIQUE INDEX users_email_unique ON users (email) WHERE deleted_at IS NULL").statement().await?;
    tx.query("CREATE UNIQUE INDEX users_phone_unique ON users (phone) WHERE deleted_at IS NULL").statement().await?;
    tx.query("CREATE UNIQUE INDEX users_provider_provider_id_unique ON users (provider, provider_id) WHERE deleted_at IS NULL")
        .statement()
        .await?;
    tx.query("CREATE INDEX users_deleted_at_index ON users (deleted_at)").statement().await?;
    Ok(())
}
