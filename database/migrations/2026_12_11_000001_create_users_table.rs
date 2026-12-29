use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("users", |table| {
            table.id();
            table.string("name");
            // A user has an email address, a mobile number, or both.
            table.string("email").nullable().unique();
            table.string("phone").nullable().unique();
            table.timestamp("email_verified_at").nullable();
            table.timestamp("phone_verified_at").nullable();
            // Null for users who only sign in through a social provider.
            table.string("password").nullable();
            table.remember_token();
            table.string("provider").nullable();
            table.string("provider_id").nullable();
            // pending (identifiers not verified yet), active, suspended
            table.string("status").default("pending");
            table.text("totp_secret").nullable();
            table.timestamp("totp_confirmed_at").nullable();
            table.string("registration_hash").nullable();
            table.timestamps();
            table.unique(["provider", "provider_id"]);
        })
        .await
}
