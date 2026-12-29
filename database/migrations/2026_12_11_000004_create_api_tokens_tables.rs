use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("api_tokens", |table| {
            table.id();
            // Null for a service token, which acts as an integration and not as a user.
            table.foreign_id("user_id").nullable().constrained().cascade_on_delete();
            // personal | service
            table.string("kind");
            table.string("name");
            table.string("token_hash").unique();
            table.json("scopes").default("[]");
            table.json("allowed_ips").default("[]");
            table.timestamp("expires_at").nullable();
            table.timestamp("last_used_at").nullable();
            table.timestamp("revoked_at").nullable();
            table.timestamps();
        })
        .await?;
    tx.schema()
        .create("oauth_clients", |table| {
            table.id();
            table.string("client_id").unique();
            table.string("secret_hash");
            table.string("name");
            table.json("scopes").default("[]");
            table.json("allowed_ips").default("[]");
            table.integer("token_ttl").default(3600);
            table.timestamp("revoked_at").nullable();
            table.timestamps();
        })
        .await?;
    tx.schema()
        .create("oauth_access_tokens", |table| {
            table.id();
            table.foreign_id("oauth_client_id").constrained().cascade_on_delete();
            table.string("token_hash").unique();
            table.json("scopes").default("[]");
            table.timestamp("expires_at");
            table.timestamps();
        })
        .await
}
