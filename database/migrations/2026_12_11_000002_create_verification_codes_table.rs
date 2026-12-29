use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("verification_codes", |table| {
            table.id();
            table.foreign_id("user_id").constrained().cascade_on_delete();
            // email | phone
            table.string("kind");
            table.string("target");
            table.string("code_hash");
            table.integer("attempts").default(0);
            table.timestamp("expires_at");
            table.timestamp("consumed_at").nullable();
            table.timestamps();
            table.index(["user_id", "kind"]);
        })
        .await
}
