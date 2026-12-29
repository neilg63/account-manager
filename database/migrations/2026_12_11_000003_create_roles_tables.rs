use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("roles", |table| {
            table.id();
            table.string("key").unique();
            table.string("name");
            // Locked roles (superadmin, admin, authenticated) can't be deleted.
            table.boolean("locked").default(false);
            table.timestamps();
        })
        .await?;
    tx.schema()
        .create("role_permissions", |table| {
            table.id();
            table.foreign_id("role_id").constrained().cascade_on_delete();
            // `{group}__{action}_{scope}`, e.g. `user_accounts__edit_some`
            table.string("permission");
            // A `some` grant is limited to a context, e.g. ("group", "editors") or ("group", "@member").
            table.string("context_key").nullable();
            table.string("context_val").nullable();
            table.timestamps();
            table.index(["role_id", "permission"]);
        })
        .await?;
    tx.schema()
        .create("role_user", |table| {
            table.id();
            table.foreign_id("role_id").constrained().cascade_on_delete();
            table.foreign_id("user_id").constrained().cascade_on_delete();
            table.timestamps();
            table.unique(["role_id", "user_id"]);
        })
        .await?;
    tx.schema()
        .create("groups", |table| {
            table.id();
            table.string("key").unique();
            table.string("name");
            table.foreign_id("owner_id").nullable().references("users").null_on_delete();
            table.timestamps();
        })
        .await?;
    tx.schema()
        .create("group_members", |table| {
            table.id();
            table.foreign_id("group_id").constrained().cascade_on_delete();
            table.foreign_id("user_id").constrained().cascade_on_delete();
            // member | manager | owner
            table.string("role").default("member");
            table.timestamps();
            table.unique(["group_id", "user_id"]);
        })
        .await?;

    tx.query(
        "INSERT INTO roles (key, name, locked, created_at, updated_at) VALUES \
         ('superadmin', 'Super administrator', true, now(), now()), \
         ('admin', 'Administrator', true, now(), now()), \
         ('authenticated', 'Every signed-in user', true, now(), now())",
    )
    .statement()
    .await?;
    tx.query(
        "INSERT INTO role_permissions (role_id, permission, created_at, updated_at) \
         SELECT r.id, p.permission, now(), now() FROM roles r \
         CROSS JOIN (VALUES ('user_accounts__view_any'), ('user_accounts__edit_any'), ('user_accounts__delete_any'), ('account_roles__create_any'), ('account_roles__edit_any'), ('account_roles__delete_any'), ('account_roles__assign_roles'), ('account_roles__assign_permissions'), ('user_groups__create_any'), ('user_groups__view_any'), ('user_groups__edit_any'), ('user_groups__delete_any'), ('api_tokens__view_any'), ('api_tokens__delete_any'), ('api_tokens__create_service'), ('oauth_clients__manage')) AS p(permission) WHERE r.key = 'admin'",
    )
    .statement()
    .await?;
    tx.query(
        "INSERT INTO role_permissions (role_id, permission, created_at, updated_at) \
         SELECT r.id, p.permission, now(), now() FROM roles r \
         CROSS JOIN (VALUES ('api_tokens__create_own'), ('api_tokens__view_own'), ('api_tokens__delete_own'), ('user_accounts__view_own'), ('user_accounts__edit_own'), ('user_groups__create_own'), ('user_groups__view_own'), ('user_groups__edit_own'), ('user_groups__delete_own')) AS p(permission) WHERE r.key = 'authenticated'",
    )
    .statement()
    .await?;
    // Members may see the groups they belong to; managers may edit them.
    tx.query(
        "INSERT INTO role_permissions (role_id, permission, context_key, context_val, created_at, updated_at) \
         SELECT id, 'user_groups__view_some', 'group', '@member', now(), now() FROM roles WHERE key = 'authenticated' \
         UNION ALL \
         SELECT id, 'user_groups__edit_some', 'group', '@managed', now(), now() FROM roles WHERE key = 'authenticated'",
    )
    .statement()
    .await?;
    Ok(())
}
