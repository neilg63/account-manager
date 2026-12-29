//! Managing other people's accounts, roles, groups and machine credentials.

use laravel::model::{create, update};
use laravel::prelude::*;
use laravel::validation::ValidRequest;
use serde_json::{Value, json};

use crate::authz::{Action, ContextRef, ListFilter, Principal, ROLE_SUPERADMIN, Resource, require_principal};
use crate::config::AccountsConfig;
use crate::error::{forbidden, invalid, not_found};
use crate::http::handlers::account::{NewTokenInput, authorize, token_json};
use crate::models::{ApiToken, Group, GroupMember, OauthClient, Role, RolePermission, RoleUser, STATUS_ACTIVE, STATUS_SUSPENDED, User};
use crate::tokens::{self, NewClient};

/// A user account as a record that scoped permissions apply to: it is "owned" by its user and
/// lives in each group the user belongs to.
pub struct UserResource {
    pub user: User,
    pub groups: Vec<String>,
}

impl UserResource {
    pub async fn load(user: User) -> laravel::Result<Self> {
        let group_ids = GroupMember::query().filter(GroupMember::user_id.eq(user.id)).pluck(GroupMember::group_id).await?;
        let groups = Group::query().filter(Group::id.is_in(group_ids)).pluck(Group::key).await?;
        Ok(UserResource { user, groups })
    }
}

impl Resource for UserResource {
    const GROUP: &'static str = "user_accounts";

    fn owners(&self) -> Vec<i64> {
        vec![self.user.id]
    }

    fn contexts(&self) -> Vec<ContextRef> {
        self.groups.iter().map(ContextRef::group).collect()
    }
}

impl Resource for Group {
    const GROUP: &'static str = "user_groups";

    fn owners(&self) -> Vec<i64> {
        self.owner_id.into_iter().collect()
    }

    fn contexts(&self) -> Vec<ContextRef> {
        vec![ContextRef::group(&self.key)]
    }
}

/// A user's scoped permission on a record, or a service's `{group}__{action}_any` scope.
fn ensure_act<R: Resource>(principal: &Principal, action: Action, resource: &R) -> laravel::Result<()> {
    match principal {
        Principal::User(user) => user.ensure_act(action, resource),
        Principal::Service(_) => principal.ensure(&format!("{}__{}_any", R::GROUP, action.as_str())),
    }
}

fn list_filter(principal: &Principal, group: &str, action: Action) -> ListFilter {
    match principal {
        Principal::User(user) => user.list_filter(group, action),
        Principal::Service(_) if principal.can(&format!("{group}__{}_any", action.as_str())) => ListFilter::All,
        Principal::Service(_) => ListFilter::None,
    }
}

fn group_keys(contexts: &[ContextRef]) -> Vec<String> {
    contexts.iter().filter(|context| context.key == "group").map(|context| context.val.clone()).collect()
}

#[laravel::query]
pub struct UsersQuery {
    /// `only` lists the deleted accounts, `with` lists them alongside the live ones.
    deleted: Option<String>,
}

/// `GET /admin/users`: everyone, or only the accounts the caller's scoped permissions reach.
/// Deleted accounts are left out unless `?deleted=only` or `?deleted=with` asks for them, which
/// needs `user_accounts__delete_any`.
pub async fn users_index(Query(query): Query<UsersQuery>, request: Request) -> laravel::Result<Json<Value>> {
    let principal = require_principal(&request).await?;
    let base = match query.deleted.as_deref() {
        None => User::live(),
        Some(mode @ ("only" | "with")) => {
            principal.ensure("user_accounts__delete_any")?;
            if mode == "only" { User::query().filter(User::deleted_at.is_not_null()) } else { User::query() }
        }
        Some(_) => return Err(invalid("invalid_filter", "`deleted` must be `only` or `with`.")),
    };
    let users = match list_filter(&principal, "user_accounts", Action::View) {
        ListFilter::All => base.order_by(User::id).get().await?,
        ListFilter::Scoped { contexts, own } => {
            let group_ids = Group::query().filter(Group::key.is_in(group_keys(&contexts))).pluck(Group::id).await?;
            let mut ids = GroupMember::query().filter(GroupMember::group_id.is_in(group_ids)).pluck(GroupMember::user_id).await?;
            if let (true, Some(user)) = (own, principal.user()) {
                ids.push(user.id());
            }
            base.filter(User::id.is_in(ids)).order_by(User::id).get().await?
        }
        ListFilter::None => return Err(forbidden("Not allowed to list accounts.")),
    };
    Ok(Json(json!({ "data": users })))
}

async fn user_resource(id: i64) -> laravel::Result<UserResource> {
    let user = User::find_live(id).await?.ok_or_else(|| not_found("No such account."))?;
    UserResource::load(user).await
}

/// `GET /admin/users/{id}`
pub async fn users_show(Params(id): Params<i64>, request: Request) -> laravel::Result<Json<Value>> {
    let principal = require_principal(&request).await?;
    let resource = user_resource(id).await?;
    ensure_act(&principal, Action::View, &resource)?;
    let role_ids = RoleUser::query().filter(RoleUser::user_id.eq(id)).pluck(RoleUser::role_id).await?;
    let roles = Role::query().filter(Role::id.is_in(role_ids)).pluck(Role::key).await?;
    Ok(Json(json!({ "user": resource.user, "roles": roles, "groups": resource.groups })))
}

#[laravel::input]
#[validate(anyone)]
pub struct UpdateUser {
    #[validate(max_length(255))]
    name: Option<String>,
    #[validate(one_of(["active", "suspended"]))]
    status: Option<String>,
}

/// `PATCH /admin/users/{id}`: rename an account, or suspend and reinstate it. Changing the
/// status needs `user_accounts__edit_any`, so nobody lifts their own suspension.
pub async fn users_update(Params(id): Params<i64>, input: ValidRequest<UpdateUser>) -> laravel::Result<Json<Value>> {
    let principal = require_principal(input.request()).await?;
    let resource = user_resource(id).await?;
    ensure_act(&principal, Action::Edit, &resource)?;
    let mut user = resource.user;
    if let Some(name) = &input.name {
        update!(user { name: name }).await?;
    }
    if let Some(status) = &input.status {
        principal.ensure("user_accounts__edit_any")?;
        let status = if status == "suspended" { STATUS_SUSPENDED } else { STATUS_ACTIVE };
        update!(user { status: status }).await?;
    }
    Ok(Json(json!({ "user": user })))
}

async fn is_superadmin(user_id: i64) -> laravel::Result<bool> {
    let Some(role) = Role::first_where(Role::key.eq(ROLE_SUPERADMIN)).await? else { return Ok(false) };
    RoleUser::query().filter(RoleUser::user_id.eq(user_id) & RoleUser::role_id.eq(role.id)).exists().await
}

/// `DELETE /admin/users/{id}`: soft-deletes the account. The row, its roles and its group
/// memberships stay, so it can be restored; its API tokens are revoked. Needs
/// `user_accounts__delete_any`, `_some` (for accounts in the caller's contexts) or `_own`.
pub async fn users_destroy(Params(id): Params<i64>, request: Request) -> laravel::Result<Json<Value>> {
    let principal = require_principal(&request).await?;
    let resource = user_resource(id).await?;
    ensure_act(&principal, Action::Delete, &resource)?;
    if is_superadmin(id).await? && !principal.user().is_some_and(|caller| caller.is_superadmin) {
        return Err(forbidden("Only a superadmin may delete a superadmin."));
    }
    let mut user = resource.user;
    user.soft_delete().await?;
    Ok(Json(json!({ "status": "deleted", "user": user })))
}

/// `POST /admin/users/{id}/restore`: undoes a soft delete. Needs `user_accounts__delete_any`.
pub async fn users_restore(Params(id): Params<i64>, request: Request) -> laravel::Result<Json<Value>> {
    authorize(&request, "user_accounts__delete_any").await?;
    let mut user = User::find(id).await?.filter(User::is_deleted).ok_or_else(|| not_found("No such deleted account."))?;
    user.restore().await?;
    Ok(Json(json!({ "status": "restored", "user": user })))
}

#[laravel::input]
#[validate(anyone)]
pub struct SetRoles {
    roles: Vec<String>,
}

/// `PUT /admin/users/{id}/roles`: replaces the account's roles. Only a superadmin may hand out
/// or take away `superadmin`.
pub async fn users_roles(Params(id): Params<i64>, input: ValidRequest<SetRoles>) -> laravel::Result<Json<Value>> {
    let principal = authorize(input.request(), "account_roles__assign_roles").await?;
    let user = User::find_live(id).await?.ok_or_else(|| not_found("No such account."))?;
    let roles = Role::query().filter(Role::key.is_in(input.roles.clone())).get().await?;
    if let Some(missing) = input.roles.iter().find(|key| !roles.iter().any(|role| &role.key == *key)) {
        return Err(invalid("unknown_role", format!("There is no role `{missing}`.")));
    }
    let superadmin = Role::first_where(Role::key.eq(ROLE_SUPERADMIN)).await?;
    let held_before = match &superadmin {
        Some(role) => RoleUser::query().filter(RoleUser::user_id.eq(id) & RoleUser::role_id.eq(role.id)).exists().await?,
        None => false,
    };
    let held_after = input.roles.iter().any(|key| key == ROLE_SUPERADMIN);
    let caller_is_superadmin = principal.user().is_some_and(|caller| caller.is_superadmin);
    if held_before != held_after && !caller_is_superadmin {
        return Err(forbidden("Only a superadmin may change who is a superadmin."));
    }
    RoleUser::query().filter(RoleUser::user_id.eq(id)).delete().await?;
    for role in &roles {
        create!(RoleUser { role_id: role.id, user_id: user.id }).await?;
    }
    Ok(Json(json!({ "user_id": user.id, "roles": input.roles })))
}

/// `GET /admin/roles`
pub async fn roles_index(request: Request) -> laravel::Result<Json<Value>> {
    authorize(&request, "account_roles__assign_roles").await?;
    let roles = Role::query().order_by(Role::id).get().await?;
    let grants = RolePermission::all().await?;
    let data: Vec<Value> = roles
        .iter()
        .map(|role| {
            let permissions: Vec<Value> = grants
                .iter()
                .filter(|grant| grant.role_id == role.id)
                .map(|grant| json!({ "permission": grant.permission, "context_key": grant.context_key, "context_val": grant.context_val }))
                .collect();
            json!({ "key": role.key, "name": role.name, "locked": role.locked, "permissions": permissions })
        })
        .collect();
    Ok(Json(json!({ "data": data })))
}

#[laravel::input]
#[validate(anyone)]
pub struct NewRole {
    #[validate(required, max_length(64), regex(r"\A[a-z][a-z0-9_]*\z"))]
    key: String,
    #[validate(required, max_length(120))]
    name: String,
}

/// `POST /admin/roles`
pub async fn roles_store(input: ValidRequest<NewRole>) -> laravel::Result<(StatusCode, Json<Value>)> {
    authorize(input.request(), "account_roles__create_any").await?;
    if Role::query().filter(Role::key.eq(&input.key)).exists().await? {
        return Err(invalid("role_exists", "A role with that key already exists."));
    }
    let role = create!(Role { key: &input.key, name: &input.name }).await?;
    Ok((StatusCode::CREATED, Json(json!({ "role": role }))))
}

#[laravel::input]
pub struct PermissionInput {
    #[validate(required, max_length(120))]
    permission: String,
    context_key: Option<String>,
    context_val: Option<String>,
}

#[laravel::input]
#[validate(anyone)]
pub struct SetPermissions {
    permissions: Vec<PermissionInput>,
}

/// `PUT /admin/roles/{key}/permissions`: replaces the role's permissions. A grant with a
/// context (`"context_key": "group", "context_val": "editors"` or `"@member"`) is a `some` grant.
pub async fn roles_permissions(Params(key): Params<String>, input: ValidRequest<SetPermissions>) -> laravel::Result<Json<Value>> {
    let principal = authorize(input.request(), "account_roles__assign_permissions").await?;
    let role = Role::first_where(Role::key.eq(&key)).await?.ok_or_else(|| not_found("No such role."))?;
    if role.key == ROLE_SUPERADMIN {
        return Err(forbidden("The superadmin role already allows everything."));
    }
    // Nobody hands out a permission they don't hold themselves.
    if let Some(grant) = input.permissions.iter().find(|grant| !principal.can(&grant.permission)) {
        return Err(forbidden(format!("You can't grant `{}` because you don't hold it.", grant.permission)));
    }
    RolePermission::query().filter(RolePermission::role_id.eq(role.id)).delete().await?;
    for grant in &input.permissions {
        create!(RolePermission {
            role_id: role.id,
            permission: &grant.permission,
            context_key: grant.context_key.clone(),
            context_val: grant.context_val.clone(),
        })
        .await?;
    }
    Ok(Json(json!({ "role": role.key, "permissions": input.permissions.len() })))
}

/// `DELETE /admin/roles/{key}`
pub async fn roles_destroy(Params(key): Params<String>, request: Request) -> laravel::Result<Json<Value>> {
    authorize(&request, "account_roles__delete_any").await?;
    let role = Role::first_where(Role::key.eq(&key)).await?.ok_or_else(|| not_found("No such role."))?;
    if role.locked {
        return Err(forbidden("Built-in roles can't be deleted."));
    }
    role.delete().await?;
    Ok(Json(json!({ "status": "deleted" })))
}

/// `GET /groups`: the groups the caller may see.
pub async fn groups_index(request: Request) -> laravel::Result<Json<Value>> {
    let principal = require_principal(&request).await?;
    let groups = match list_filter(&principal, "user_groups", Action::View) {
        ListFilter::All => Group::query().order_by(Group::key).get().await?,
        ListFilter::Scoped { contexts, own } => {
            let mut filter = Group::key.is_in(group_keys(&contexts));
            if let (true, Some(user)) = (own, principal.user()) {
                filter |= Group::owner_id.eq(user.id());
            }
            Group::query().filter(filter).order_by(Group::key).get().await?
        }
        ListFilter::None => Vec::new(),
    };
    Ok(Json(json!({ "data": groups })))
}

#[laravel::input]
#[validate(anyone)]
pub struct NewGroup {
    #[validate(required, max_length(64), regex(r"\A[a-z0-9][a-z0-9_-]*\z"))]
    key: String,
    #[validate(required, max_length(120))]
    name: String,
}

/// `POST /groups`: the creator becomes the group's owner.
pub async fn groups_store(input: ValidRequest<NewGroup>) -> laravel::Result<(StatusCode, Json<Value>)> {
    let principal = require_principal(input.request()).await?;
    let owner = principal.require_user()?;
    if !owner.can_create_in("user_groups", &[]) {
        return Err(forbidden("Not allowed to create groups."));
    }
    if Group::query().filter(Group::key.eq(&input.key)).exists().await? {
        return Err(invalid("group_exists", "A group with that key already exists."));
    }
    let group = create!(Group { key: &input.key, name: &input.name, owner_id: owner.id() }).await?;
    create!(GroupMember { group_id: group.id, user_id: owner.id(), role: "owner" }).await?;
    Ok((StatusCode::CREATED, Json(json!({ "group": group }))))
}

async fn editable_group(request: &Request, key: &str, action: Action) -> laravel::Result<Group> {
    let principal = require_principal(request).await?;
    let group = Group::first_where(Group::key.eq(key)).await?.ok_or_else(|| not_found("No such group."))?;
    ensure_act(&principal, action, &group)?;
    Ok(group)
}

#[laravel::input]
#[validate(anyone)]
pub struct NewMember {
    user_id: i64,
    #[validate(one_of(["member", "manager"]))]
    role: Option<String>,
}

/// `POST /groups/{key}/members`: adds a member, or changes their role in the group.
pub async fn members_store(Params(key): Params<String>, input: ValidRequest<NewMember>) -> laravel::Result<Json<Value>> {
    let group = editable_group(input.request(), &key, Action::Edit).await?;
    let user = User::find_live(input.user_id).await?.ok_or_else(|| not_found("No such account."))?;
    let role = input.role.as_deref().unwrap_or("member");
    let existing = GroupMember::query().filter(GroupMember::group_id.eq(group.id) & GroupMember::user_id.eq(user.id)).first().await?;
    match existing {
        Some(member) if member.role == "owner" => return Err(forbidden("The owner's role can't be changed here.")),
        Some(mut member) => {
            update!(member { role: role }).await?;
        }
        None => {
            create!(GroupMember { group_id: group.id, user_id: user.id, role: role }).await?;
        }
    }
    Ok(Json(json!({ "group": group.key, "user_id": user.id, "role": role })))
}

/// `DELETE /groups/{key}/members/{user_id}`
pub async fn members_destroy(Params((key, user_id)): Params<(String, i64)>, request: Request) -> laravel::Result<Json<Value>> {
    let group = editable_group(&request, &key, Action::Edit).await?;
    if group.owner_id == Some(user_id) {
        return Err(forbidden("The owner can't be removed from their group."));
    }
    GroupMember::query().filter(GroupMember::group_id.eq(group.id) & GroupMember::user_id.eq(user_id)).delete().await?;
    Ok(Json(json!({ "status": "removed" })))
}

/// `DELETE /groups/{key}`
pub async fn groups_destroy(Params(key): Params<String>, request: Request) -> laravel::Result<Json<Value>> {
    let group = editable_group(&request, &key, Action::Delete).await?;
    group.delete().await?;
    Ok(Json(json!({ "status": "deleted" })))
}

#[laravel::input]
#[validate(anyone)]
pub struct NewClientInput {
    #[validate(required, max_length(120))]
    name: String,
    #[serde(default)]
    scopes: Vec<String>,
    #[serde(default)]
    allowed_ips: Vec<String>,
    #[validate(min_value(60), max_value(86400))]
    token_ttl: Option<i32>,
}

/// `POST /admin/oauth-clients`: the client secret is only shown here.
pub async fn clients_store(input: ValidRequest<NewClientInput>) -> laravel::Result<(StatusCode, Json<Value>)> {
    let principal = authorize(input.request(), "oauth_clients__manage").await?;
    // A client can't be given a scope its creator doesn't hold.
    if let Some(scope) = input.scopes.iter().find(|scope| !principal.can_grant_scope(scope)) {
        return Err(forbidden(format!("You can't grant the scope `{scope}`.")));
    }
    let (form, _) = input.into_parts();
    let default_ttl = {
        let config = laravel::config();
        config.section::<AccountsConfig>().oauth_token_ttl
    };
    let new = NewClient { name: form.name, scopes: form.scopes, allowed_ips: form.allowed_ips, token_ttl: form.token_ttl };
    let (client, secret) = tokens::create_oauth_client(new, default_ttl).await?;
    Ok((StatusCode::CREATED, Json(json!({ "client": client, "client_secret": secret }))))
}

/// `GET /admin/oauth-clients`
pub async fn clients_index(request: Request) -> laravel::Result<Json<Value>> {
    authorize(&request, "oauth_clients__manage").await?;
    Ok(Json(json!({ "data": OauthClient::query().order_by(OauthClient::id).get().await? })))
}

/// `DELETE /admin/oauth-clients/{id}`: revokes the client; its access tokens stop working at once.
pub async fn clients_destroy(Params(id): Params<i64>, request: Request) -> laravel::Result<Json<Value>> {
    authorize(&request, "oauth_clients__manage").await?;
    let mut client = OauthClient::find(id).await?.ok_or_else(|| not_found("No such client."))?;
    update!(client { revoked_at: laravel::now() }).await?;
    Ok(Json(json!({ "status": "revoked" })))
}

/// `POST /admin/service-tokens`: a static token for an integration.
pub async fn service_tokens_store(input: ValidRequest<NewTokenInput>) -> laravel::Result<(StatusCode, Json<Value>)> {
    let principal = authorize(input.request(), "api_tokens__create_service").await?;
    if let Some(scope) = input.scopes.iter().find(|scope| !principal.can_grant_scope(scope)) {
        return Err(forbidden(format!("You can't grant the scope `{scope}`.")));
    }
    let (form, _) = input.into_parts();
    let (token, plain) = tokens::create_service_token(form.into_new()).await?;
    Ok((StatusCode::CREATED, Json(token_json(&token, &plain))))
}

/// `GET /admin/tokens`: every personal and service token.
pub async fn tokens_index(request: Request) -> laravel::Result<Json<Value>> {
    authorize(&request, "api_tokens__view_any").await?;
    Ok(Json(json!({ "data": ApiToken::query().latest(ApiToken::created_at).get().await? })))
}

/// `DELETE /admin/tokens/{id}`
pub async fn tokens_destroy(Params(id): Params<i64>, request: Request) -> laravel::Result<Json<Value>> {
    authorize(&request, "api_tokens__delete_any").await?;
    let token = ApiToken::find(id).await?.ok_or_else(|| not_found("No such token."))?;
    tokens::revoke_token(token).await?;
    Ok(Json(json!({ "status": "revoked" })))
}
