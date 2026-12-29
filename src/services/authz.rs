//! Who is making the request, and what they may do.
//!
//! Permissions are keys shaped `{group}__{action}_{scope}`, where scope is `any`, `some`
//! (limited to contexts such as a group) or `own`. A flat key such as `oauth_clients__manage`
//! works too. Roles hold permissions, users hold roles, and every signed-in user also has the
//! `authenticated` role.

use std::collections::{HashMap, HashSet};

use laravel::prelude::*;
use serde::Serialize;
use serde_json::{Value, json};

use crate::error::{forbidden, unauthenticated};
use crate::models::{Group, GroupMember, Role, RolePermission, RoleUser, User};
use crate::tokens;

pub const ROLE_SUPERADMIN: &str = "superadmin";
pub const ROLE_ADMIN: &str = "admin";
pub const ROLE_AUTHENTICATED: &str = "authenticated";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Create,
    Edit,
    Delete,
    View,
}

impl Action {
    pub fn as_str(self) -> &'static str {
        match self {
            Action::Create => "create",
            Action::Edit => "edit",
            Action::Delete => "delete",
            Action::View => "view",
        }
    }
}

/// A context a record lives in or a grant is limited to: `("group", "editors")`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct ContextRef {
    pub key: String,
    pub val: String,
}

impl ContextRef {
    pub fn new(key: impl Into<String>, val: impl Into<String>) -> Self {
        ContextRef { key: key.into(), val: val.into() }
    }

    pub fn group(key: impl Into<String>) -> Self {
        Self::new("group", key)
    }
}

/// How widely a permission is held, merged across the user's roles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrantScope {
    Unscoped,
    Contexts(HashSet<ContextRef>),
}

/// A record type that scoped permissions apply to.
pub trait Resource {
    /// Permission group, e.g. `"user_accounts"`.
    const GROUP: &'static str;
    /// Ids of the users who own this record.
    fn owners(&self) -> Vec<i64>;
    /// Contexts the record lives in.
    fn contexts(&self) -> Vec<ContextRef>;
}

/// What a list endpoint may return; turn it into a query filter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListFilter {
    All,
    /// Records in any of `contexts`, plus the user's own records when `own`.
    Scoped { contexts: Vec<ContextRef>, own: bool },
    None,
}

/// How the request proved who it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMethod {
    /// A signed-in browser session (Laravel's session guard).
    Session,
    /// A static API token: personal (`acct_pat_`) or service (`acct_svc_`).
    ApiKey,
    /// An OAuth 2 client-credentials access token (`acct_oat_`).
    #[serde(rename = "oauth2")]
    OAuth2,
}

#[derive(Debug, Clone)]
pub struct CurrentUser {
    pub user: User,
    pub roles: Vec<String>,
    pub is_superadmin: bool,
    pub perms: HashMap<String, GrantScope>,
    pub method: AuthMethod,
    /// Set when the user is acting through a personal API token. An empty list means the token
    /// carries everything the user may do.
    pub token_scopes: Option<Vec<String>>,
}

/// An integration acting for itself: a service token or an OAuth 2 client.
#[derive(Debug, Clone)]
pub struct ServiceAccount {
    pub name: String,
    pub method: AuthMethod,
    pub scopes: Vec<String>,
}

#[derive(Debug, Clone)]
pub enum Principal {
    User(Box<CurrentUser>),
    Service(ServiceAccount),
}

impl Principal {
    pub fn method(&self) -> AuthMethod {
        match self {
            Principal::User(user) => user.method,
            Principal::Service(service) => service.method,
        }
    }

    pub fn user(&self) -> Option<&CurrentUser> {
        match self {
            Principal::User(user) => Some(user),
            Principal::Service(_) => None,
        }
    }

    /// A user's permission, or a service's scope that covers the key.
    pub fn can(&self, key: &str) -> bool {
        match self {
            Principal::User(user) => user.can(key),
            Principal::Service(service) => service.scopes.iter().any(|scope| tokens::scope_matches(scope, key)),
        }
    }

    pub fn ensure(&self, key: &str) -> laravel::Result<()> {
        if self.can(key) { Ok(()) } else { Err(forbidden(format!("Missing permission {key}"))) }
    }

    /// May this principal put `scope` on a token or client it creates? A scope written
    /// `name:action` (such as `reports:read`) belongs to the host application and is free to
    /// hand out; anything else is one of this package's permissions, which the creator must
    /// hold. Wildcards over permissions are for superadmins.
    pub fn can_grant_scope(&self, scope: &str) -> bool {
        self.user().is_some_and(|user| user.is_superadmin && user.token_scopes.is_none())
            || scope.contains(':')
            || (!scope.contains('*') && self.can(scope))
    }

    /// The user behind the request, or `403` for a service.
    pub fn require_user(&self) -> laravel::Result<&CurrentUser> {
        self.user().ok_or_else(|| forbidden("This endpoint needs a user, not a service credential."))
    }

    pub fn summary(&self) -> Value {
        match self {
            Principal::User(user) => {
                let mut permissions: Vec<&String> = user.perms.keys().collect();
                permissions.sort();
                json!({
                    "type": "user",
                    "method": user.method,
                    "user": user.user,
                    "roles": user.roles,
                    "is_superadmin": user.is_superadmin,
                    "permissions": permissions,
                    "token_scopes": user.token_scopes,
                })
            }
            Principal::Service(service) => json!({
                "type": "service",
                "method": service.method,
                "name": service.name,
                "scopes": service.scopes,
            }),
        }
    }
}

impl CurrentUser {
    /// Loads the user's roles and merges their permissions.
    pub async fn load(user: User, method: AuthMethod, token_scopes: Option<Vec<String>>) -> laravel::Result<Self> {
        let role_ids = RoleUser::query().filter(RoleUser::user_id.eq(user.id)).pluck(RoleUser::role_id).await?;
        let roles = Role::query()
            .filter(Role::id.is_in(role_ids) | Role::key.eq(ROLE_AUTHENTICATED))
            .get()
            .await?;
        let grants = RolePermission::query()
            .filter(RolePermission::role_id.is_in(roles.iter().map(|role| role.id).collect::<Vec<_>>()))
            .get()
            .await?;

        // `@member` and `@managed` stand for the groups this user belongs to or runs.
        let mut member_of = Vec::new();
        let mut managed = Vec::new();
        if grants.iter().any(|grant| grant.context_val.as_deref().is_some_and(|val| val.starts_with('@'))) {
            let memberships = GroupMember::query().filter(GroupMember::user_id.eq(user.id)).get().await?;
            let groups = Group::find_many(memberships.iter().map(|m| m.group_id).collect::<Vec<_>>()).await?;
            for membership in &memberships {
                let Some(group) = groups.iter().find(|group| group.id == membership.group_id) else { continue };
                member_of.push(group.key.clone());
                if membership.role != "member" {
                    managed.push(group.key.clone());
                }
            }
        }

        let mut perms: HashMap<String, GrantScope> = HashMap::new();
        for grant in grants {
            let contexts: Option<Vec<ContextRef>> = match (grant.context_key, grant.context_val) {
                (Some(key), Some(val)) => Some(match val.as_str() {
                    "@member" => member_of.iter().map(|group| ContextRef::new(&key, group)).collect(),
                    "@managed" => managed.iter().map(|group| ContextRef::new(&key, group)).collect(),
                    _ => vec![ContextRef::new(key, val)],
                }),
                _ => None,
            };
            match contexts {
                None => {
                    perms.insert(grant.permission, GrantScope::Unscoped);
                }
                Some(contexts) => match perms.entry(grant.permission).or_insert_with(|| GrantScope::Contexts(HashSet::new())) {
                    GrantScope::Unscoped => {}
                    GrantScope::Contexts(set) => set.extend(contexts),
                },
            }
        }

        let roles: Vec<String> = roles.into_iter().map(|role| role.key).collect();
        let is_superadmin = roles.iter().any(|role| role == ROLE_SUPERADMIN);
        Ok(CurrentUser { user, roles, is_superadmin, perms, method, token_scopes })
    }

    pub fn id(&self) -> i64 {
        self.user.id
    }

    /// A personal token only carries the permissions its scopes cover.
    fn token_allows(&self, key: &str) -> bool {
        match &self.token_scopes {
            None => true,
            Some(scopes) => scopes.is_empty() || scopes.iter().any(|scope| tokens::scope_matches(scope, key)),
        }
    }

    fn holds(&self, key: &str) -> bool {
        self.perms.contains_key(key) && self.token_allows(key)
    }

    /// Holds `key` at all (unscoped or in some context). Use for flat permissions.
    pub fn can(&self, key: &str) -> bool {
        (self.is_superadmin && self.token_allows(key)) || self.holds(key)
    }

    pub fn ensure(&self, key: &str) -> laravel::Result<()> {
        if self.can(key) { Ok(()) } else { Err(forbidden(format!("Missing permission {key}"))) }
    }

    pub fn has_role(&self, role: &str) -> bool {
        self.roles.iter().any(|held| held == role)
    }

    /// Sensitive account actions need a real session: a token can't mint tokens or change
    /// second factors.
    pub fn require_session(&self) -> laravel::Result<()> {
        if self.method == AuthMethod::Session {
            Ok(())
        } else {
            Err(crate::error::fail(StatusCode::FORBIDDEN, "session_required", "This action needs a signed-in session, not an API token."))
        }
    }

    fn some_matches(&self, key: &str, contexts: &[ContextRef]) -> bool {
        if !self.token_allows(key) {
            return false;
        }
        match self.perms.get(key) {
            Some(GrantScope::Unscoped) => true,
            Some(GrantScope::Contexts(granted)) => contexts.iter().any(|context| granted.contains(context)),
            None => false,
        }
    }

    /// May the user perform `action` on `resource`? any, then some, then own.
    pub fn can_act<R: Resource>(&self, action: Action, resource: &R) -> bool {
        let key = |scope: &str| format!("{}__{}_{scope}", R::GROUP, action.as_str());
        if self.is_superadmin && self.token_allows(&key("any")) {
            return true;
        }
        self.holds(&key("any"))
            || self.some_matches(&key("some"), &resource.contexts())
            || (self.holds(&key("own")) && resource.owners().contains(&self.user.id))
    }

    pub fn ensure_act<R: Resource>(&self, action: Action, resource: &R) -> laravel::Result<()> {
        if self.can_act(action, resource) { Ok(()) } else { Err(forbidden(format!("Not allowed to {} this record", action.as_str()))) }
    }

    /// May the user create a record of `group` placed in `contexts`? `create_own` allows
    /// creating a record the user will own, outside any context.
    pub fn can_create_in(&self, group: &str, contexts: &[ContextRef]) -> bool {
        (self.is_superadmin && self.token_allows(&format!("{group}__create_any")))
            || self.holds(&format!("{group}__create_any"))
            || self.some_matches(&format!("{group}__create_some"), contexts)
            || self.holds(&format!("{group}__create_own"))
    }

    /// The widest set of records of `group` the user may `action` on.
    pub fn list_filter(&self, group: &str, action: Action) -> ListFilter {
        let key = |scope: &str| format!("{group}__{}_{scope}", action.as_str());
        if (self.is_superadmin && self.token_allows(&key("any"))) || self.holds(&key("any")) {
            return ListFilter::All;
        }
        let own = self.holds(&key("own"));
        let some = if self.token_allows(&key("some")) { self.perms.get(&key("some")) } else { None };
        match some {
            Some(GrantScope::Unscoped) => ListFilter::All,
            Some(GrantScope::Contexts(contexts)) => ListFilter::Scoped { contexts: contexts.iter().cloned().collect(), own },
            None if own => ListFilter::Scoped { contexts: vec![], own: true },
            None => ListFilter::None,
        }
    }
}

/// The request's principal: a bearer token when one is sent, otherwise the session's user.
/// `Ok(None)` is a guest; a bearer token that doesn't check out is an error, never a guest.
pub async fn principal(request: &Request) -> laravel::Result<Option<Principal>> {
    if let Some(token) = request.bearer_token() {
        return tokens::authenticate_bearer(token, request.ip()).await.map(Some);
    }
    if !request.authenticated().await.unwrap_or(false) {
        return Ok(None);
    }
    let Some(user) = request.user::<User>().await? else { return Ok(None) };
    if !user.is_active() || user.is_deleted() {
        return Ok(None);
    }
    Ok(Some(Principal::User(Box::new(CurrentUser::load(user, AuthMethod::Session, None).await?))))
}

/// The request's principal, or `401`.
pub async fn require_principal(request: &Request) -> laravel::Result<Principal> {
    principal(request).await?.ok_or_else(unauthenticated)
}
