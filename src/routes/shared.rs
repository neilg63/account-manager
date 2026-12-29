use laravel::prelude::*;

use crate::http::handlers::{account, admin};

/// Endpoints that accept a session or a bearer token.
pub fn routes(route: &mut Router) {
    route.get("/me", account::me);
    route.get("/tokens", account::list_tokens);
    route.get("/groups", admin::groups_index);
    route.post("/groups", admin::groups_store);
    route.delete("/groups/{key}", admin::groups_destroy);
    route.post("/groups/{key}/members", admin::members_store);
    route.delete("/groups/{key}/members/{user_id}", admin::members_destroy);
    route.prefix("/admin").group(|route| {
        route.get("/users", admin::users_index);
        route.get("/users/{id}", admin::users_show);
        route.patch("/users/{id}", admin::users_update);
        route.delete("/users/{id}", admin::users_destroy);
        route.post("/users/{id}/restore", admin::users_restore);
        route.put("/users/{id}/roles", admin::users_roles);
        route.get("/roles", admin::roles_index);
        route.post("/roles", admin::roles_store);
        route.put("/roles/{key}/permissions", admin::roles_permissions);
        route.delete("/roles/{key}", admin::roles_destroy);
        route.get("/oauth-clients", admin::clients_index);
        route.post("/oauth-clients", admin::clients_store);
        route.delete("/oauth-clients/{id}", admin::clients_destroy);
        route.post("/service-tokens", admin::service_tokens_store);
        route.get("/tokens", admin::tokens_index);
        route.delete("/tokens/{id}", admin::tokens_destroy);
    });
}
