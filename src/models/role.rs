//! Roles, the permissions they hold, and which users hold them.

use laravel::model::model;
use laravel::time::Timestamp;

#[model]
pub struct Role {
    pub id: i64,
    pub key: String,
    pub name: String,
    #[default]
    pub locked: bool,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

#[model]
pub struct RolePermission {
    pub id: i64,
    pub role_id: i64,
    pub permission: String,
    pub context_key: Option<String>,
    pub context_val: Option<String>,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

#[model(table = "role_user")]
pub struct RoleUser {
    pub id: i64,
    pub role_id: i64,
    pub user_id: i64,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

