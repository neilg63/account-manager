//! Groups and their members: the contexts that `some` permissions are limited to.

use laravel::model::model;
use laravel::time::Timestamp;

#[model]
pub struct Group {
    pub id: i64,
    pub key: String,
    pub name: String,
    pub owner_id: Option<i64>,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

#[model]
pub struct GroupMember {
    pub id: i64,
    pub group_id: i64,
    pub user_id: i64,
    #[default]
    pub role: String,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

