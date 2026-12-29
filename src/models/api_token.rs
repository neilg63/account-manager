use laravel::db::Json;
use laravel::model::model;
use laravel::time::Timestamp;

#[model]
pub struct ApiToken {
    pub id: i64,
    pub user_id: Option<i64>,
    pub kind: String,
    pub name: String,
    #[serde(skip)]
    pub token_hash: String,
    pub scopes: Json<Vec<String>>,
    pub allowed_ips: Json<Vec<String>>,
    pub expires_at: Option<Timestamp>,
    pub last_used_at: Option<Timestamp>,
    pub revoked_at: Option<Timestamp>,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

