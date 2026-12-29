use laravel::db::Json;
use laravel::model::model;
use laravel::time::Timestamp;

#[model]
pub struct OauthClient {
    pub id: i64,
    pub client_id: String,
    #[serde(skip)]
    pub secret_hash: String,
    pub name: String,
    pub scopes: Json<Vec<String>>,
    pub allowed_ips: Json<Vec<String>>,
    #[default]
    pub token_ttl: i32,
    pub revoked_at: Option<Timestamp>,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

#[model]
pub struct OauthAccessToken {
    pub id: i64,
    pub oauth_client_id: i64,
    #[serde(skip)]
    pub token_hash: String,
    pub scopes: Json<Vec<String>>,
    pub expires_at: Timestamp,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}
