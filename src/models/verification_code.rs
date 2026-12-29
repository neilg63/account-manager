use laravel::model::model;
use laravel::time::Timestamp;

#[model]
pub struct VerificationCode {
    pub id: i64,
    pub user_id: i64,
    pub kind: String,
    pub target: String,
    #[serde(skip)]
    pub code_hash: String,
    #[default]
    pub attempts: i32,
    pub expires_at: Timestamp,
    pub consumed_at: Option<Timestamp>,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

