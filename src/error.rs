//! Errors render as `{ "error": "<code>", "message": "<text>" }`.

use laravel::http::StatusCode;

#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub struct AccountError {
    pub code: &'static str,
    pub message: String,
}

pub fn fail(status: StatusCode, code: &'static str, message: impl Into<String>) -> laravel::Error {
    laravel::Error::new(status, AccountError { code, message: message.into() })
}

pub fn unauthenticated() -> laravel::Error {
    fail(StatusCode::UNAUTHORIZED, "unauthenticated", "Sign in or send a valid token.")
}

pub fn forbidden(message: impl Into<String>) -> laravel::Error {
    fail(StatusCode::FORBIDDEN, "forbidden", message)
}

pub fn not_found(message: impl Into<String>) -> laravel::Error {
    fail(StatusCode::NOT_FOUND, "not_found", message)
}

pub fn invalid(code: &'static str, message: impl Into<String>) -> laravel::Error {
    fail(StatusCode::UNPROCESSABLE_ENTITY, code, message)
}
