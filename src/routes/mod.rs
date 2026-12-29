//! The package's routes. `web` needs the session (and gets CSRF protection); `api` is for
//! clients with a bearer token. `signup` and `shared` are mounted in both.

pub mod api;
pub mod shared;
pub mod signup;
pub mod web;
