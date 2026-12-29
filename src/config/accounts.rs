use laravel::config::Section;

/// Settings read from the environment. A host application may change them in `with_config`:
/// `config.section_mut::<AccountsConfig>().require_registration_id = true;`
#[derive(Debug, Clone, Section)]
pub struct AccountsConfig {
    /// A new account stays `pending` until its email address is confirmed with a code.
    #[env("ACCOUNTS_REQUIRE_EMAIL_VERIFICATION", default = true)]
    pub require_email_verification: bool,
    /// A new account stays `pending` until its mobile number is confirmed with a code.
    #[env("ACCOUNTS_REQUIRE_PHONE_VERIFICATION", default = true)]
    pub require_phone_verification: bool,
    /// `/auth/verify` refuses codes that don't come with the `registration_id` from `/auth/register`.
    #[env("ACCOUNTS_REQUIRE_REGISTRATION_ID", default = false)]
    pub require_registration_id: bool,
    /// Minutes a verification code stays valid.
    #[env("ACCOUNTS_CODE_TTL", default = 15)]
    pub code_ttl: i64,
    /// Wrong guesses before a code stops working.
    #[env("ACCOUNTS_CODE_MAX_ATTEMPTS", default = 5)]
    pub code_max_attempts: i32,
    /// Seconds an OAuth 2 access token lives, unless its client says otherwise.
    #[env("ACCOUNTS_OAUTH_TOKEN_TTL", default = 3600)]
    pub oauth_token_ttl: i32,
    /// Where the browser goes after a social login.
    #[env("ACCOUNTS_HOME", default = "/")]
    pub home: String,
    /// A `.toml`, `.json` or `.yaml` file describing the SMS providers to send through. Empty
    /// means Laravel's own SMS sender (`SMS_SENDER`).
    #[env("ACCOUNTS_SMS_CONFIG", default = "")]
    pub sms_config: String,
    /// The issuer name authenticator apps show. Empty means the application's name.
    #[env("ACCOUNTS_TOTP_ISSUER", default = "")]
    pub totp_issuer: String,
}
