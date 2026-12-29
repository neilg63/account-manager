use laravel::console::{Console, command};

/// Delete verification codes and OAuth access tokens that expired more than a day ago.
#[command("accounts:prune")]
pub async fn prune(console: &mut Console) -> laravel::Result<()> {
    use laravel::time::ToSpan;

    use crate::models::{OauthAccessToken, VerificationCode};
    let cutoff: laravel::time::Timestamp = (laravel::now() - 24.hours()).into();
    let codes = VerificationCode::query().filter(VerificationCode::expires_at.lt(cutoff)).delete().await?;
    let tokens = OauthAccessToken::query().filter(OauthAccessToken::expires_at.lt(cutoff)).delete().await?;
    console.success(format!("Deleted {codes} verification codes and {tokens} access tokens."));
    Ok(())
}
