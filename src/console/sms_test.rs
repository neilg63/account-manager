use laravel::console::{Console, command};

use crate::services::sms::{self, Gateway};

/// Send a test text message through the configured SMS providers
#[command("accounts:sms-test")]
pub async fn sms_test(
    /// The mobile number to send to, in international format.
    number: String,
    /// Send through this provider only, instead of trying them in order.
    #[arg(long)]
    provider: Option<String>,
    console: &mut Console,
) -> laravel::Result<()> {
    let text = format!("{}: test message.", laravel::config().app.name);
    match (Gateway::configured()?, provider) {
        (Some(gateway), Some(provider)) => {
            gateway.send_with(&provider, &number, &text).await?;
            console.success(format!("`{provider}` accepted the message."));
        }
        (Some(gateway), None) => {
            let used = gateway.send(&number, &text).await?;
            console.success(format!("`{used}` accepted the message."));
        }
        (None, Some(_)) => return Err(laravel::Error::msg("ACCOUNTS_SMS_CONFIG is not set, so there are no providers to choose from.")),
        (None, None) => {
            sms::send(&number, &text).await?;
            console.success("Sent through Laravel's SMS sender (ACCOUNTS_SMS_CONFIG is not set).");
        }
    }
    Ok(())
}
