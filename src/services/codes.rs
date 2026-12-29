//! One-time verification codes for email addresses and mobile numbers.
//!
//! Email codes go out through Laravel's mail system (`MAIL_MAILER`). Text messages go through
//! [`crate::services::sms`]: the providers in `ACCOUNTS_SMS_CONFIG`, or Laravel's `SMS_SENDER`.

use laravel::mail::{self, Message};
use laravel::model::{create, update};
use laravel::time::ToSpan;

use crate::config::AccountsConfig;
use crate::error::invalid;
use crate::models::{User, VerificationCode};
use crate::services::sms;
use crate::tokens::sha256_hex;

pub const KIND_EMAIL: &str = "email";
pub const KIND_PHONE: &str = "phone";

fn hash(user_id: i64, target: &str, code: &str) -> String {
    sha256_hex(&format!("{user_id}:{target}:{code}"))
}

/// Replaces any earlier code for the identifier with a fresh one and sends it.
pub async fn issue(user: &User, kind: &str, target: &str, config: &AccountsConfig) -> laravel::Result<()> {
    VerificationCode::query()
        .filter(VerificationCode::user_id.eq(user.id) & VerificationCode::kind.eq(kind))
        .delete()
        .await?;
    let code = format!("{:06}", laravel::str::uuid().as_u128() % 1_000_000);
    create!(VerificationCode {
        user_id: user.id,
        kind,
        target,
        code_hash: hash(user.id, target, &code),
        expires_at: laravel::now() + config.code_ttl.minutes(),
    })
    .await?;

    let app = laravel::config().app.name.clone();
    let minutes = config.code_ttl;
    if kind == KIND_EMAIL {
        let text = format!("Hello {},\n\nYour {app} verification code is {code}.\nIt expires in {minutes} minutes.\n", user.name);
        mail::to(target).queue(Message::new().subject(format!("Your {app} verification code")).text(text)).await?;
    } else {
        sms::queue(target, &format!("{app}: your verification code is {code}. It expires in {minutes} minutes.")).await?;
    }
    Ok(())
}

/// Checks a code and uses it up. A wrong guess counts against the code's attempts.
pub async fn consume(user: &User, kind: &str, target: &str, code: &str, config: &AccountsConfig) -> laravel::Result<()> {
    let row = VerificationCode::query()
        .filter(VerificationCode::user_id.eq(user.id) & VerificationCode::kind.eq(kind) & VerificationCode::target.eq(target))
        .filter(VerificationCode::consumed_at.is_null())
        .latest(VerificationCode::created_at)
        .first()
        .await?;
    let Some(mut row) = row else {
        return Err(invalid("invalid_code", "That code is not valid."));
    };
    if row.expires_at <= crate::now() {
        return Err(invalid("code_expired", "That code has expired. Ask for a new one."));
    }
    if row.attempts >= config.code_max_attempts {
        return Err(invalid("too_many_attempts", "Too many wrong codes. Ask for a new one."));
    }
    if row.code_hash != hash(user.id, target, code.trim()) {
        update!(row { attempts += 1 }).await?;
        return Err(invalid("invalid_code", "That code is not valid."));
    }
    update!(row { consumed_at: laravel::now() }).await?;
    Ok(())
}
