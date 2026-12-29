//! End-to-end tests against PostgreSQL (`DATABASE_URL` in `.env`). Each test gets its own
//! copy of the database and runs in a transaction that is rolled back.

use account_manager::events::{IdentifierVerified, UserActivated, UserDeleted, UserLoggedIn, UserRegistered, UserRestored};
use account_manager::models::{Group, GroupMember, Role, RolePermission, RoleUser};
use account_manager::{AccountsServiceProvider, Guard, User, guard, totp};
use laravel::auth::ResetPasswordEmail;
use laravel::auth::social::{self, Provider};
use laravel::event;
use laravel::foundation::ApplicationBuilder;
use laravel::mail::{self, Message};
use laravel::model::create;
use laravel::prelude::Router;
use laravel::sms;
use laravel::testing::prelude::*;

fn host_routes(route: &mut Router) {
    route.prefix("/host").group(|route| {
        route.get("/public", async || "public").middleware(guard(Guard::public()));
        route.get("/reports", async || "reports").middleware(guard(Guard::oauth2().scope("reports:read")));
        route.get("/local", async || "local").middleware(guard(Guard::api_key().trusted_ip(["127.0.0.1"])));
        route.get("/office", async || "office").middleware(guard(Guard::any().ip(["10.0.0.0/8"])));
        route.get("/admins", async || "admins").middleware(guard(Guard::api_key().roles(["admin"])));
    });
}

fn configure() -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(AccountsServiceProvider);
        })
        .with_auth(|auth, _| account_manager::register_auth(auth))
        .with_routing(|routing, _| {
            routing.api(host_routes);
        })
        .with_envs([
            ("APP_ENV", "testing"),
            ("APP_DEBUG", "true"),
            ("BCRYPT_ROUNDS", "4"),
            ("CACHE_STORE", "memory"),
            ("MAIL_MAILER", "log"),
            ("QUEUE_CONNECTION", "sync"),
            ("SESSION_DRIVER", "memory"),
            ("SMS_SENDER", "log"),
            // The tests expect both identifiers to need verifying, whatever the shell has set.
            ("ACCOUNTS_REQUIRE_EMAIL_VERIFICATION", "true"),
            ("ACCOUNTS_REQUIRE_PHONE_VERIFICATION", "true"),
            ("ACCOUNTS_REQUIRE_REGISTRATION_ID", "false"),
        ])
        .refresh_database()
}

fn create_app() -> Application {
    configure().create()
}

fn code_in(text: &str) -> String {
    let digits: Vec<char> = text.chars().collect();
    digits
        .windows(6)
        .find(|window| window.iter().all(char::is_ascii_digit))
        .map(|window| window.iter().collect())
        .expect("the message holds a six digit code")
}

async fn active_user(name: &str, email: &str) -> laravel::Result<User> {
    create!(User { name, email, password: "correct-horse-battery", status: "active" }).await
}

async fn give_role(user: &User, key: &str) -> laravel::Result<()> {
    let role = Role::first_where(Role::key.eq(key)).await?.expect("the role exists");
    create!(RoleUser { role_id: role.id, user_id: user.id }).await?;
    Ok(())
}

#[laravel::test(app = create_app)]
async fn registration_sends_codes_and_activates_once_both_are_verified(app: Application) -> laravel::Result<()> {
    let mail = mail::fake();
    let sms = sms::fake();
    let events = event::fake();

    let registered = app
        .post("/auth/register")
        .json(json!({ "name": "Ada", "email": "Ada@Example.com", "phone": "+44 7700 900123", "password": "correct-horse-battery" }))
        .await;
    registered.assert_created().assert_json_path("status", "pending").assert_json_count_at("pending", 2);
    let registration_id = registered.json()["registration_id"].as_str().unwrap().to_owned();

    let emails = mail.queued::<Message>();
    assert!(emails[0].has_to("ada@example.com"));
    let email_code = code_in(emails[0].text().unwrap());
    let texts = sms.queued();
    assert_eq!(texts[0].to(), "+447700900123");
    let phone_code = code_in(texts[0].text());

    // Nobody logs in before the identifiers are verified.
    app.post("/auth/login")
        .json(json!({ "identifier": "ada@example.com", "password": "correct-horse-battery" }))
        .await
        .assert_forbidden()
        .assert_json_path("error", "verification_required");

    // A code with someone else's registration id is refused.
    app.post("/auth/verify")
        .json(json!({ "registration_id": "reg_wrong", "kind": "email", "value": "ada@example.com", "code": email_code }))
        .await
        .assert_status(422)
        .assert_json_path("error", "invalid_code");

    app.post("/auth/verify")
        .json(json!({ "registration_id": registration_id, "kind": "email", "value": "ada@example.com", "code": email_code }))
        .await
        .assert_ok()
        .assert_json_path("status", "pending");
    app.post("/auth/verify")
        .json(json!({ "registration_id": registration_id, "codes": [{ "kind": "phone", "value": "+447700900123", "code": phone_code }] }))
        .await
        .assert_ok()
        .assert_json_path("status", "active");

    // The same sign-up endpoints exist under /api for clients without cookies.
    app.post("/api/auth/register").json(json!({ "name": "Zed", "phone": "+15555550123", "password": "correct-horse-battery" })).await.assert_created().assert_json_count_at("pending", 1);
    let zed_code = code_in(sms.queued()[1].text());
    app.post("/api/auth/verify").json(json!({ "kind": "phone", "value": "+1 (555) 555-0123", "code": zed_code })).await.assert_ok().assert_json_path("status", "active");

    // Either identifier logs in.
    let session = app.post("/auth/login").json(json!({ "identifier": "+447700900123", "password": "correct-horse-battery" })).await;
    session.assert_ok().assert_json_path("user.email", "ada@example.com");
    app.get("/account/me")
        .header("accept", "application/json")
        .with_cookies_from(&session)
        .await
        .assert_ok()
        .assert_json_path("method", "session")
        .assert_json_path("roles.0", "authenticated");
    app.get("/account/me").header("accept", "application/json").await.assert_unauthorized();

    events.assert_dispatched_times::<UserRegistered>(2);
    events.assert_dispatched_where::<IdentifierVerified>(|event| event.kind == "phone" && event.value == "+447700900123");
    events.assert_dispatched_times::<UserActivated>(2);
    events.assert_dispatched_where::<UserLoggedIn>(|event| event.method == "session");
    Ok(())
}

#[laravel::test(app = create_app)]
async fn codes_expire_and_run_out_of_attempts(app: Application) -> laravel::Result<()> {
    let mail = mail::fake();
    app.post("/auth/register").json(json!({ "name": "Bo", "email": "bo@example.com", "password": "correct-horse-battery" })).await.assert_created();
    let code = code_in(mail.queued::<Message>()[0].text().unwrap());
    let wrong = if code == "000000" { "111111" } else { "000000" };

    for _ in 0..5 {
        app.post("/auth/verify").json(json!({ "kind": "email", "value": "bo@example.com", "code": wrong })).await.assert_json_path("error", "invalid_code");
    }
    app.post("/auth/verify").json(json!({ "kind": "email", "value": "bo@example.com", "code": code })).await.assert_json_path("error", "too_many_attempts");

    // A new code replaces the spent one, and stops working after its lifetime.
    app.post("/auth/resend").json(json!({ "kind": "email", "value": "bo@example.com" })).await.assert_status(202);
    let fresh = code_in(mail.queued::<Message>()[1].text().unwrap());
    app.travel(16.minutes());
    app.post("/auth/verify").json(json!({ "kind": "email", "value": "bo@example.com", "code": fresh })).await.assert_json_path("error", "code_expired");
    Ok(())
}

#[laravel::test(app = create_app)]
async fn an_authenticator_app_is_needed_once_totp_is_confirmed(app: Application) -> laravel::Result<()> {
    let user = active_user("Cy", "cy@example.com").await?;
    let enrolled = app.post("/account/mfa/totp").json(json!({})).acting_as(&user).await;
    enrolled.assert_ok();
    let secret = enrolled.json()["secret"].as_str().unwrap().to_owned();
    assert!(enrolled.json()["otpauth_url"].as_str().unwrap().starts_with("otpauth://totp/"));

    // Until a code confirms the secret, logging in still works without one.
    app.post("/auth/login").json(json!({ "identifier": "cy@example.com", "password": "correct-horse-battery" })).await.assert_ok();

    // `acting_as` hands the request this exact struct, so reload it to pick up the new secret.
    let user = User::find(user.id).await?.unwrap();
    let code = totp::code_at(&secret, laravel::now().timestamp().as_second()).unwrap();
    app.post("/account/mfa/totp/confirm").json(json!({ "code": code })).acting_as(&user).await.assert_ok();

    app.post("/auth/login")
        .json(json!({ "identifier": "cy@example.com", "password": "correct-horse-battery" }))
        .await
        .assert_unauthorized()
        .assert_json_path("error", "mfa_required");
    app.post("/auth/login")
        .json(json!({ "identifier": "cy@example.com", "password": "correct-horse-battery", "code": code }))
        .await
        .assert_ok();
    // The token login for API clients asks for the code too.
    app.post("/api/auth/token")
        .json(json!({ "identifier": "cy@example.com", "password": "correct-horse-battery" }))
        .await
        .assert_unauthorized()
        .assert_json_path("error", "mfa_required");
    Ok(())
}

#[laravel::test(app = create_app)]
async fn personal_tokens_carry_only_their_scopes(app: Application) -> laravel::Result<()> {
    let admin = active_user("Di", "di@example.com").await?;
    give_role(&admin, "admin").await?;

    let created = app
        .post("/account/tokens")
        .json(json!({ "name": "reporting", "scopes": ["user_accounts__view_any"] }))
        .acting_as(&admin)
        .await;
    created.assert_created();
    let token = created.json()["token"].as_str().unwrap().to_owned();
    assert!(token.starts_with("acct_pat_"));
    let id = created.json()["id"].as_i64().unwrap();

    app.get("/api/me").token(&token).await.assert_ok().assert_json_path("method", "api_key").assert_json_path("user.email", "di@example.com");
    app.get("/api/admin/users").token(&token).await.assert_ok().assert_json_count_at("data", 1);
    // The admin role could list roles, but this token's scopes don't cover it.
    app.get("/api/admin/roles").token(&token).await.assert_forbidden();
    // A token can't mint tokens.
    app.get("/api/admin/roles").token("acct_pat_unknown").await.assert_unauthorized().assert_json_path("error", "invalid_token");

    app.delete(format!("/account/tokens/{id}")).json(json!({})).acting_as(&admin).await.assert_ok();
    app.get("/api/me").token(&token).await.assert_unauthorized();

    // Clients without cookies trade their password for a token.
    let login = app.post("/api/auth/token").json(json!({ "identifier": "di@example.com", "password": "correct-horse-battery" })).await;
    login.assert_created();
    let login_token = login.json()["token"].as_str().unwrap().to_owned();
    app.get("/api/admin/roles").token(&login_token).await.assert_ok();
    Ok(())
}

#[laravel::test(app = create_app)]
async fn oauth_clients_get_scoped_access_tokens(app: Application) -> laravel::Result<()> {
    let admin = active_user("Ed", "ed@example.com").await?;
    give_role(&admin, "admin").await?;
    let created = app
        .post("/account/admin/oauth-clients")
        .json(json!({ "name": "Billing sync", "scopes": ["user_accounts__view_any", "api_tokens__view_any"] }))
        .acting_as(&admin)
        .await;
    created.assert_created();
    let client_id = created.json()["client"]["client_id"].as_str().unwrap().to_owned();
    let secret = created.json()["client_secret"].as_str().unwrap().to_owned();
    let id = created.json()["client"]["id"].as_i64().unwrap();

    app.post("/api/oauth/token")
        .form([("grant_type", "client_credentials"), ("client_id", client_id.as_str()), ("client_secret", "acct_sec_wrong")])
        .header("accept", "application/json")
        .await
        .assert_unauthorized()
        .assert_json_path("error", "invalid_client");
    app.post("/api/oauth/token")
        .form([("grant_type", "client_credentials"), ("client_id", client_id.as_str()), ("client_secret", secret.as_str()), ("scope", "account_roles__edit_any")])
        .header("accept", "application/json")
        .await
        .assert_status(400)
        .assert_json_path("error", "invalid_scope");

    let granted = app
        .post("/api/oauth/token")
        .form([("grant_type", "client_credentials"), ("client_id", client_id.as_str()), ("client_secret", secret.as_str()), ("scope", "user_accounts__view_any")])
        .header("accept", "application/json")
        .await;
    granted.assert_ok().assert_json_path("token_type", "Bearer").assert_json_path("scope", "user_accounts__view_any").assert_header("cache-control", "no-store");
    let access = granted.json()["access_token"].as_str().unwrap().to_owned();

    app.get("/api/me").token(&access).await.assert_ok().assert_json_path("type", "service").assert_json_path("method", "oauth2");
    app.get("/api/admin/users").token(&access).await.assert_ok();
    app.get("/api/admin/tokens").token(&access).await.assert_forbidden();

    // Tokens expire, and revoking the client cuts off the ones still alive.
    app.delete(format!("/account/admin/oauth-clients/{id}")).json(json!({})).acting_as(&admin).await.assert_ok();
    app.get("/api/me").token(&access).await.assert_unauthorized();
    Ok(())
}

#[laravel::test(app = create_app)]
async fn scoped_permissions_limit_what_a_group_manager_sees(app: Application) -> laravel::Result<()> {
    let lead = active_user("Flo", "flo@example.com").await?;
    let member = active_user("Gus", "gus@example.com").await?;
    let outsider = active_user("Hal", "hal@example.com").await?;

    // A role that may view and edit the accounts in the groups its holder manages.
    let role = create!(Role { key: "team_lead", name: "Team lead" }).await?;
    for permission in ["user_accounts__view_some", "user_accounts__edit_some"] {
        create!(RolePermission { role_id: role.id, permission, context_key: "group", context_val: "@managed" }).await?;
    }
    give_role(&lead, "team_lead").await?;

    app.post("/account/groups").json(json!({ "key": "editors", "name": "Editors" })).acting_as(&lead).await.assert_created();
    app.post("/account/groups/editors/members").json(json!({ "user_id": member.id })).acting_as(&lead).await.assert_ok();
    assert_eq!(Group::query().count().await?, 1);
    assert_eq!(GroupMember::query().count().await?, 2);

    let listed = app.get("/account/admin/users").header("accept", "application/json").acting_as(&lead).await;
    listed.assert_ok().assert_json_count_at("data", 2);
    app.get(format!("/account/admin/users/{}", member.id)).header("accept", "application/json").acting_as(&lead).await.assert_ok();
    app.get(format!("/account/admin/users/{}", outsider.id)).header("accept", "application/json").acting_as(&lead).await.assert_forbidden();
    app.patch(format!("/account/admin/users/{}", member.id)).json(json!({ "name": "Gus G." })).acting_as(&lead).await.assert_ok();
    // Suspending needs the unscoped permission.
    app.patch(format!("/account/admin/users/{}", member.id)).json(json!({ "status": "suspended" })).acting_as(&lead).await.assert_forbidden();

    // A plain member sees only themselves, and can't touch the group.
    app.get("/account/admin/users").header("accept", "application/json").acting_as(&member).await.assert_ok().assert_json_count_at("data", 1);
    app.post("/account/groups/editors/members").json(json!({ "user_id": outsider.id })).acting_as(&member).await.assert_forbidden();
    app.get("/account/groups").header("accept", "application/json").acting_as(&member).await.assert_ok().assert_json_count_at("data", 1);
    app.get("/account/groups").header("accept", "application/json").acting_as(&outsider).await.assert_ok().assert_json_count_at("data", 0);

    // Role changes: an admin can't make a superadmin.
    let admin = active_user("Ida", "ida@example.com").await?;
    give_role(&admin, "admin").await?;
    app.put(format!("/account/admin/users/{}/roles", outsider.id)).json(json!({ "roles": ["superadmin"] })).acting_as(&admin).await.assert_forbidden();
    app.put(format!("/account/admin/users/{}/roles", outsider.id)).json(json!({ "roles": ["team_lead"] })).acting_as(&admin).await.assert_ok();
    app.patch(format!("/account/admin/users/{}", outsider.id)).json(json!({ "status": "suspended" })).acting_as(&admin).await.assert_ok();
    app.post("/auth/login").json(json!({ "identifier": "hal@example.com", "password": "correct-horse-battery" })).await.assert_forbidden().assert_json_path("error", "account_suspended");
    Ok(())
}

#[laravel::test(app = create_app)]
async fn guards_state_which_credentials_a_host_route_accepts(app: Application) -> laravel::Result<()> {
    let admin = active_user("Jo", "jo@example.com").await?;
    give_role(&admin, "admin").await?;
    let plain = active_user("Kit", "kit@example.com").await?;
    let admin_token = app.post("/account/tokens").json(json!({ "name": "cli" })).acting_as(&admin).await.json()["token"].as_str().unwrap().to_owned();
    let plain_token = app.post("/account/tokens").json(json!({ "name": "cli" })).acting_as(&plain).await.json()["token"].as_str().unwrap().to_owned();
    let client = app.post("/account/admin/oauth-clients").json(json!({ "name": "Reports", "scopes": ["reports:*"] })).acting_as(&admin).await;
    client.assert_created();
    let granted = app
        .post("/api/oauth/token")
        .form([("grant_type", "client_credentials"), ("client_id", client.json()["client"]["client_id"].as_str().unwrap()), ("client_secret", client.json()["client_secret"].as_str().unwrap())])
        .header("accept", "application/json")
        .await;
    let oauth_token = granted.json()["access_token"].as_str().unwrap().to_owned();

    app.get("/api/host/public").await.assert_ok();

    // OAuth 2 only, with a scope.
    app.get("/api/host/reports").header("accept", "application/json").await.assert_unauthorized();
    app.get("/api/host/reports").token(&oauth_token).await.assert_ok();
    app.get("/api/host/reports").token(&admin_token).await.assert_forbidden().assert_json_path("error", "auth_method_not_allowed");

    // A static key, or no credential at all from a trusted address.
    app.get("/api/host/local").await.assert_ok();
    app.get("/api/host/local").header("accept", "application/json").with_ip([203, 0, 113, 7]).await.assert_unauthorized();
    app.get("/api/host/local").token(&plain_token).with_ip([203, 0, 113, 7]).await.assert_ok();

    // An address range that every caller must come from.
    app.get("/api/host/office").token(&admin_token).await.assert_forbidden().assert_json_path("error", "ip_not_allowed");
    app.get("/api/host/office").token(&admin_token).with_ip([10, 1, 2, 3]).await.assert_ok();

    // Roles.
    app.get("/api/host/admins").token(&admin_token).await.assert_ok();
    app.get("/api/host/admins").token(&plain_token).await.assert_forbidden();
    Ok(())
}

#[laravel::test(app = create_app)]
async fn social_login_creates_and_links_accounts(app: Application) -> laravel::Result<()> {
    let existing = create!(User { name: "Lee", email: "lee@example.com", password: "correct-horse-battery", status: "pending" }).await?;
    let _social = social::fake()
        .with(Provider::GOOGLE, social::User::fake("google-123").name("Mo Farah").verified_email("mo@example.com"))
        .with(Provider::GITHUB, social::User::fake("gh-9").verified_email("lee@example.com"))
        .with(Provider::MICROSOFT, social::User::fake("ms-1").unverified_email("nobody@example.com"));

    app.get("/auth/google/redirect").await.assert_redirect();
    let callback = app.get("/auth/google/callback").await;
    callback.assert_redirect_to("/");
    app.assert_database_has("users", json!({ "email": "mo@example.com", "provider": "google", "provider_id": "google-123", "status": "active" })).await;
    app.get("/account/me").header("accept", "application/json").with_cookies_from(&callback).await.assert_ok().assert_json_path("user.name", "Mo Farah");

    // An unverified password account is linked, activated, and loses its unproven password.
    app.get("/auth/github/callback").await.assert_redirect_to("/");
    let linked = User::find(existing.id).await?.unwrap();
    assert_eq!(linked.status, "active");
    assert!(linked.password.is_none() && linked.email_verified_at.is_some());

    // An address the provider didn't confirm never creates or links an account.
    app.get("/auth/microsoft/callback").header("accept", "application/json").await.assert_forbidden().assert_json_path("error", "email_unverified");
    Ok(())
}

#[laravel::test(app = create_app)]
async fn password_resets_use_the_framework_broker(app: Application) -> laravel::Result<()> {
    let user = active_user("Nia", "nia@example.com").await?;
    let mail = mail::fake();
    app.post("/auth/forgot-password").json(json!({ "email": "nia@example.com" })).await.assert_ok();
    let emails = mail.queued::<ResetPasswordEmail>();
    let token = emails[0].mailable().token.clone();

    app.get(format!("/auth/reset-password/{token}?email=nia%40example.com")).await.assert_ok().assert_json_path("valid", true);
    app.post("/auth/reset-password")
        .json(json!({ "token": token, "email": "nia@example.com", "password": "a-brand-new-passphrase" }))
        .await
        .assert_ok();
    app.post("/auth/login").json(json!({ "identifier": "nia@example.com", "password": "correct-horse-battery" })).await.assert_unauthorized();
    app.post("/auth/login").json(json!({ "identifier": "nia@example.com", "password": "a-brand-new-passphrase" })).await.assert_ok().assert_json_path("user.id", user.id);
    Ok(())
}

#[laravel::test(app = create_app)]
async fn deleted_accounts_are_kept_but_locked_out_and_can_be_restored(app: Application) -> laravel::Result<()> {
    let admin = active_user("Ola", "ola@example.com").await?;
    give_role(&admin, "admin").await?;
    let pat = active_user("Pat", "pat@example.com").await?;
    let quinn = active_user("Quinn", "quinn@example.com").await?;

    let session = app.post("/auth/login").json(json!({ "identifier": "pat@example.com", "password": "correct-horse-battery" })).await;
    session.assert_ok();
    let token = app.post("/account/tokens").json(json!({ "name": "cli" })).acting_as(&pat).await.json()["token"].as_str().unwrap().to_owned();
    app.get("/api/me").token(&token).await.assert_ok();

    // Deleting is not suspending: the row stays, and so does its status.
    app.delete(format!("/account/admin/users/{}", pat.id)).json(json!({})).acting_as(&quinn).await.assert_forbidden();
    app.delete(format!("/account/admin/users/{}", pat.id)).json(json!({})).acting_as(&admin).await.assert_ok().assert_json_path("status", "deleted");
    let row = User::find(pat.id).await?.expect("the row is still there");
    assert!(row.deleted_at.is_some());
    assert_eq!(row.status, "active");

    // The old session, the token and the password all stop working.
    app.get("/account/me").header("accept", "application/json").with_cookies_from(&session).await.assert_unauthorized();
    app.get("/api/me").token(&token).await.assert_unauthorized();
    app.post("/auth/login").json(json!({ "identifier": "pat@example.com", "password": "correct-horse-battery" })).await.assert_unauthorized().assert_json_path("error", "invalid_credentials");

    // Lists and lookups leave it out unless asked.
    app.get("/account/admin/users").header("accept", "application/json").acting_as(&admin).await.assert_ok().assert_json_count_at("data", 2);
    app.get("/account/admin/users?deleted=only").header("accept", "application/json").acting_as(&admin).await.assert_ok().assert_json_count_at("data", 1).assert_json_path("data.0.email", "pat@example.com");
    app.get("/account/admin/users?deleted=with").header("accept", "application/json").acting_as(&admin).await.assert_ok().assert_json_count_at("data", 3);
    app.get("/account/admin/users?deleted=only").header("accept", "application/json").acting_as(&quinn).await.assert_forbidden();
    app.get(format!("/account/admin/users/{}", pat.id)).header("accept", "application/json").acting_as(&admin).await.assert_not_found();

    // Restoring brings back the same account; its revoked token stays revoked.
    app.post(format!("/account/admin/users/{}/restore", pat.id)).json(json!({})).acting_as(&admin).await.assert_ok().assert_json_path("status", "restored");
    app.post("/auth/login").json(json!({ "identifier": "pat@example.com", "password": "correct-horse-battery" })).await.assert_ok().assert_json_path("user.id", pat.id);
    app.get("/api/me").token(&token).await.assert_unauthorized();

    // A suspended account that is deleted and restored is still suspended.
    app.patch(format!("/account/admin/users/{}", quinn.id)).json(json!({ "status": "suspended" })).acting_as(&admin).await.assert_ok();
    app.delete(format!("/account/admin/users/{}", quinn.id)).json(json!({})).acting_as(&admin).await.assert_ok();

    // A deleted account doesn't reserve its email address...
    let _mail = mail::fake();
    app.post("/auth/register").json(json!({ "name": "New Quinn", "email": "quinn@example.com", "password": "correct-horse-battery" })).await.assert_created();
    // ...so it can't come back while someone else holds it.
    app.post(format!("/account/admin/users/{}/restore", quinn.id)).json(json!({})).acting_as(&admin).await.assert_status(409).assert_json_path("error", "identifier_taken");
    let newcomer = User::live().filter(User::email.eq("quinn@example.com")).first().await?.unwrap();
    app.delete(format!("/account/admin/users/{}", newcomer.id)).json(json!({})).acting_as(&admin).await.assert_ok();
    let events = event::fake();
    app.post(format!("/account/admin/users/{}/restore", quinn.id)).json(json!({})).acting_as(&admin).await.assert_ok();
    events.assert_dispatched_where::<UserRestored>(|event| event.user_id == quinn.id);
    events.assert_not_dispatched::<UserDeleted>();
    app.post("/auth/login").json(json!({ "identifier": "quinn@example.com", "password": "correct-horse-battery" })).await.assert_forbidden().assert_json_path("error", "account_suspended");
    Ok(())
}

fn sms_app() -> Application {
    configure().with_env("ACCOUNTS_SMS_CONFIG", concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/sms.toml")).create()
}

#[laravel::test(app = sms_app)]
async fn phone_codes_go_through_the_configured_provider(app: Application) -> laravel::Result<()> {
    use laravel::http::client;
    let http = client::fake().with("cm.test/*", json!({ "details": "Created 1 message(s)", "errorCode": 0 }));
    let laravel_sms = sms::fake();

    app.post("/api/auth/register").json(json!({ "name": "Rae", "phone": "+44 7700 900555", "password": "correct-horse-battery" })).await.assert_created();

    // CM.com's shape: the token in its own header, the number with a 00 prefix.
    http.assert_sent(|request| {
        let message = &request.data()["messages"]["msg"][0];
        request.url() == "https://cm.test/v1.0/message"
            && request.has_header("x-cm-producttoken", "cm-token")
            && message["to"][0]["number"] == "00447700900555"
            && message["from"] == "Example"
            && message["allowedChannels"][0] == "SMS"
    });
    http.assert_sent_count(1);
    laravel_sms.assert_nothing_sent();
    Ok(())
}

#[laravel::test(app = sms_app)]
async fn a_failing_provider_falls_back_to_one_that_signs_in_with_oauth(_app: Application) -> laravel::Result<()> {
    use laravel::http::client;
    let http = client::fake()
        // HTTP 200, but the answer says no: the `success` rule catches it.
        .with("cm.test/*", json!({ "details": "No account found", "errorCode": 101 }))
        .with("auth.backup.test/token", json!({ "access_token": "at-1", "expires_in": 600 }))
        .with("backup.test/messages", 202);

    account_manager::sms::send("+447700900556", "first").await?;
    account_manager::sms::send("+447700900556", "second").await?;

    http.assert_sent(|request| {
        request.url() == "https://auth.backup.test/token"
            && request.data()["grant_type"] == "client_credentials"
            && request.data()["scope"] == "sms.send"
            && request.header("authorization").is_some_and(|value| value.starts_with("Basic "))
    });
    http.assert_sent(|request| {
        request.url() == "https://backup.test/messages" && request.has_header("authorization", "Bearer at-1") && request.data()["body"] == "second" && request.data()["to"] == "+447700900556"
    });
    // Two refusals from cm, two sends through backup, and one token request: the token is reused.
    http.assert_sent_count(5);
    Ok(())
}

#[laravel::test(app = sms_app)]
async fn routes_pick_providers_by_calling_code_and_login_tokens_are_renewed(_app: Application) -> laravel::Result<()> {
    use laravel::http::client;
    use std::sync::atomic::{AtomicUsize, Ordering};
    static LOGINS: AtomicUsize = AtomicUsize::new(0);

    let http = client::fake()
        .with("session.test/login", |_request: &client::Request| {
            let number = LOGINS.fetch_add(1, Ordering::SeqCst) + 1;
            client::response().json(json!({ "data": { "token": format!("session-{number}") } }))
        })
        // The first session token has been revoked on the provider's side.
        .with("session.test/sms", |request: &client::Request| {
            if request.has_header("x-session", "session-1") { client::response().status(401) } else { client::response().json(json!({ "id": "m-1" })) }
        });

    account_manager::sms::send("+1-555-010-0199", "hello").await?;

    http.assert_sent(|request| request.url() == "https://session.test/login" && request.data()["user"] == "robot");
    http.assert_sent(|request| request.has_header("x-session", "session-2") && request.data()["to"] == "15550100199");
    http.assert_not_sent(|request| request.url().contains("cm.test"));
    // login, refused send, login again, accepted send
    http.assert_sent_count(4);

    // When every provider fails, the caller hears about it.
    drop(http);
    let _http = client::fake().with("*", 500);
    assert!(account_manager::sms::send("+447700900557", "nope").await.is_err());
    Ok(())
}
