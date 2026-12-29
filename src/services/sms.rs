//! Text messages through any HTTP SMS provider, described in a configuration file.
//!
//! Laravel's own SMS system has a fixed set of senders (`telnyx` and `log`) and no way to add
//! one. So when `ACCOUNTS_SMS_CONFIG` names a file, this module sends instead: the file says
//! which providers to use, how to authenticate with each, and what the request looks like, so
//! no provider is compiled in. Without the variable, messages go through `laravel::sms` as
//! before.
//!
//! ```toml
//! use = ["cm", "backup"]            # tried in order until one accepts the message
//! from = "Example"
//!
//! [providers.cm]
//! url = "https://gw.messaging.cm.com/v1.0/message"
//! auth = { type = "header", name = "X-CM-PRODUCTTOKEN", value = "${CM_PRODUCT_TOKEN}" }
//! json = { messages = { msg = [{ from = "{{from}}", to = [{ number = "{{to_00}}" }], body = { type = "auto", content = "{{text}}" } }] } }
//! ```
//!
//! `${NAME}` is replaced from the environment when the file is loaded, so secrets stay in
//! `.env`. `{{name}}` is replaced for each message: `to` (`+447700900123`), `to_digits`
//! (`447700900123`), `to_00` (`00447700900123`), `from`, `text` and `id` (unique per message).
//! Inside an `auth` block, `{{token}}` is the token that block obtained.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::{Arc, LazyLock, Mutex};

use laravel::cache;
use laravel::http::Method;
use laravel::http::client::{self, PendingRequest, Response};
use laravel::queue::{Queueable, job};
use laravel::time::ToSpan;
use serde::Deserialize;
use serde_json::Value;

use crate::config::AccountsConfig;

type Vars = HashMap<&'static str, String>;

/// The whole file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SmsConfig {
    /// The providers to try, in order. The next one is tried when one fails.
    #[serde(rename = "use")]
    pub order: Vec<String>,
    /// The sender name or number, for providers that don't set their own. Falls back to `SMS_FROM`.
    pub from: Option<String>,
    /// Different providers for some destinations, chosen by country calling code.
    #[serde(default)]
    pub routes: Vec<Route>,
    pub providers: HashMap<String, Provider>,
}

/// Numbers starting with one of `prefixes` use these providers instead of the file's `use`.
/// When several routes match, the longest prefix wins (`421` over `42`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    /// Country calling codes or longer prefixes, digits only: `"1"`, `"44"`, `"4477"`.
    pub prefixes: Vec<String>,
    #[serde(rename = "use")]
    pub order: Vec<String>,
}

/// One provider: how to authenticate, and the request that sends a message.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provider {
    pub url: String,
    #[serde(default = "post")]
    pub method: String,
    #[serde(default)]
    pub auth: Auth,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Query string parameters; values are URL-encoded.
    #[serde(default)]
    pub query: BTreeMap<String, String>,
    /// A JSON body. Placeholders in its strings are JSON-escaped.
    pub json: Option<Value>,
    /// A URL-encoded form body.
    pub form: Option<BTreeMap<String, String>>,
    /// A raw body, sent as `content_type`. Placeholders are inserted as they are.
    pub body: Option<String>,
    #[serde(default = "text_plain")]
    pub content_type: String,
    /// Overrides the file's `from` for this provider.
    pub from: Option<String>,
    #[serde(default = "default_timeout")]
    pub timeout_secs: i64,
    /// For providers that answer `200` even when they refuse a message.
    pub success: Option<Success>,
    /// Where the provider's message id is in its JSON answer, such as `data.id`. Only logged.
    pub message_id_path: Option<String>,
}

/// A value in the provider's JSON answer that says the message was accepted.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Success {
    /// Dotted path into the answer, such as `errorCode` or `messages.0.status`.
    pub path: String,
    pub equals: Value,
    /// Also accept an answer that doesn't have the value at all.
    #[serde(default)]
    pub allow_missing: bool,
}

/// How a provider's requests are authenticated.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Auth {
    /// Nothing is added. Use this when the credentials go in the body or URL as `${NAME}`.
    #[default]
    None,
    /// `Authorization: Bearer <token>`.
    Bearer { token: String },
    /// HTTP basic authentication.
    Basic { username: String, password: String },
    /// An API key in a header of the provider's choosing.
    Header { name: String, value: String },
    /// An API key in the query string.
    Query { name: String, value: String },
    /// OAuth 2 client credentials: fetch an access token from `token_url`, keep it until it is
    /// about to expire, and send it as a bearer token.
    Oauth2 {
        token_url: String,
        client_id: String,
        client_secret: String,
        scope: Option<String>,
        audience: Option<String>,
        /// `header` sends the client id and secret as basic authentication, `body` as form fields.
        #[serde(default)]
        credentials_in: CredentialsIn,
    },
    /// A login request of the provider's own design: call `url`, read a token out of the JSON
    /// answer, keep it, and attach it to each message request.
    Login {
        url: String,
        #[serde(default = "post")]
        method: String,
        #[serde(default)]
        headers: BTreeMap<String, String>,
        json: Option<Value>,
        form: Option<BTreeMap<String, String>>,
        /// Where the token is in the answer, such as `data.token`.
        token_path: String,
        /// Where its lifetime in seconds is, if the answer has one.
        expires_in_path: Option<String>,
        /// How long to keep the token when the answer doesn't say.
        #[serde(default = "default_token_ttl")]
        ttl_secs: i64,
        /// The header the token goes in on message requests.
        #[serde(default = "authorization")]
        header: String,
        /// The header's value. `{{token}}` is the token.
        #[serde(default = "bearer_value")]
        value: String,
    },
}

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CredentialsIn {
    #[default]
    Header,
    Body,
}

fn post() -> String {
    "POST".into()
}
fn text_plain() -> String {
    "text/plain".into()
}
fn authorization() -> String {
    "Authorization".into()
}
fn bearer_value() -> String {
    "Bearer {{token}}".into()
}
fn default_timeout() -> i64 {
    15
}
fn default_token_ttl() -> i64 {
    3600
}

fn bad(message: impl Into<String>) -> laravel::Error {
    laravel::Error::msg(format!("SMS configuration: {}", message.into()))
}

/// Replaces `${NAME}` using `lookup`. A name that isn't set is an error, not an empty string.
fn expand_env(text: &str, lookup: &dyn Fn(&str) -> Option<String>) -> laravel::Result<String> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let end = after.find('}').ok_or_else(|| bad(format!("`${{` without `}}` in `{text}`")))?;
        let name = &after[..end];
        out.push_str(&lookup(name).ok_or_else(|| bad(format!("the environment variable `{name}` is not set")))?);
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

fn expand_env_json(value: &mut Value, lookup: &dyn Fn(&str) -> Option<String>) -> laravel::Result<()> {
    match value {
        Value::String(text) => *text = expand_env(text, lookup)?,
        Value::Array(items) => items.iter_mut().try_for_each(|item| expand_env_json(item, lookup))?,
        Value::Object(map) => map.values_mut().try_for_each(|item| expand_env_json(item, lookup))?,
        _ => {}
    }
    Ok(())
}

/// Replaces `{{name}}`. Unknown names are an error so a typo can't send a literal `{{txt}}`.
fn render(text: &str, vars: &Vars) -> laravel::Result<String> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let end = after.find("}}").ok_or_else(|| bad(format!("`{{{{` without `}}}}` in `{text}`")))?;
        let name = after[..end].trim();
        out.push_str(vars.get(name).ok_or_else(|| bad(format!("unknown placeholder `{{{{{name}}}}}`")))?);
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    Ok(out)
}

fn render_json(value: &Value, vars: &Vars) -> laravel::Result<Value> {
    Ok(match value {
        Value::String(text) => Value::String(render(text, vars)?),
        Value::Array(items) => Value::Array(items.iter().map(|item| render_json(item, vars)).collect::<laravel::Result<_>>()?),
        Value::Object(map) => {
            Value::Object(map.iter().map(|(key, item)| Ok((key.clone(), render_json(item, vars)?))).collect::<laravel::Result<_>>()?)
        }
        other => other.clone(),
    })
}

fn render_map(map: &BTreeMap<String, String>, vars: &Vars) -> laravel::Result<Vec<(String, String)>> {
    map.iter().map(|(key, value)| Ok((key.clone(), render(value, vars)?))).collect()
}

/// Follows a dotted path (`data.token`, `messages.0.status`) into a JSON value.
fn at_path<'a>(value: &'a Value, path: &str) -> Option<&'a Value> {
    path.split('.').try_fold(value, |value, part| match value {
        Value::Array(items) => items.get(part.parse::<usize>().ok()?),
        other => other.get(part),
    })
}

fn method(name: &str) -> laravel::Result<Method> {
    Method::from_bytes(name.to_uppercase().as_bytes()).map_err(|_| bad(format!("`{name}` is not an HTTP method")))
}

fn with_body(mut request: PendingRequest, json: Option<&Value>, form: Option<&BTreeMap<String, String>>, vars: &Vars) -> laravel::Result<PendingRequest> {
    if let Some(json) = json {
        request = request.json(render_json(json, vars)?);
    }
    if let Some(form) = form {
        request = request.form(render_map(form, vars)?);
    }
    Ok(request)
}

/// What a provider said when it turned a request down. Bodies are cut short and never logged
/// alongside the request, which may hold credentials.
fn refusal(what: &str, name: &str, response: &Response) -> laravel::Error {
    let body: String = response.text().chars().take(300).collect();
    laravel::Error::msg(format!("SMS provider `{name}` refused {what}: HTTP {} {body}", response.status().as_u16()))
}

/// A parsed, checked configuration.
#[derive(Debug, Clone)]
pub struct Gateway {
    config: SmsConfig,
}

static LOADED: LazyLock<Mutex<HashMap<String, Arc<Gateway>>>> = LazyLock::new(Default::default);

impl Gateway {
    /// Reads a `.toml`, `.json`, `.yaml` or `.yml` file, replacing `${NAME}` from the environment.
    pub fn from_file(path: impl AsRef<Path>) -> laravel::Result<Self> {
        let path = path.as_ref();
        let text = std::fs::read_to_string(path).map_err(|error| bad(format!("can't read `{}`: {error}", path.display())))?;
        let format = path.extension().and_then(|extension| extension.to_str()).unwrap_or_default().to_lowercase();
        Self::parse(&text, &format)
    }

    /// Parses configuration text. `format` is `toml`, `json`, `yaml` or `yml`.
    pub fn parse(text: &str, format: &str) -> laravel::Result<Self> {
        Self::parse_with(text, format, &|name| std::env::var(name).ok())
    }

    /// Like [`parse`](Self::parse), with `${NAME}` values from `lookup` instead of the environment.
    pub fn parse_with(text: &str, format: &str, lookup: &dyn Fn(&str) -> Option<String>) -> laravel::Result<Self> {
        // Everything goes through a JSON value so one pass can replace `${NAME}` in every string.
        let mut value: Value = match format {
            "toml" => toml::from_str(text).map_err(|error| bad(error.to_string()))?,
            "json" => serde_json::from_str(text).map_err(|error| bad(error.to_string()))?,
            "yaml" | "yml" => serde_yaml_ng::from_str(text).map_err(|error| bad(error.to_string()))?,
            other => return Err(bad(format!("`.{other}` files are not supported; use .toml, .json or .yaml"))),
        };
        expand_env_json(&mut value, lookup)?;
        let config: SmsConfig = serde_json::from_value(value).map_err(|error| bad(error.to_string()))?;
        Self::new(config)
    }

    /// Checks a configuration built in code.
    pub fn new(config: SmsConfig) -> laravel::Result<Self> {
        if config.order.is_empty() {
            return Err(bad("`use` names no provider"));
        }
        for route in &config.routes {
            if route.order.is_empty() || route.prefixes.is_empty() {
                return Err(bad("a route needs at least one prefix and one provider"));
            }
            if let Some(prefix) = route.prefixes.iter().find(|prefix| prefix.is_empty() || !prefix.chars().all(|c| c.is_ascii_digit())) {
                return Err(bad(format!("route prefix `{prefix}` must be digits only, such as `44`")));
            }
        }
        for name in config.order.iter().chain(config.routes.iter().flat_map(|route| &route.order)) {
            if !config.providers.contains_key(name) {
                return Err(bad(format!("`use` names `{name}`, which `providers` doesn't define")));
            }
        }
        for (name, provider) in &config.providers {
            method(&provider.method)?;
            let bodies = [provider.json.is_some(), provider.form.is_some(), provider.body.is_some()];
            if bodies.iter().filter(|set| **set).count() > 1 {
                return Err(bad(format!("provider `{name}` sets more than one of `json`, `form` and `body`")));
            }
            if let Auth::Login { method: login_method, json, form, .. } = &provider.auth {
                method(login_method)?;
                if json.is_some() && form.is_some() {
                    return Err(bad(format!("provider `{name}` sets both `json` and `form` in `auth`")));
                }
            }
            // Render once with sample values so an unknown placeholder fails at startup.
            let mut vars = Self::vars("+10000000000", "sample", Some("sample"));
            vars.insert("token", "sample".into());
            let _checked = Self::request(provider, &vars).map_err(|error| bad(format!("provider `{name}`: {error}")))?;
        }
        Ok(Self { config })
    }

    /// The gateway for this application, or `None` when `ACCOUNTS_SMS_CONFIG` isn't set. A
    /// file is read once per process.
    pub fn configured() -> laravel::Result<Option<Arc<Gateway>>> {
        let config = laravel::config();
        let path = config.section::<AccountsConfig>().sms_config.clone();
        if path.is_empty() {
            return Ok(None);
        }
        let mut loaded = LOADED.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(gateway) = loaded.get(&path) {
            return Ok(Some(gateway.clone()));
        }
        let gateway = Arc::new(Self::from_file(&path)?);
        loaded.insert(path, gateway.clone());
        Ok(Some(gateway))
    }

    pub fn provider_names(&self) -> &[String] {
        &self.config.order
    }

    /// The providers a number is sent through, in order: its route's, or the file's `use`.
    pub fn providers_for(&self, to: &str) -> &[String] {
        let digits: String = to.chars().filter(char::is_ascii_digit).collect();
        let digits = digits.strip_prefix("00").unwrap_or(&digits);
        self.config
            .routes
            .iter()
            .flat_map(|route| route.prefixes.iter().map(move |prefix| (prefix, route)))
            .filter(|(prefix, _)| digits.starts_with(prefix.as_str()))
            .max_by_key(|(prefix, _)| prefix.len())
            .map_or(&self.config.order, |(_, route)| &route.order)
    }

    fn vars(to: &str, text: &str, from: Option<&str>) -> Vars {
        let digits: String = to.chars().filter(char::is_ascii_digit).collect();
        let digits = digits.strip_prefix("00").unwrap_or(&digits).to_owned();
        HashMap::from([
            ("to", format!("+{digits}")),
            ("to_00", format!("00{digits}")),
            ("to_digits", digits),
            ("text", text.to_owned()),
            ("from", from.unwrap_or_default().to_owned()),
            ("id", laravel::str::uuid().to_string()),
        ])
    }

    /// The message request, without authentication.
    fn request(provider: &Provider, vars: &Vars) -> laravel::Result<PendingRequest> {
        let mut request = client::request(method(&provider.method)?, render(&provider.url, vars)?).timeout(provider.timeout_secs.seconds());
        for (name, value) in render_map(&provider.headers, vars)? {
            request = request.header(&name, value);
        }
        if !provider.query.is_empty() {
            request = request.query(render_map(&provider.query, vars)?);
        }
        request = with_body(request, provider.json.as_ref(), provider.form.as_ref(), vars)?;
        if let Some(body) = &provider.body {
            request = request.body(render(body, vars)?, &provider.content_type);
        }
        Ok(request)
    }

    /// Gets the token for an `oauth2` or `login` provider, from the cache when it has one.
    async fn token(name: &str, auth: &Auth, vars: &Vars) -> laravel::Result<Option<String>> {
        if !matches!(auth, Auth::Oauth2 { .. } | Auth::Login { .. }) {
            return Ok(None);
        }
        let key = format!("accounts:sms:token:{name}");
        if let Some(token) = cache::get::<String>(&key).await? {
            return Ok(Some(token));
        }
        let (response, token_path, expires_path, fallback_ttl) = match auth {
            Auth::Oauth2 { token_url, client_id, client_secret, scope, audience, credentials_in } => {
                let mut form = vec![("grant_type", "client_credentials".to_owned())];
                if let Some(scope) = scope {
                    form.push(("scope", scope.clone()));
                }
                if let Some(audience) = audience {
                    form.push(("audience", audience.clone()));
                }
                let mut request = client::post(token_url.clone()).accept_json();
                if *credentials_in == CredentialsIn::Header {
                    request = request.basic_auth(client_id, client_secret);
                } else {
                    form.push(("client_id", client_id.clone()));
                    form.push(("client_secret", client_secret.clone()));
                }
                (request.form(form).send().await?, "access_token", Some("expires_in"), default_token_ttl())
            }
            Auth::Login { url, method: login_method, headers, json, form, token_path, expires_in_path, ttl_secs, .. } => {
                let mut request = client::request(method(login_method)?, render(url, vars)?).accept_json();
                for (name, value) in render_map(headers, vars)? {
                    request = request.header(&name, value);
                }
                let request = with_body(request, json.as_ref(), form.as_ref(), vars)?;
                (request.send().await?, token_path.as_str(), expires_in_path.as_deref(), *ttl_secs)
            }
            _ => unreachable!("checked above"),
        };
        if !response.successful() {
            return Err(refusal("to sign in", name, &response));
        }
        let answer: Value = response.json()?;
        let token = at_path(&answer, token_path)
            .and_then(|token| token.as_str().map(str::to_owned).or_else(|| token.as_i64().map(|number| number.to_string())))
            .ok_or_else(|| laravel::Error::msg(format!("SMS provider `{name}` signed in without a token at `{token_path}`")))?;
        let lifetime = expires_path.and_then(|path| at_path(&answer, path)).and_then(Value::as_i64).unwrap_or(fallback_ttl);
        // Renew a minute early, so a token can't expire between the check and the request.
        cache::put(&key, &token, (lifetime - 60).max(30).seconds()).await?;
        Ok(Some(token))
    }

    async fn attempt(name: &str, provider: &Provider, vars: &Vars) -> laravel::Result<Response> {
        let mut vars = vars.clone();
        if let Some(token) = Self::token(name, &provider.auth, &vars).await? {
            vars.insert("token", token);
        }
        let request = Self::request(provider, &vars)?;
        let request = match &provider.auth {
            Auth::None => request,
            Auth::Bearer { token } => request.token(token),
            Auth::Basic { username, password } => request.basic_auth(username, password),
            Auth::Header { name, value } => request.header(name, value),
            // A key in the URL must not reach logs or traces.
            Auth::Query { name, value } => request.query([(name.as_str(), value.as_str())]).redact_url(),
            Auth::Oauth2 { .. } => request.token(&vars["token"]),
            Auth::Login { header, value, .. } => request.header(header, render(value, &vars)?),
        };
        Ok(request.send().await?)
    }

    async fn send_through(&self, name: &str, to: &str, text: &str) -> laravel::Result<Option<String>> {
        let provider = &self.config.providers[name];
        let fallback = laravel::config().sms.from.clone();
        let from = provider.from.as_deref().or(self.config.from.as_deref()).or(fallback.as_deref());
        let vars = Self::vars(to, text, from);

        let mut response = Self::attempt(name, provider, &vars).await?;
        // A stored token the provider no longer accepts: sign in again, once.
        if matches!(response.status().as_u16(), 401 | 403) && matches!(provider.auth, Auth::Oauth2 { .. } | Auth::Login { .. }) {
            cache::forget(&format!("accounts:sms:token:{name}")).await?;
            response = Self::attempt(name, provider, &vars).await?;
        }
        if !response.successful() {
            return Err(refusal("the message", name, &response));
        }
        let answer = response.json::<Value>().ok();
        if let Some(success) = &provider.success {
            let accepted = match answer.as_ref().and_then(|answer| at_path(answer, &success.path)) {
                Some(value) => value == &success.equals,
                None => success.allow_missing,
            };
            if !accepted {
                return Err(refusal("the message", name, &response));
            }
        }
        Ok(provider
            .message_id_path
            .as_deref()
            .and_then(|path| at_path(answer.as_ref()?, path))
            .map(|id| id.as_str().map_or_else(|| id.to_string(), str::to_owned)))
    }

    /// Sends through the first provider that accepts the message. Returns that provider's name.
    pub async fn send(&self, to: &str, text: &str) -> laravel::Result<String> {
        let mut last = None;
        for name in self.providers_for(to) {
            match self.send_through(name, to, text).await {
                Ok(id) => {
                    tracing::info!(provider = %name, provider_id = id.as_deref(), "SMS sent");
                    return Ok(name.clone());
                }
                Err(error) => {
                    tracing::warn!(provider = %name, %error, "SMS provider failed");
                    last = Some(error);
                }
            }
        }
        Err(last.expect("`use` names at least one provider"))
    }

    /// Sends through one named provider, with no fallback. `accounts:sms-test` uses this.
    pub async fn send_with(&self, provider: &str, to: &str, text: &str) -> laravel::Result<()> {
        if !self.config.providers.contains_key(provider) {
            return Err(bad(format!("there is no provider `{provider}`")));
        }
        self.send_through(provider, to, text).await.map(|_| ())
    }
}

/// The queued send, so a slow provider never holds up a request.
#[derive(Queueable)]
pub struct SendSms {
    pub to: String,
    pub text: String,
}

#[job]
impl SendSms {
    async fn handle(self) -> laravel::Result<()> {
        send(&self.to, &self.text).await
    }
}

/// Sends a text message now: through the configured providers when `ACCOUNTS_SMS_CONFIG` is
/// set, otherwise through `laravel::sms`.
pub async fn send(to: &str, text: &str) -> laravel::Result<()> {
    match Gateway::configured()? {
        Some(gateway) => gateway.send(to, text).await.map(|_| ()),
        None => laravel::sms::to(to).send(text).await.map(|_| ()),
    }
}

/// Queues a text message. See [`send`].
pub async fn queue(to: &str, text: &str) -> laravel::Result<()> {
    match Gateway::configured()? {
        Some(_) => SendSms { to: to.to_owned(), text: text.to_owned() }.dispatch().await.map(|_| ()),
        None => laravel::sms::to(to).queue(text).await.map(|_| ()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lookup(name: &str) -> Option<String> {
        (name == "KEY").then(|| "s3cret".to_owned())
    }

    #[test]
    fn placeholders_and_environment_values_are_replaced() {
        assert_eq!(expand_env("a ${KEY} b", &lookup).unwrap(), "a s3cret b");
        assert!(expand_env("${MISSING}", &lookup).is_err());
        let vars = Gateway::vars("+44 7700 900123", "Hi", Some("Example"));
        assert_eq!(render("{{to}} {{ to_00 }} {{to_digits}} {{from}}", &vars).unwrap(), "+447700900123 00447700900123 447700900123 Example");
        assert!(render("{{txt}}", &vars).is_err());
        assert_eq!(at_path(&serde_json::json!({ "a": [{ "b": 7 }] }), "a.0.b"), Some(&serde_json::json!(7)));
    }

    #[test]
    fn bad_configuration_is_refused() {
        let parse = |text: &str| Gateway::parse_with(text, "toml", &lookup);
        assert!(parse("use = []\n[providers.a]\nurl = 'https://a.test'").is_err());
        assert!(parse("use = ['b']\n[providers.a]\nurl = 'https://a.test'").is_err());
        assert!(parse("use = ['a']\n[providers.a]\nurl = 'https://a.test'\nform = { t = '{{nope}}' }").is_err());
        assert!(parse("use = ['a']\n[providers.a]\nurl = 'https://a.test'\nauth = { type = 'magic' }").is_err());
        assert!(parse("use = ['a']\n[providers.a]\nurl = 'https://a.test'\nbody = 'x'\njson = { a = 1 }").is_err());
        assert!(parse("use = ['a']\n[providers.a]\nurl = 'https://a.test/${KEY}'\nform = { t = '{{text}}' }").is_ok());
        assert!(parse("use = ['a']\n[[routes]]\nprefixes = ['+44']\nuse = ['a']\n[providers.a]\nurl = 'https://a.test'").is_err());
    }

    #[test]
    fn the_longest_matching_prefix_picks_the_route() {
        let gateway = Gateway::parse_with(
            "use = ['a']\n[[routes]]\nprefixes = ['42', '1']\nuse = ['b']\n[[routes]]\nprefixes = ['421']\nuse = ['c', 'a']\n[providers.a]\nurl = 'https://a.test'\n[providers.b]\nurl = 'https://b.test'\n[providers.c]\nurl = 'https://c.test'",
            "toml",
            &lookup,
        )
        .unwrap();
        assert_eq!(gateway.providers_for("+447700900123"), ["a"]);
        assert_eq!(gateway.providers_for("+1-5551234567"), ["b"]);
        assert_eq!(gateway.providers_for("00420123456789"), ["b"]);
        assert_eq!(gateway.providers_for("+421 123 456 789"), ["c", "a"]);
    }

    #[test]
    fn the_example_files_parse() {
        let lookup = |_: &str| Some("value".to_owned());
        for file in ["sms.example.toml", "sms.example.yaml", "sms.example.json"] {
            let path = format!("{}/config/{file}", env!("CARGO_MANIFEST_DIR"));
            let text = std::fs::read_to_string(&path).unwrap();
            let gateway = Gateway::parse_with(&text, file.rsplit('.').next().unwrap(), &lookup).unwrap_or_else(|error| panic!("{file}: {error}"));
            assert!(!gateway.provider_names().is_empty());
        }
    }
}
