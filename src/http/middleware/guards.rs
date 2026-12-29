//! Route middleware that states which kinds of credential an endpoint accepts.
//!
//! ```ignore
//! use account_manager::{Guard, guard};
//!
//! route.middleware(guard(Guard::session().or_api_key().roles(["editor", "admin"]))).group(|route| {
//!     route.get("/reports", reports::index);
//! });
//! route.post("/hooks/sync", hooks::sync).middleware(guard(Guard::oauth2().scope("sync:write").ip(["10.0.0.0/8"])));
//! route.get("/metrics", metrics::show).middleware(guard(Guard::api_key().trusted_ip(["127.0.0.1"])));
//! ```
//!
//! Rules: the credential kinds are alternatives; `ip` restricts every caller; `trusted_ip` lets
//! callers from those ranges in without a credential; `roles` applies to users (a superadmin
//! passes); `scope` applies to service tokens and OAuth clients; `perm` applies to everyone.
//! Guards only narrow access, so put a public exception outside the guarded group.

use std::net::IpAddr;

use laravel::http::{Next, Request, Response, middleware};
use laravel::prelude::StatusCode;

use crate::authz::{AuthMethod, Principal, principal};
use crate::error::{fail, forbidden, unauthenticated};
use crate::tokens::{cidr_contains, parse_cidr, scope_matches};

#[derive(Debug, Clone, Default)]
pub struct Guard {
    public: bool,
    methods: Vec<AuthMethod>,
    ip: Vec<(IpAddr, u8)>,
    trusted_ip: Vec<(IpAddr, u8)>,
    roles: Vec<String>,
    perm: Option<String>,
    scope: Option<String>,
}

fn cidrs<I, S>(ranges: I) -> Vec<(IpAddr, u8)>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    ranges
        .into_iter()
        .map(|range| parse_cidr(range.as_ref()).unwrap_or_else(|| panic!("`{}` is not an IP address or CIDR range", range.as_ref())))
        .collect()
}

impl Guard {
    /// Anyone may call the endpoint. Combine it only with `ip`.
    pub fn public() -> Self {
        Guard { public: true, ..Guard::default() }
    }

    /// A signed-in browser session.
    pub fn session() -> Self {
        Guard::default().or_session()
    }

    /// A static API token (personal or service).
    pub fn api_key() -> Self {
        Guard::default().or_api_key()
    }

    /// An OAuth 2 client-credentials access token.
    pub fn oauth2() -> Self {
        Guard::default().or_oauth2()
    }

    /// Any credential this package issues.
    pub fn any() -> Self {
        Guard::session().or_api_key().or_oauth2()
    }

    pub fn or_session(mut self) -> Self {
        self.methods.push(AuthMethod::Session);
        self
    }

    pub fn or_api_key(mut self) -> Self {
        self.methods.push(AuthMethod::ApiKey);
        self
    }

    pub fn or_oauth2(mut self) -> Self {
        self.methods.push(AuthMethod::OAuth2);
        self
    }

    /// Every caller must come from one of these ranges. Panics on a malformed range, at startup.
    pub fn ip<I: IntoIterator<Item = S>, S: AsRef<str>>(mut self, ranges: I) -> Self {
        self.ip.extend(cidrs(ranges));
        self
    }

    /// Callers from these ranges need no credential, and skip the role, scope and permission checks.
    pub fn trusted_ip<I: IntoIterator<Item = S>, S: AsRef<str>>(mut self, ranges: I) -> Self {
        self.trusted_ip.extend(cidrs(ranges));
        self
    }

    /// A user must hold one of these roles.
    pub fn roles<I: IntoIterator<Item = S>, S: Into<String>>(mut self, roles: I) -> Self {
        self.roles.extend(roles.into_iter().map(Into::into));
        self
    }

    /// The caller must hold this permission (a service: a scope that covers it).
    pub fn perm(mut self, key: impl Into<String>) -> Self {
        self.perm = Some(key.into());
        self
    }

    /// A service token or OAuth client must hold this scope.
    pub fn scope(mut self, scope: impl Into<String>) -> Self {
        self.scope = Some(scope.into());
        self
    }

    /// Checks the request. `Ok(None)` means it is allowed without a principal (a public
    /// endpoint, or a trusted address).
    pub async fn check(&self, request: &Request) -> laravel::Result<Option<Principal>> {
        let ip = request.ip();
        let within = |ranges: &[(IpAddr, u8)]| ranges.iter().any(|(net, bits)| cidr_contains(*net, *bits, ip));
        if !self.ip.is_empty() && !within(&self.ip) {
            return Err(fail(StatusCode::FORBIDDEN, "ip_not_allowed", "This endpoint can't be used from your address."));
        }
        if self.public {
            return Ok(None);
        }
        if within(&self.trusted_ip) {
            return Ok(None);
        }
        let principal = principal(request).await?.ok_or_else(unauthenticated)?;
        if !self.methods.contains(&principal.method()) {
            return Err(fail(StatusCode::FORBIDDEN, "auth_method_not_allowed", "This endpoint doesn't accept that kind of credential."));
        }
        match &principal {
            Principal::User(user) => {
                if !self.roles.is_empty() && !user.is_superadmin && !self.roles.iter().any(|role| user.has_role(role)) {
                    return Err(forbidden("Your account doesn't have a role this endpoint needs."));
                }
            }
            Principal::Service(service) => {
                if let Some(scope) = &self.scope
                    && !service.scopes.iter().any(|held| scope_matches(held, scope))
                {
                    return Err(fail(StatusCode::FORBIDDEN, "insufficient_scope", format!("The credential lacks the scope `{scope}`.")));
                }
            }
        }
        if let Some(perm) = &self.perm {
            principal.ensure(perm)?;
        }
        Ok(Some(principal))
    }
}

/// The middleware: `route.middleware(guard(Guard::session()))`.
#[middleware]
pub async fn guard(request: Request, next: Next, spec: Guard) -> laravel::Result<Response> {
    spec.check(&request).await?;
    Ok(next.run(request).await)
}
