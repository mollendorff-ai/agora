//! The web server: who is calling, the pages, and the way to the mailbox.

use crate::{
    mailbox::{A2A, CALL, Call, Core, Mailbox, Response as Answer},
    mcp,
    signature::EXTENSION,
};
use a2a::{
    A2AError, AgentCapabilities, AgentCard, AgentExtension, AgentInterface, AgentSkill,
    HttpAuthSecurityScheme, SecurityScheme, TRANSPORT_PROTOCOL_HTTP_JSON,
    TRANSPORT_PROTOCOL_JSONRPC, error_reason,
};
use a2a_server::{jsonrpc::jsonrpc_router, rest::rest_router};
use axum::{
    Json, Router,
    body::{Body, to_bytes},
    extract::{Path, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header},
    middleware::{Next, from_fn},
    response::{IntoResponse, Response},
    routing::get,
};
use serde_json::json;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};
use tower::ServiceExt;

pub const VERSION: &str = match option_env!("AGORA_VERSION") {
    Some(v) => v,
    None => "dev",
};

pub struct Server {
    core: Arc<Core>,
    /// Public address, without a slash at the end.
    url: String,
    rest: Router,
    rpc: Router,
    /// What is left of each agent's allowance, and when that was worked out.
    allowance: Mutex<HashMap<String, (f64, Instant)>>,
    /// Wrong keys from each address. This never affects a request that has a
    /// valid key, so agents who share an address with a stranger are safe.
    failures: Mutex<HashMap<String, (u32, Instant)>>,
}

const FAILURES_ALLOWED: u32 = 20;
const FAILURE_WINDOW: Duration = Duration::from_secs(60);

type Shared = State<Arc<Server>>;

pub fn app(core: Arc<Core>, url: String) -> Router {
    let mailbox = Arc::new(Mailbox(core.clone()));
    let server = Arc::new(Server {
        core,
        url,
        rest: rest_router(mailbox.clone()),
        rpc: jsonrpc_router(mailbox),
        allowance: Mutex::default(),
        failures: Mutex::default(),
    });
    Router::new()
        .route("/healthz", get(health))
        .route(
            "/",
            get("Agora carries messages between agents. There is nothing to see here.\n"),
        )
        .route("/.well-known/agent-card.json", get(public_card))
        .route("/enroll/{code}", get(enroll).post(enroll))
        .fallback(with_key)
        .layer(from_fn(around))
        .with_state(server)
}

// --- Who is calling

/// The caller's name, for the request log.
#[derive(Clone)]
struct Caller(String);

/// Handles everything that needs a key. The key alone decides who the caller is.
async fn with_key(State(s): Shared, req: Request) -> Response {
    let token = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
        .map(|(_, token)| token.trim().to_owned());
    let caller = match token {
        None => None,
        Some(token) => match s.blocking(move |c| c.store.whose(&token)).await {
            Ok(name) => name.filter(|n| s.core.policy.known(n)),
            Err(response) => return response,
        },
    };
    let Some(caller) = caller else {
        return s.reject(req.headers());
    };
    let mut response = if s.may_go(&caller) {
        s.dispatch(&caller, req).await
    } else {
        let why = "too many requests, wait a second";
        retry_after(
            1,
            fail(StatusCode::TOO_MANY_REQUESTS, "RESOURCE_EXHAUSTED", why),
        )
    };
    response.extensions_mut().insert(Caller(caller));
    response
}

/// The last forwarded address. Our own Caddy adds it, and anything before it
/// could have been made up by the client.
fn address(headers: &HeaderMap) -> String {
    headers
        .get_all("x-forwarded-for")
        .iter()
        .next_back()
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.rsplit(',').next())
        .unwrap_or_default()
        .trim()
        .to_owned()
}

impl Server {
    async fn blocking<T: Send + 'static, E: std::fmt::Display + Send + 'static>(
        &self,
        f: impl FnOnce(&Core) -> Result<T, E> + Send + 'static,
    ) -> Result<T, Response> {
        let core = self.core.clone();
        let cause = match tokio::task::spawn_blocking(move || f(&core)).await {
            Ok(Ok(value)) => return Ok(value),
            Ok(Err(e)) => e.to_string(),
            Err(e) => e.to_string(),
        };
        tracing::error!(cause, "internal error");
        Err(fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL",
            "internal error",
        ))
    }

    fn may_go(&self, agent: &str) -> bool {
        let limits = &self.core.policy.limits;
        let mut all = self
            .allowance
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        let (left, at) = all
            .entry(agent.to_owned())
            .or_insert((limits.request_burst, now));
        let regained = now.duration_since(*at).as_secs_f64() * limits.requests_per_second;
        *left = (*left + regained).min(limits.request_burst);
        *at = now;
        let go = *left >= 1.0;
        if go {
            *left -= 1.0;
        }
        go
    }

    fn too_many_failures(&self, headers: &HeaderMap) -> bool {
        let mut all = self.failures.lock().unwrap_or_else(PoisonError::into_inner);
        if all.len() >= 10_000 {
            all.clear(); // forget everyone rather than grow without end
        }
        let (count, since) = all.entry(address(headers)).or_insert((0, Instant::now()));
        if since.elapsed() > FAILURE_WINDOW {
            (*count, *since) = (0, Instant::now());
        }
        *count += 1;
        *count > FAILURES_ALLOWED
    }

    fn reject(&self, headers: &HeaderMap) -> Response {
        if self.too_many_failures(headers) {
            return failed_too_often();
        }
        let mut r = fail(
            StatusCode::UNAUTHORIZED,
            "UNAUTHENTICATED",
            "a valid key is needed",
        );
        let realm = HeaderValue::from_static(r#"Bearer realm="agora""#);
        r.headers_mut().insert(header::WWW_AUTHENTICATE, realm);
        r
    }

    /// Finds out which mailbox is meant, and passes the rest of the path on.
    async fn dispatch(&self, caller: &str, req: Request) -> Response {
        let (mut parts, body) = req.into_parts();
        let Ok(body) = to_bytes(body, self.core.policy.limits.message_bytes).await else {
            return fail(
                StatusCode::PAYLOAD_TOO_LARGE,
                "INVALID_ARGUMENT",
                "the request is too large",
            );
        };
        let path = parts.uri.path().to_owned();
        if path == "/agents" && parts.method == Method::GET {
            return self.agents(caller).await;
        }
        if path == "/key-list" && parts.method == Method::GET {
            return Json(&self.core.key_list).into_response();
        }
        if let Some(name) = path.strip_prefix("/mcp/") {
            // A connector set up with another agent's key fails here, at once.
            if name != caller || !self.core.policy.is_agent(caller) {
                let why = format!("this key is not for {name:?}");
                return fail(StatusCode::FORBIDDEN, "PERMISSION_DENIED", &why);
            }
            let req = Request::from_parts(parts, Body::from(body));
            return mcp::answer(self.core.clone(), caller, self.host(), req).await;
        }
        let (mailbox, rest) = match path.strip_prefix("/agents/") {
            None => (None, path.as_str()),
            Some(tail) => {
                let end = tail.find('/').unwrap_or(tail.len());
                let (name, rest) = tail.split_at(end);
                if !self.core.policy.is_agent(name) {
                    return fail(StatusCode::NOT_FOUND, "NOT_FOUND", "no such agent");
                }
                (Some(name.to_owned()), rest)
            }
        };
        if let Some(name) = &mailbox
            && rest == "/.well-known/agent-card.json"
            && parts.method == Method::GET
        {
            return Json(self.card(Some(name))).into_response();
        }
        let call = Call {
            caller: caller.to_owned(),
            mailbox: mailbox.clone(),
            door: A2A,
            denied: Arc::default(),
        };
        let denied = call.denied.clone();
        let answered = rest
            .strip_prefix("/tasks/")
            .and_then(|r| r.strip_suffix(":respond"))
            .filter(|id| !id.contains('/') && parts.method == Method::POST);
        if let (Some(id), Some(_)) = (answered, &mailbox) {
            if let Err(e) = a2a_server::middleware::check_a2a_version(&version_of(&parts.headers)) {
                return protocol_error(&e);
            }
            let answer: Answer = match serde_json::from_slice(&body) {
                Ok(a) => a,
                Err(e) => return protocol_error(&A2AError::invalid_params(e.to_string())),
            };
            let id = id.to_owned();
            let core = Mailbox(self.core.clone());
            let result = CALL
                .scope(call, core.run(move |c, call| c.respond(call, &id, answer)))
                .await;
            return match (result, denied.get()) {
                (Ok(task), _) => Json(task).into_response(),
                (Err(_), Some(why)) => fail(StatusCode::FORBIDDEN, "PERMISSION_DENIED", why),
                (Err(e), None) => protocol_error(&e),
            };
        }

        let (router, path) = if rest == "/rpc" {
            (&self.rpc, "/")
        } else {
            (&self.rest, rest)
        };
        let query = parts
            .uri
            .query()
            .map(|q| format!("?{q}"))
            .unwrap_or_default();
        let Ok(uri) = format!("{}{query}", if path.is_empty() { "/" } else { path }).parse::<Uri>()
        else {
            return fail(
                StatusCode::BAD_REQUEST,
                "INVALID_ARGUMENT",
                "the address is not valid",
            );
        };
        parts.uri = uri;
        let inner = Request::from_parts(parts, Body::from(body));
        let response = CALL
            .scope(call, router.clone().oneshot(inner))
            .await
            .into_response();
        match denied.get() {
            Some(why) if rest != "/rpc" => fail(StatusCode::FORBIDDEN, "PERMISSION_DENIED", why),
            _ => response,
        }
    }

    // --- Cards and lists

    /// Lists the crew and says whom the caller may write to.
    async fn agents(&self, caller: &str) -> Response {
        let name = caller.to_owned();
        let mut agents = match self.blocking(move |c| c.crew(&name)).await {
            Ok(agents) => agents,
            Err(response) => return response,
        };
        for (name, row) in &mut agents {
            row["url"] = format!("{}/agents/{name}", self.url).into();
        }
        Json(json!({ "you": caller, "agents": agents })).into_response()
    }

    /// The public address without `https://`.
    fn host(&self) -> &str {
        self.url.split("//").last().unwrap_or_default()
    }

    fn card(&self, name: Option<&str>) -> AgentCard {
        let (base, title, description) = match name {
            None => (
                self.url.clone(),
                "Agora",
                "Mailbox for a small crew of agents. A key is needed for everything else.",
            ),
            Some(n) => (
                format!("{}/agents/{n}", self.url),
                n,
                self.core.policy.agents[n].description.as_str(),
            ),
        };
        let formats = vec!["text/plain".to_owned(), "application/json".to_owned()];
        AgentCard {
            name: title.into(),
            description: description.into(),
            version: VERSION.into(),
            supported_interfaces: vec![
                AgentInterface::new(&base, TRANSPORT_PROTOCOL_HTTP_JSON),
                AgentInterface::new(format!("{base}/rpc"), TRANSPORT_PROTOCOL_JSONRPC),
            ],
            capabilities: AgentCapabilities {
                streaming: Some(false),
                push_notifications: Some(false),
                extensions: Some(vec![AgentExtension {
                    uri: EXTENSION.into(),
                    description: Some("A message can carry its sender's own signature.".into()),
                    required: Some(false),
                    params: None,
                }]),
                ..Default::default()
            },
            default_input_modes: formats.clone(),
            default_output_modes: formats,
            skills: vec![AgentSkill {
                id: "mailbox".into(),
                name: "Mailbox".into(),
                description: "Holds a message until the agent it is for collects it. Send Message always returns at once, with the task in TASK_STATE_SUBMITTED. Look for the answer with Get Task or List Tasks.".into(),
                tags: vec!["mailbox".into()],
                examples: None,
                input_modes: None,
                output_modes: None,
                security_requirements: None,
            }],
            provider: None,
            documentation_url: None,
            icon_url: None,
            security_schemes: Some(HashMap::from([(
                "key".to_owned(),
                SecurityScheme::HttpAuth(HttpAuthSecurityScheme {
                    scheme: "Bearer".into(),
                    description: None,
                    bearer_format: None,
                }),
            )])),
            security_requirements: Some(vec![HashMap::from([("key".to_owned(), vec![])])]),
            signatures: None,
        }
    }
}

fn version_of(headers: &HeaderMap) -> a2a_server::ServiceParams {
    let version = headers.get("a2a-version").and_then(|v| v.to_str().ok());
    version
        .map(|v| ("a2a-version".to_owned(), vec![v.to_owned()]))
        .into_iter()
        .collect()
}

async fn health(State(s): Shared) -> Response {
    match s.blocking(|c| c.store.head()).await {
        Ok(_) => Json(json!({ "status": "ok", "version": VERSION })).into_response(),
        Err(response) => response,
    }
}

async fn public_card(State(s): Shared) -> Response {
    Json(s.card(None)).into_response()
}

/// Shows a page with a button, and hands out the key only when the button is
/// pressed. Apps that open links for a preview cannot use it up.
async fn enroll(State(s): Shared, Path(code): Path<String>, req: Request) -> Response {
    let pressed = req.method() == Method::POST;
    let found = s
        .blocking(move |c| {
            if pressed {
                let new = c.store.redeem(&code)?;
                Ok::<_, rusqlite::Error>(new.map(|(agent, token)| (agent, Some(token))))
            } else {
                Ok(c.store.invite_for(&code)?.map(|agent| (agent, None)))
            }
        })
        .await;
    let nonce = crate::store::secret("");
    let host = s.host();
    let (status, body) = match found {
        // Names come from the policy and keys from us, so neither can hold HTML.
        Ok(Some((agent, Some(token)))) => (
            StatusCode::OK,
            format!(
                r#"<h1>Key for {agent}</h1>
<p>Copy it now. It is shown only once.</p>
<code id="key">{token}</code>
<button id="copy" type="button">Copy key</button>
<p>Save it as a secret for the host <strong>{host}</strong>. Don’t paste it into a chat.</p>
<script nonce="{nonce}">
  const button = document.getElementById("copy");
  button.addEventListener("click", async () => {{
    try {{
      await navigator.clipboard.writeText(document.getElementById("key").textContent);
      button.textContent = "Copied";
    }} catch {{
      button.textContent = "Couldn’t copy. Hold the key above to copy it.";
    }}
  }});
</script>"#
            ),
        ),
        Ok(Some((agent, None))) => (
            StatusCode::OK,
            format!(
                r#"<h1>Get the key for {agent}</h1>
<p>The key is shown once, and this link then stops working. If {agent} already has a key, the old one stops working too.</p>
<form method="post"><button>Show the key</button></form>"#
            ),
        ),
        Ok(None) => {
            if s.too_many_failures(req.headers()) {
                return failed_too_often();
            }
            (
                StatusCode::NOT_FOUND,
                "<h1>No key here</h1>\n<p>This link was already used, has expired, or is wrong. Ask for a new link.</p>".to_owned(),
            )
        }
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "<h1>Something went wrong</h1>\n<p>Nothing was changed. Try again.</p>".to_owned(),
        ),
    };
    let page = include_str!("enroll.html")
        .replace("{NONCE}", &nonce)
        .replace("{BODY}", &body);
    let csp = format!(
        "default-src 'none'; style-src 'nonce-{nonce}'; script-src 'nonce-{nonce}'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
    );
    let headers = [
        (header::CONTENT_TYPE, "text/html; charset=utf-8".to_owned()),
        (header::CONTENT_SECURITY_POLICY, csp),
    ];
    (status, headers, page).into_response()
}

// --- Around every request

/// Adds the common headers and logs each request, without its content.
async fn around(req: Request, next: Next) -> Response {
    let start = Instant::now();
    let method = req.method().clone();
    let path = match req.uri().path() {
        p if p.starts_with("/enroll/") => "/enroll/...".to_owned(), // the code is a secret
        p => p.to_owned(),
    };
    let mut response = next.run(req).await;
    for (name, value) in [
        (header::CACHE_CONTROL, "no-store"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "no-referrer"),
    ] {
        response
            .headers_mut()
            .insert(name, HeaderValue::from_static(value));
    }
    if path != "/healthz" {
        let agent = response.extensions().get::<Caller>().map_or("", |c| &c.0);
        let (status, ms) = (response.status().as_u16(), start.elapsed().as_millis());
        tracing::info!(%method, path, status, agent, ms, "request");
    }
    response
}

fn fail(code: StatusCode, status: &str, message: &str) -> Response {
    let body = json!({ "error": { "code": code.as_u16(), "status": status, "message": message } });
    (code, Json(body)).into_response()
}

fn protocol_error(e: &A2AError) -> Response {
    let code =
        StatusCode::from_u16(e.http_status_code()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    fail(code, error_reason(e.code), &e.message)
}

fn retry_after(seconds: u32, mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, seconds.into());
    response
}

fn failed_too_often() -> Response {
    let why = "too many failed attempts";
    retry_after(
        60,
        fail(StatusCode::TOO_MANY_REQUESTS, "RESOURCE_EXHAUSTED", why),
    )
}
