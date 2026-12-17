//! End-to-end tests of the HTTP API against an in-process fake gateway.

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering::SeqCst},
    },
    time::Duration,
};

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode},
};
use http_body_util::BodyExt;
use openshell_webui::{
    about::Updates,
    audit::AuditLog,
    error::{status_with_error_info, status_with_reason},
    gateway::{Gateways, Registry},
    http::router,
    local::{
        gateway_log::LogSource,
        host_dirs::{HostDirs, OUTSIDE_ROOTS},
    },
    models::{Limits, ModelDiscovery},
    proto::{POOL, SERVICES},
    proto::{
        api::{
            open_shell_server::{OpenShell, OpenShellServer},
            sandbox_updates_server::{SandboxUpdates, SandboxUpdatesServer},
            service_discovery_server::{ServiceDiscovery, ServiceDiscoveryServer},
            *,
        },
        openshell::{
            datamodel::v1::{ObjectMeta, Provider, WorkspaceSelector, workspace_selector},
            sandbox::v1::{NetworkAccessPreset, NetworkEndpoint},
        },
    },
    reflect, rpcs,
    state::{self, AppState, Inner},
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::sync::Notify;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::{Response, Status};
use tower::ServiceExt;

const HOST: &str = "127.0.0.1:8787";
const CSRF: &str = "test-csrf-token";
/// A fake value the fake gateway echoes in errors; it must never reach the browser or the audit log.
const SENTINEL: &str = "SENTINEL-not-a-real-secret-7";

/// A gateway that implements just enough methods for the tests and records
/// the write requests it receives.
#[derive(Default, Clone)]
struct FakeGateway {
    deletes: Arc<Mutex<Vec<DeleteSandboxRequest>>>,
    profile_deletes: Arc<Mutex<Vec<DeleteProviderProfileRequest>>>,
    creates: Arc<Mutex<Vec<CreateSandboxRequest>>>,
    template_creates: Arc<Mutex<Vec<CreateSandboxTemplateRequest>>>,
    /// Files written through the fake `cat > "$1"`, by path, plus the size of
    /// every stdin chunk received.
    files: Arc<Mutex<std::collections::HashMap<String, Vec<u8>>>>,
    stdin_chunks: Arc<Mutex<Vec<usize>>>,
    suspends: Arc<Mutex<Vec<SuspendSandboxRequest>>>,
    resumes: Arc<Mutex<Vec<ResumeSandboxRequest>>>,
    updates: Arc<Mutex<Vec<UpdateSandboxRequest>>>,
    /// Providers by (workspace, name) and profiles by (profile workspace or
    /// "", id), for the model lookup.
    providers: Arc<Mutex<HashMap<(String, String), Provider>>>,
    profiles: Arc<Mutex<HashMap<(String, String), ProviderProfile>>>,
    /// `GetProvider` requests received.
    provider_calls: Arc<AtomicUsize>,
    /// When set, `GetProvider` waits for it.
    provider_gate: Option<Arc<Notify>>,
    /// `ListSecrets` requests received.
    secret_lists: Arc<Mutex<Vec<ListSecretsRequest>>>,
    secret_creates: Arc<Mutex<Vec<CreateSecretRequest>>>,
    secret_updates: Arc<Mutex<Vec<UpdateSecretRequest>>>,
    secret_deletes: Arc<Mutex<Vec<DeleteSecretRequest>>>,
    refresh_configs: Arc<Mutex<Vec<ConfigureProviderRefreshRequest>>>,
    /// The `workspace_scope` of every `ServiceDiscovery` request.
    route_scopes: Arc<Mutex<Vec<Option<WorkspaceSelector>>>>,
}

fn secret(name: &str) -> Secret {
    Secret { metadata: Some(ObjectMeta { name: name.into(), ..Default::default() }), ..Default::default() }
}

fn is_workspace(scope: &Option<openshell_webui::proto::openshell::datamodel::v1::WorkspaceSelector>, ws: &str) -> bool {
    matches!(scope.as_ref().and_then(|w| w.selection.as_ref()), Some(workspace_selector::Selection::Workspace(w)) if w == ws)
}

/// The named workspace of a request's scope, or "" without one.
fn scope_name(scope: Option<WorkspaceSelector>) -> String {
    match scope.and_then(|w| w.selection) {
        Some(workspace_selector::Selection::Workspace(ws)) => ws,
        _ => String::new(),
    }
}

/// A fake value the fake `UpdateSandbox` echoes in an error message.
const UPDATE_SENTINEL: &str = "SENTINEL-fake-secret-42";

type EventStream = std::pin::Pin<Box<dyn futures::Stream<Item = Result<ExecSandboxEvent, Status>> + Send>>;

fn stdout(data: &[u8]) -> ExecSandboxEvent {
    ExecSandboxEvent { payload: Some(exec_sandbox_event::Payload::Stdout(ExecSandboxStdout { data: data.to_vec() })) }
}

fn stderr(data: &str) -> ExecSandboxEvent {
    ExecSandboxEvent {
        payload: Some(exec_sandbox_event::Payload::Stderr(ExecSandboxStderr { data: data.as_bytes().to_vec() })),
    }
}

fn exit(code: i32) -> ExecSandboxEvent {
    ExecSandboxEvent { payload: Some(exec_sandbox_event::Payload::Exit(ExecSandboxExit { exit_code: code })) }
}

fn sandbox(name: &str) -> Sandbox {
    Sandbox { metadata: Some(ObjectMeta { name: name.into(), ..Default::default() }), ..Default::default() }
}

#[tonic::async_trait]
impl OpenShell for FakeGateway {
    async fn health(&self, _: tonic::Request<HealthRequest>) -> Result<Response<HealthResponse>, Status> {
        Ok(Response::new(HealthResponse { status: ServiceStatus::Healthy.into(), version: "test".into() }))
    }

    async fn list_sandboxes(
        &self,
        req: tonic::Request<ListSandboxesRequest>,
    ) -> Result<Response<ListSandboxesResponse>, Status> {
        let page = match req.into_inner().page_token.as_str() {
            "" => ListSandboxesResponse { sandboxes: vec![sandbox("one")], next_page_token: "p2".into() },
            "p2" => ListSandboxesResponse { sandboxes: vec![sandbox("two")], next_page_token: String::new() },
            other => return Err(Status::invalid_argument(format!("bad token {other}"))),
        };
        Ok(Response::new(page))
    }

    /// Two pages (`db`, then `api`); `legacy` is a gateway without secrets.
    async fn list_secrets(
        &self,
        req: tonic::Request<ListSecretsRequest>,
    ) -> Result<Response<ListSecretsResponse>, Status> {
        let req = req.into_inner();
        self.secret_lists.lock().unwrap().push(req.clone());
        if is_workspace(&req.workspace_scope, "legacy") {
            return Err(Status::unimplemented("secrets"));
        }
        let page = match req.page_token.as_str() {
            "" => ListSecretsResponse { secrets: vec![secret("db")], next_page_token: "p2".into() },
            "p2" => ListSecretsResponse { secrets: vec![secret("api")], next_page_token: String::new() },
            other => return Err(Status::invalid_argument(format!("bad token {other}"))),
        };
        Ok(Response::new(page))
    }

    async fn get_secret(&self, req: tonic::Request<GetSecretRequest>) -> Result<Response<SecretResponse>, Status> {
        let req = req.into_inner();
        let mut s = secret(&req.name);
        s.metadata.as_mut().unwrap().resource_version = 4;
        s.refresh_use = Some(SecretRefreshUse { allowed_endpoints: vec!["https://auth.example.test/token".into()] });
        Ok(Response::new(SecretResponse { secret: Some(s) }))
    }

    async fn get_provider(
        &self,
        req: tonic::Request<GetProviderRequest>,
    ) -> Result<Response<ProviderResponse>, Status> {
        self.provider_calls.fetch_add(1, SeqCst);
        if let Some(gate) = &self.provider_gate {
            gate.notified().await;
        }
        let req = req.into_inner();
        let key = (scope_name(req.workspace_scope), req.name.clone());
        if let Some(provider) = self.providers.lock().unwrap().get(&key).cloned() {
            return Ok(Response::new(ProviderResponse { provider: Some(provider), ..Default::default() }));
        }
        match req.name.as_str() {
            "leaky" => Err(Status::internal("token sk-not-a-real-key")),
            "p" => {
                let provider = Provider {
                    r#type: "anthropic".into(),
                    credentials: [("API_KEY".to_owned(), "sk-not-a-real-key".to_owned())].into(),
                    ..Default::default()
                };
                Ok(Response::new(ProviderResponse { provider: Some(provider), ..Default::default() }))
            }
            name => Err(Status::not_found(format!("no provider {name:?} in workspace {:?}", key.0))),
        }
    }

    async fn get_provider_profile(
        &self,
        req: tonic::Request<GetProviderProfileRequest>,
    ) -> Result<Response<ProviderProfileResponse>, Status> {
        let req = req.into_inner();
        if req.id == "old-gw" {
            return Err(Status::unimplemented("GetProviderProfile"));
        }
        let key = (scope_name(req.workspace_scope), req.id.clone());
        match self.profiles.lock().unwrap().get(&key).cloned() {
            Some(profile) => Ok(Response::new(ProviderProfileResponse { profile: Some(profile) })),
            None => Err(Status::not_found(format!("no profile {:?}", req.id))),
        }
    }

    /// Emulates the few shell scripts the file browser runs.
    async fn exec_sandbox_interactive(
        &self,
        req: tonic::Request<tonic::Streaming<ExecSandboxInput>>,
    ) -> Result<Response<EventStream>, Status> {
        use futures::StreamExt;
        let mut input = req.into_inner();
        let Some(Ok(ExecSandboxInput { payload: Some(exec_sandbox_input::Payload::Start(start)) })) =
            input.next().await
        else {
            return Err(Status::invalid_argument("expected start"));
        };
        let mut stdin = Vec::new();
        while let Some(Ok(msg)) = input.next().await {
            if let Some(exec_sandbox_input::Payload::Stdin(chunk)) = msg.payload {
                self.stdin_chunks.lock().unwrap().push(chunk.len());
                stdin.extend(chunk);
            }
        }
        let (script, path) = (start.command[2].as_str(), start.command[4].clone());
        let mut files = self.files.lock().unwrap();
        let events = if script.starts_with("cat >") {
            files.insert(path, stdin);
            vec![exit(0)]
        } else if script.starts_with("test -f") {
            match files.get(&path) {
                Some(data) => vec![stdout(data), exit(0)],
                None => vec![stderr(&format!("not a regular file: {path}")), exit(1)],
            }
        } else if script.contains("find \"$1\" -mindepth 1") {
            vec![
                stdout(b"f\t3\t1700000000.0\t644\tsandbox\t\tb.txt\0d\t4096\t1700000000.0\t755\tsandbox\t\ta\0"),
                exit(0),
            ]
        } else {
            vec![stderr("unsupported"), exit(2)]
        };
        Ok(Response::new(Box::pin(futures::stream::iter(events.into_iter().map(Ok)))))
    }

    async fn delete_sandbox(
        &self,
        req: tonic::Request<DeleteSandboxRequest>,
    ) -> Result<Response<DeleteSandboxResponse>, Status> {
        let req = req.into_inner();
        match req.name.as_str() {
            "forbidden" => return Err(Status::permission_denied("not yours")),
            "conflicted" => {
                return Err(status_with_reason(
                    tonic::Code::Aborted,
                    "concurrent modification",
                    "RESOURCE_VERSION_CONFLICT",
                    "openshell.nvidia.com",
                ));
            }
            "sentinel" => {
                return Err(status_with_error_info(
                    tonic::Code::Aborted,
                    "concurrent modification",
                    SENTINEL,
                    "openshell.nvidia.com",
                    &[("hint", SENTINEL)],
                ));
            }
            _ => {}
        }
        self.deletes.lock().unwrap().push(req);
        Ok(Response::new(DeleteSandboxResponse::default()))
    }

    async fn create_sandbox(
        &self,
        req: tonic::Request<CreateSandboxRequest>,
    ) -> Result<Response<SandboxResponse>, Status> {
        self.creates.lock().unwrap().push(req.into_inner());
        Ok(Response::new(SandboxResponse::default()))
    }

    async fn create_sandbox_template(
        &self,
        req: tonic::Request<CreateSandboxTemplateRequest>,
    ) -> Result<Response<SandboxTemplateResponse>, Status> {
        self.template_creates.lock().unwrap().push(req.into_inner());
        Ok(Response::new(SandboxTemplateResponse::default()))
    }

    /// Provider `p` fails with a message, an unknown reason and metadata that
    /// all echo a value, as a gateway error about refresh material could;
    /// `echo` fails with the material in the message; others succeed.
    async fn configure_provider_refresh(
        &self,
        req: tonic::Request<ConfigureProviderRefreshRequest>,
    ) -> Result<Response<ConfigureProviderRefreshResponse>, Status> {
        let req = req.into_inner();
        match req.provider.as_str() {
            "p" => {
                return Err(status_with_error_info(
                    tonic::Code::InvalidArgument,
                    &format!("bad material {SENTINEL}"),
                    SENTINEL,
                    "openshell.nvidia.com",
                    &[("hint", SENTINEL)],
                ));
            }
            "echo" => return Err(Status::invalid_argument(format!("bad material {:?}", req.material))),
            _ => {}
        }
        self.refresh_configs.lock().unwrap().push(req);
        Ok(Response::new(ConfigureProviderRefreshResponse::default()))
    }

    async fn create_secret(
        &self,
        req: tonic::Request<CreateSecretRequest>,
    ) -> Result<Response<SecretResponse>, Status> {
        let req = req.into_inner();
        if req.name == "echo" {
            return Err(Status::invalid_argument(format!("bad value {}", req.value)));
        }
        let res = SecretResponse { secret: Some(secret(&req.name)) };
        self.secret_creates.lock().unwrap().push(req);
        Ok(Response::new(res))
    }

    async fn update_secret(
        &self,
        req: tonic::Request<UpdateSecretRequest>,
    ) -> Result<Response<SecretResponse>, Status> {
        let req = req.into_inner();
        match req.name.as_str() {
            "echo" => return Err(Status::invalid_argument(format!("bad value {}", req.value.unwrap_or_default()))),
            "stale" => return Err(Status::failed_precondition("secret resource version is 5, not 4")),
            _ => {}
        }
        let res = SecretResponse { secret: Some(secret(&req.name)) };
        self.secret_updates.lock().unwrap().push(req);
        Ok(Response::new(res))
    }

    async fn delete_secret(
        &self,
        req: tonic::Request<DeleteSecretRequest>,
    ) -> Result<Response<DeleteSecretResponse>, Status> {
        let req = req.into_inner();
        match req.name.as_str() {
            "in-use" => {
                return Err(Status::failed_precondition(
                    "secret 'in-use' is referenced by provider refresh configuration: gh/TOKEN",
                ));
            }
            "forbidden" => return Err(Status::permission_denied("not yours")),
            _ => {}
        }
        self.secret_deletes.lock().unwrap().push(req);
        Ok(Response::new(DeleteSecretResponse::default()))
    }

    async fn suspend_sandbox(
        &self,
        req: tonic::Request<SuspendSandboxRequest>,
    ) -> Result<Response<SandboxResponse>, Status> {
        let req = req.into_inner();
        if req.name == "no-retain" {
            return Err(Status::failed_precondition("compute driver does not support sandbox suspend"));
        }
        let name = req.name.clone();
        self.suspends.lock().unwrap().push(req);
        Ok(Response::new(SandboxResponse { sandbox: Some(sandbox(&name)), ..Default::default() }))
    }

    async fn resume_sandbox(
        &self,
        req: tonic::Request<ResumeSandboxRequest>,
    ) -> Result<Response<SandboxResponse>, Status> {
        let req = req.into_inner();
        let name = req.name.clone();
        self.resumes.lock().unwrap().push(req);
        Ok(Response::new(SandboxResponse { sandbox: Some(sandbox(&name)), ..Default::default() }))
    }

    async fn delete_provider_profile(
        &self,
        req: tonic::Request<DeleteProviderProfileRequest>,
    ) -> Result<Response<DeleteProviderProfileResponse>, Status> {
        self.profile_deletes.lock().unwrap().push(req.into_inner());
        Ok(Response::new(DeleteProviderProfileResponse::default()))
    }
}

/// The only fake of the `SandboxUpdates` service, by request name: `sb` is at
/// resource version 7 and records accepted updates; `leaky` fails with a
/// message that echoes a value; `uncertain` is admitted but unresolved. Other
/// names echo the sandbox.
#[tonic::async_trait]
impl SandboxUpdates for FakeGateway {
    async fn update_sandbox(
        &self,
        req: tonic::Request<UpdateSandboxRequest>,
    ) -> Result<Response<SandboxResponse>, Status> {
        let req = req.into_inner();
        match req.name.as_str() {
            "sb" if req.expected_resource_version != 7 => {
                return Err(status_with_reason(
                    tonic::Code::Aborted,
                    "sandbox concurrent modification (current resource_version: 9)",
                    "RESOURCE_VERSION_CONFLICT",
                    "openshell.nvidia.com",
                ));
            }
            "sb" => {
                self.updates.lock().unwrap().push(req.clone());
            }
            "leaky" => return Err(Status::invalid_argument(format!("bad value {UPDATE_SENTINEL}"))),
            "uncertain" => {
                return Err(status_with_reason(
                    tonic::Code::FailedPrecondition,
                    "admitted",
                    "REQUEST_OUTCOME_UNCERTAIN",
                    "openshell.nvidia.com",
                ));
            }
            _ => {}
        }
        Ok(Response::new(SandboxResponse { sandbox: Some(sandbox(&req.name)), ..Default::default() }))
    }
}

type RouteStream = std::pin::Pin<Box<dyn futures::Stream<Item = Result<WatchServiceRoutesResponse, Status>> + Send>>;

/// A route as the fake gateway reports it; an empty `name` is the unnamed service.
fn route(workspace: &str, name: &str) -> DiscoveredServiceRoute {
    let host = if name.is_empty() { "sb" } else { name };
    DiscoveredServiceRoute {
        workspace: workspace.into(),
        sandbox: "sb".into(),
        name: name.into(),
        hostname: format!("{host}.apps.test"),
        endpoint: Some(ServiceRouteEndpoint { host: "10.0.0.5".into(), port: 8443 }),
        installation_version: "i1".into(),
        declaration_revision: 3,
        expires_at: Some(prost_types::Timestamp { seconds: 4_102_444_800, nanos: 0 }),
    }
}

fn route_snapshot(revision: &str, routes: Vec<DiscoveredServiceRoute>) -> ServiceRouteSnapshot {
    ServiceRouteSnapshot { routes, revision: revision.into() }
}

impl FakeGateway {
    /// Records the request's scope and returns its workspace name (`default`
    /// for all workspaces), or the fixture's error for that workspace.
    fn route_scope(&self, scope: Option<WorkspaceSelector>) -> Result<String, Status> {
        let ws = match scope.as_ref().and_then(|s| s.selection.as_ref()) {
            Some(workspace_selector::Selection::Workspace(name)) => name.clone(),
            _ => "default".into(),
        };
        self.route_scopes.lock().unwrap().push(scope);
        match ws.as_str() {
            "legacy" => Err(Status::unimplemented("")),
            "denied" => Err(Status::permission_denied("detail-not-for-browser-1")),
            "disabled" => {
                Err(Status::failed_precondition("service discovery requires the supervisor app listener to be enabled"))
            }
            "conflicted" => Err(status_with_reason(
                tonic::Code::Aborted,
                "detail-not-for-browser-2",
                "RESOURCE_VERSION_CONFLICT",
                "openshell.nvidia.com",
            )),
            _ => Ok(ws),
        }
    }
}

/// The only fake of the `ServiceDiscovery` service, with fixtures by workspace.
#[tonic::async_trait]
impl ServiceDiscovery for FakeGateway {
    async fn get_service_route_snapshot(
        &self,
        req: tonic::Request<GetServiceRouteSnapshotRequest>,
    ) -> Result<Response<GetServiceRouteSnapshotResponse>, Status> {
        let ws = self.route_scope(req.into_inner().workspace_scope)?;
        let snapshot = route_snapshot("r1", vec![route(&ws, "web"), route(&ws, "")]);
        Ok(Response::new(GetServiceRouteSnapshotResponse { snapshot: Some(snapshot) }))
    }

    async fn watch_service_routes(
        &self,
        req: tonic::Request<WatchServiceRoutesRequest>,
    ) -> Result<Response<RouteStream>, Status> {
        let ws = self.route_scope(req.into_inner().workspace_scope)?;
        let event = |s: ServiceRouteSnapshot| Ok(WatchServiceRoutesResponse { snapshot: Some(s) });
        let r1 = event(route_snapshot("r1", vec![route(&ws, "web"), route(&ws, "")]));
        let events = if ws == "broken" {
            vec![r1, Err(Status::unavailable("detail-not-for-browser-3"))]
        } else {
            vec![r1, event(route_snapshot("r2", vec![route(&ws, "web")]))]
        };
        Ok(Response::new(Box::pin(futures::stream::iter(events))))
    }
}

struct Harness {
    app: Router,
    fake: FakeGateway,
    audit: AuditLog,
    root: std::path::PathBuf,
    dir: Arc<TempDir>,
    _dir: Arc<TempDir>,
}

async fn harness(read_only: bool) -> Harness {
    harness_with(read_only, Updates::new(None)).await
}

async fn harness_with(read_only: bool, updates: Updates) -> Harness {
    harness_full(read_only, updates, FakeGateway::default(), ModelDiscovery::new(vec![])).await
}

/// A gateway from before `SandboxUpdates`: only the `OpenShell` service.
async fn harness_without_sandbox_updates() -> Harness {
    harness_on(false, Updates::new(None), FakeGateway::default(), ModelDiscovery::new(vec![]), false).await
}

async fn harness_full(read_only: bool, updates: Updates, fake: FakeGateway, models: ModelDiscovery) -> Harness {
    harness_on(read_only, updates, fake, models, true).await
}

async fn harness_on(
    read_only: bool,
    updates: Updates,
    fake: FakeGateway,
    models: ModelDiscovery,
    with_sandbox_updates: bool,
) -> Harness {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = OpenShellServer::new(fake.clone());
    let updates_server = with_sandbox_updates.then(|| SandboxUpdatesServer::new(fake.clone()));
    let discovery_server = ServiceDiscoveryServer::new(fake.clone());
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(server)
            .add_optional_service(updates_server)
            .add_service(discovery_server)
            .serve_with_incoming(TcpListenerStream::new(listener))
            .await
            .unwrap();
    });

    let dir = tempfile::tempdir().unwrap();
    let gw_dir = dir.path().join("gateways/fake");
    std::fs::create_dir_all(&gw_dir).unwrap();
    std::fs::write(gw_dir.join("metadata.json"), json!({ "gateway_endpoint": format!("http://{addr}") }).to_string())
        .unwrap();

    let root = dir.path().join("roots/WS");
    std::fs::create_dir_all(root.join("a")).unwrap();
    std::fs::create_dir_all(root.join("b")).unwrap();
    std::fs::create_dir_all(dir.path().join("outside")).unwrap();
    let root = std::fs::canonicalize(root).unwrap();

    let audit = AuditLog::new(dir.path().join("audit.jsonl"));
    let app = router(AppState::new(Inner {
        gateways: Gateways::new(Registry::new(dir.path()), Duration::from_secs(5)),
        audit: audit.clone(),
        docker: None,
        gateway_logs: LogSource::Files(dir.path().join("logs")),
        read_only,
        csrf_token: CSRF.into(),
        allowed_hosts: state::allowed_hosts(HOST.parse::<SocketAddr>().unwrap(), &[]),
        write_timeout: Duration::from_secs(5),
        updates,
        host_dirs: HostDirs::new(std::slice::from_ref(&root)).unwrap(),
        models,
    }));
    let dir = Arc::new(dir);
    Harness { app, fake, audit, root, _dir: dir.clone(), dir }
}

async fn send(app: &Router, req: Request<Body>) -> (StatusCode, Value) {
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

fn get(path: &str) -> Request<Body> {
    Request::get(path).header("host", HOST).body(Body::empty()).unwrap()
}

fn post(path: &str, body: Value) -> Request<Body> {
    Request::post(path)
        .header("host", HOST)
        .header("origin", format!("http://{HOST}"))
        .header("x-csrf-token", CSRF)
        .body(Body::from(body.to_string()))
        .unwrap()
}

#[tokio::test]
async fn reads_pass_through_and_lists_are_paginated() {
    let h = harness(false).await;
    let (status, body) = send(&h.app, get("/api/gw/fake/health")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!({"status": "SERVICE_STATUS_HEALTHY", "version": "test"}));

    let (status, body) = send(&h.app, get("/api/gw/fake/sandboxes")).await;
    assert_eq!(status, StatusCode::OK);
    let names: Vec<_> = body["sandboxes"].as_array().unwrap().iter().map(|s| s["metadata"]["name"].clone()).collect();
    assert_eq!(names, [json!("one"), json!("two")]);
    assert!(body.get("next_page_token").is_none());

    let (status, body) = send(&h.app, get("/api/gateways")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body[0]["name"], "fake");
    assert_eq!(body[0]["auth_mode"], "plaintext");
}

#[tokio::test]
async fn secrets_are_redacted() {
    let h = harness(false).await;
    let (status, body) = send(&h.app, post("/api/gw/fake/call/GetProvider", json!({"name": "p"}))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["provider"]["credentials"]["API_KEY"], "[redacted]");
    assert_eq!(body["provider"]["type"], "anthropic");
}

#[tokio::test]
async fn writes_fill_workspace_drop_request_id_and_are_audited() {
    let h = harness(false).await;
    let body = json!({"name": "sb", "request_id": "3f1c6c2e-0000-4000-8000-000000000000"});
    let (status, _) = send(&h.app, post("/api/gw/fake/call/DeleteSandbox?workspace=team", body)).await;
    assert_eq!(status, StatusCode::OK);

    let req = h.fake.deletes.lock().unwrap().pop().unwrap();
    assert_eq!(
        req.workspace_scope.and_then(|w| w.selection),
        Some(workspace_selector::Selection::Workspace("team".into()))
    );
    assert!(req.request_id.is_empty());
    let entries = h.audit.tail(10);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["method"], "DeleteSandbox");
    assert_eq!(entries[0]["workspace"], "team");
    assert_eq!(entries[0]["target"]["name"], "sb");
    assert_eq!(entries[0]["result"], "ok");
}

#[tokio::test]
async fn platform_scope_drops_the_workspace_for_profile_methods_only() {
    let h = harness(false).await;
    // A scope in the body is dropped as well.
    let body = json!({"id": "corp-sso", "workspace_scope": {"workspace": "team"}});
    let (status, _) =
        send(&h.app, post("/api/gw/fake/call/DeleteProviderProfile?workspace=team&scope=platform", body)).await;
    assert_eq!(status, StatusCode::OK);
    let req = h.fake.profile_deletes.lock().unwrap().pop().unwrap();
    assert_eq!(req.id, "corp-sso");
    assert!(req.workspace_scope.is_none());
    assert_eq!(h.audit.tail(1)[0]["workspace"], "platform");

    let (status, _) = send(&h.app, post("/api/gw/fake/call/DeleteSandbox?scope=platform", json!({"name": "sb"}))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) =
        send(&h.app, post("/api/gw/fake/call/DeleteProviderProfile?scope=nope", json!({"id": "x"}))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(h.fake.deletes.lock().unwrap().is_empty());
    assert!(h.fake.route_scopes.lock().unwrap().is_empty());
}

#[tokio::test]
async fn gateway_errors_map_to_http_and_are_audited() {
    let h = harness(false).await;
    let (status, body) = send(&h.app, post("/api/gw/fake/call/DeleteSandbox", json!({"name": "forbidden"}))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body, json!({"error": "not yours", "code": "PermissionDenied"}));
    assert_eq!(h.audit.tail(1)[0]["result"], "PermissionDenied");

    let (status, body) = send(&h.app, post("/api/gw/fake/call/StartSandbox", json!({"name": "x"}))).await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
    assert_eq!(body["code"], "Unimplemented");
}

#[tokio::test]
async fn read_only_mode_refuses_writes_but_allows_reads() {
    let h = harness(true).await;
    let (status, _) = send(&h.app, post("/api/gw/fake/call/DeleteSandbox", json!({"name": "sb"}))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(h.fake.deletes.lock().unwrap().is_empty());
    let (status, _) = send(&h.app, post("/api/gw/fake/call/GetProvider", json!({"name": "p"}))).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn request_guards() {
    let h = harness(false).await;
    let wrong_host = Request::get("/api/session").header("host", "evil.example:8787").body(Body::empty()).unwrap();
    assert_eq!(send(&h.app, wrong_host).await.0, StatusCode::MISDIRECTED_REQUEST);

    let cross_site = Request::get("/api/session")
        .header("host", HOST)
        .header("sec-fetch-site", "cross-site")
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&h.app, cross_site).await.0, StatusCode::FORBIDDEN);

    let mut no_token = post("/api/gw/fake/call/DeleteSandbox", json!({"name": "sb"}));
    no_token.headers_mut().remove("x-csrf-token");
    assert_eq!(send(&h.app, no_token).await.0, StatusCode::FORBIDDEN);

    let mut foreign = post("/api/gw/fake/call/DeleteSandbox", json!({"name": "sb"}));
    foreign.headers_mut().insert("origin", "http://evil.example".parse().unwrap());
    assert_eq!(send(&h.app, foreign).await.0, StatusCode::FORBIDDEN);
    let mut foreign_tls = post("/api/gw/fake/call/DeleteSandbox", json!({"name": "sb"}));
    foreign_tls.headers_mut().insert("origin", "https://evil.example".parse().unwrap());
    assert_eq!(send(&h.app, foreign_tls).await.0, StatusCode::FORBIDDEN);
    assert!(h.fake.deletes.lock().unwrap().is_empty());

    // Behind a TLS-terminating proxy the same host arrives with an https Origin.
    let mut tls = post("/api/gw/fake/call/DeleteSandbox", json!({"name": "sb"}));
    tls.headers_mut().insert("origin", format!("https://{HOST}").parse().unwrap());
    assert_eq!(send(&h.app, tls).await.0, StatusCode::OK);
    assert_eq!(h.fake.deletes.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn invalid_requests_are_rejected_before_the_gateway() {
    let h = harness(false).await;
    let cases = [
        (post("/api/gw/fake/call/IssueSandboxToken", json!({})), StatusCode::NOT_FOUND),
        (post("/api/gw/fake/call/DeleteSandbox", json!({"bogus": 1})), StatusCode::BAD_REQUEST),
        (post("/api/gw/fake/call/DeleteSandbox?workspace=bad%20name", json!({"name": "x"})), StatusCode::BAD_REQUEST),
        (
            post("/api/gw/fake/call/UpdateProvider", json!({"provider": {"credentials": {"K": "[redacted]"}}})),
            StatusCode::BAD_REQUEST,
        ),
        (get("/api/gw/missing/health"), StatusCode::NOT_FOUND),
        (get("/api/gw/fake/sandboxes/bad%20name"), StatusCode::BAD_REQUEST),
        (get("/api/gw/fake/sandboxes/x/logs?level=loud"), StatusCode::BAD_REQUEST),
        (get("/api/gw/fake/service-routes?workspace=bad%20name"), StatusCode::BAD_REQUEST),
        (get("/api/gw/fake/service-routes/watch?workspace=bad%20name"), StatusCode::BAD_REQUEST),
        (get("/api/nope"), StatusCode::NOT_FOUND),
    ];
    for (req, want) in cases {
        let uri = req.uri().clone();
        assert_eq!(send(&h.app, req).await.0, want, "{uri}");
    }
    assert!(h.fake.deletes.lock().unwrap().is_empty());
}

#[tokio::test]
async fn session_and_convert() {
    let h = harness(true).await;
    let (_, body) = send(&h.app, get("/api/session")).await;
    assert_eq!(body, json!({"csrf_token": CSRF, "read_only": true, "model_discovery": false}));

    let req = Request::post("/api/convert/profile")
        .header("host", HOST)
        .header("origin", format!("http://{HOST}"))
        .header("x-csrf-token", CSRF)
        .body(Body::from("id: x\ncategory: agent\n"))
        .unwrap();
    let (status, body) = send(&h.app, req).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["category"], "PROVIDER_PROFILE_CATEGORY_AGENT");
}

#[tokio::test]
async fn session_reports_model_discovery_when_allowlisted() {
    let models = ModelDiscovery::new(vec!["127.0.0.1:9".parse().unwrap()]);
    let h = harness_full(false, Updates::new(None), FakeGateway::default(), models).await;
    let (status, body) = send(&h.app, get("/api/session")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["model_discovery"], true);
}

#[tokio::test]
async fn file_browser_round_trip() {
    let h = harness(false).await;
    let big: Vec<u8> = (0..1_300_000u32).map(|i| (i % 251) as u8).collect();
    let upload = Request::put("/api/gw/fake/sandboxes/sb/files/content?path=/sandbox/big.bin")
        .header("host", HOST)
        .header("origin", format!("http://{HOST}"))
        .header("x-csrf-token", CSRF)
        .body(Body::from(big.clone()))
        .unwrap();
    assert_eq!(send(&h.app, upload).await.0, StatusCode::OK);
    // Stdin is chunked below the gateway's 1 MiB message limit.
    assert!(h.fake.stdin_chunks.lock().unwrap().iter().all(|&n| n <= 512 * 1024));
    assert_eq!(h.fake.files.lock().unwrap()["/sandbox/big.bin"], big);

    let res =
        h.app.clone().oneshot(get("/api/gw/fake/sandboxes/sb/files/content?path=/sandbox/big.bin")).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert!(res.headers()["content-disposition"].to_str().unwrap().starts_with("attachment; filename=\"big.bin\""));
    assert_eq!(res.into_body().collect().await.unwrap().to_bytes().to_vec(), big);

    let (status, body) = send(&h.app, get("/api/gw/fake/sandboxes/sb/files?path=/sandbox")).await;
    assert_eq!(status, StatusCode::OK);
    let names: Vec<_> = body["entries"].as_array().unwrap().iter().map(|e| e["name"].clone()).collect();
    assert_eq!(names, [json!("a"), json!("b.txt")], "directories first");

    let (status, body) = send(&h.app, get("/api/gw/fake/sandboxes/sb/files/content?path=/missing")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "not a regular file: /missing");

    let (status, _) = send(&h.app, get("/api/gw/fake/sandboxes/sb/files?path=/sandbox/../etc")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(h.audit.tail(10)[0]["method"], "UploadFile");
}

#[tokio::test]
async fn file_writes_are_refused_in_read_only_mode() {
    let h = harness(true).await;
    let req = Request::post("/api/gw/fake/sandboxes/sb/files/mkdir?path=/sandbox/x")
        .header("host", HOST)
        .header("origin", format!("http://{HOST}"))
        .header("x-csrf-token", CSRF)
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&h.app, req).await.0, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn about_reports_versions_without_an_update_check() {
    let h = harness(false).await;
    let (status, body) = send(&h.app, get("/api/about")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(body["repository"], "https://github.com/shaharia-lab/openshell-webui");
    assert_eq!(body["update_check"], false);
    assert_eq!(body["latest_release"], Value::Null);
    assert_eq!(body["update_available"], false);
}

/// Serves `tag` as GitHub's latest release and counts the requests.
async fn fake_releases(tag: &'static str) -> (String, Arc<Mutex<usize>>) {
    let hits = Arc::new(Mutex::new(0));
    let counter = hits.clone();
    let app =
        Router::new().route(
            "/latest",
            axum::routing::get(move || {
                *counter.lock().unwrap() += 1;
                async move {
                    axum::Json(json!({ "tag_name": tag, "html_url": format!("https://example.test/releases/{tag}") }))
                }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{addr}/latest"), hits)
}

#[tokio::test]
async fn about_reports_a_newer_release_and_caches_the_lookup() {
    let (url, hits) = fake_releases("v99.0.0").await;
    let h = harness_with(false, Updates::new(Some(url))).await;
    let (_, body) = send(&h.app, get("/api/about")).await;
    assert_eq!(body["update_check"], true);
    assert_eq!(body["latest_release"], json!({ "version": "99.0.0", "url": "https://example.test/releases/v99.0.0" }));
    assert_eq!(body["update_available"], true);
    send(&h.app, get("/api/about")).await;
    assert_eq!(*hits.lock().unwrap(), 1);
}

#[tokio::test]
async fn about_does_not_offer_an_older_or_unreachable_release() {
    let (url, _) = fake_releases("v0.0.1").await;
    let h = harness_with(false, Updates::new(Some(url))).await;
    let (_, body) = send(&h.app, get("/api/about")).await;
    assert_eq!(body["latest_release"]["version"], "0.0.1");
    assert_eq!(body["update_available"], false);

    let h = harness_with(false, Updates::new(Some("http://127.0.0.1:1/latest".into()))).await;
    let (status, body) = send(&h.app, get("/api/about")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["latest_release"], Value::Null);
    assert_eq!(body["update_available"], false);
}

#[tokio::test]
async fn mount_roots_lists_configured_roots() {
    let h = harness(false).await;
    let (status, body) = send(&h.app, get("/api/local/mount-roots")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["roots"].as_array().unwrap().len(), 1);
    assert_eq!(body["roots"][0]["path"], h.root.to_str().unwrap());
}

#[tokio::test]
async fn dirs_inside_root_lists_folders() {
    let h = harness(false).await;
    let uri = format!("/api/local/dirs?path={}", h.root.display());
    let (status, body) = send(&h.app, get(&uri)).await;
    assert_eq!(status, StatusCode::OK);
    let names: Vec<_> = body["entries"].as_array().unwrap().iter().map(|e| e["name"].clone()).collect();
    assert_eq!(names, [json!("a"), json!("b")]);
    assert_eq!(body["truncated"], false);
}

#[tokio::test]
async fn dirs_outside_root_is_forbidden() {
    let h = harness(false).await;
    let outside = h.root.parent().unwrap().parent().unwrap().join("outside");
    let uri = format!("/api/local/dirs?path={}", outside.display());
    let (status, body) = send(&h.app, get(&uri)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], OUTSIDE_ROOTS);
}

#[tokio::test]
async fn dirs_without_path_is_a_bad_request() {
    let h = harness(false).await;
    let (status, _) = send(&h.app, get("/api/local/dirs")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn dirs_needs_known_host() {
    let h = harness(false).await;
    let uri = format!("/api/local/dirs?path={}", h.root.display());
    let req = Request::get(uri).header("host", "evil.example").body(Body::empty()).unwrap();
    let (status, _) = send(&h.app, req).await;
    assert_eq!(status, StatusCode::MISDIRECTED_REQUEST);
}

#[tokio::test]
async fn dirs_cross_site_refused() {
    let h = harness(false).await;
    let uri = format!("/api/local/dirs?path={}", h.root.display());
    let req = Request::get(uri)
        .header("host", HOST)
        .header("sec-fetch-site", "cross-site")
        .header("origin", "http://evil.example")
        .body(Body::empty())
        .unwrap();
    let (status, _) = send(&h.app, req).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

fn outside_dir(h: &Harness) -> std::path::PathBuf {
    h.root.parent().unwrap().parent().unwrap().join("outside")
}

/// A `CreateSandbox` body with one docker bind mount, using `key` as the
/// name of the driver config field.
fn create_with_mount(key: &str, source: &std::path::Path) -> Value {
    json!({"name": "sb", "spec": {"template": {"image": "img", key: {
        "docker": {"mounts": [{"type": "bind", "source": source.to_str().unwrap(), "target": "/sandbox/work"}]}
    }}}})
}

#[tokio::test]
async fn create_sandbox_with_mount_outside_roots_is_rejected() {
    let h = harness(false).await;
    let body = create_with_mount("driver_config", &outside_dir(&h));
    let (status, body) = send(&h.app, post("/api/gw/fake/call/CreateSandbox", body)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body["error"].as_str().unwrap().starts_with("mount not allowed: "), "{body}");
    assert!(h.fake.creates.lock().unwrap().is_empty());
    assert!(h.audit.tail(10).is_empty());
}

#[tokio::test]
async fn camel_case_driver_config_is_checked() {
    let h = harness(false).await;
    let body = create_with_mount("driverConfig", &outside_dir(&h));
    let (status, _) = send(&h.app, post("/api/gw/fake/call/CreateSandbox", body)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(h.fake.creates.lock().unwrap().is_empty());
}

#[tokio::test]
async fn create_sandbox_with_mount_inside_roots_is_forwarded() {
    let h = harness(false).await;
    let source = h.root.join("a");
    let (status, body) =
        send(&h.app, post("/api/gw/fake/call/CreateSandbox", create_with_mount("driver_config", &source))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let req = h.fake.creates.lock().unwrap().pop().unwrap();
    let config = req.spec.unwrap().template.unwrap().driver_config.unwrap();
    let docker =
        openshell_webui::reflect::to_json(&openshell_webui::reflect::to_dynamic(&config, "google.protobuf.Struct"));
    assert_eq!(docker["docker"]["mounts"][0]["source"], source.to_str().unwrap());
    assert_eq!(docker["docker"]["mounts"][0]["target"], "/sandbox/work");
}

#[tokio::test]
async fn template_with_outside_mount_is_rejected() {
    let h = harness(false).await;
    let body = json!({"template": {"metadata": {"name": "t"}, "spec": {"driver_config": {
        "docker": {"mounts": [{"type": "bind", "source": outside_dir(&h).to_str().unwrap(), "target": "/sandbox/w"}]}
    }}}});
    let (status, _) = send(&h.app, post("/api/gw/fake/call/CreateSandboxTemplate", body)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(h.fake.template_creates.lock().unwrap().is_empty());
}

#[tokio::test]
async fn create_sandbox_without_mounts_is_forwarded() {
    let h = harness(false).await;
    let body =
        json!({"name": "sb", "spec": {"environment": {"driver_config": "production"}, "template": {"image": "img"}}});
    let (status, _) = send(&h.app, post("/api/gw/fake/call/CreateSandbox", body)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(h.fake.creates.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn read_only_webui_refuses_mounted_create() {
    let h = harness(true).await;
    let body = create_with_mount("driver_config", &h.root.join("a"));
    let (status, body) = send(&h.app, post("/api/gw/fake/call/CreateSandbox", body)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "the WebUI runs in read-only mode");
    assert!(h.fake.creates.lock().unwrap().is_empty());
}

#[tokio::test]
async fn mount_to_a_remote_gateway_is_rejected() {
    let h = harness(false).await;
    let gw_dir = h._dir.path().join("gateways/remote");
    std::fs::create_dir_all(&gw_dir).unwrap();
    std::fs::write(gw_dir.join("metadata.json"), json!({ "gateway_endpoint": "http://192.0.2.1:1" }).to_string())
        .unwrap();
    let body = create_with_mount("driver_config", &h.root.join("a"));
    let (status, body) = send(&h.app, post("/api/gw/remote/call/CreateSandbox", body)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "mount not allowed: gateway is not local");
}

#[tokio::test]
async fn methods_of_other_services_reach_their_own_service() {
    let h = harness(false).await;
    let gws = Gateways::new(Registry::new(h.dir.path()), Duration::from_secs(5));
    let res = gws
        .call_json(
            "fake",
            "UpdateSandbox",
            json!({"workspace_scope": {"workspace": "default"}, "name": "box", "expected_resource_version": 1}),
        )
        .await
        .unwrap();
    assert_eq!(reflect::to_json(&res)["sandbox"]["metadata"]["name"], "box");
}

#[tokio::test]
async fn server_streaming_methods_of_other_services_stream() {
    // PR 5 bridges WatchServiceRoutes to SSE through this path.
    let h = harness(false).await;
    let gws = Gateways::new(Registry::new(h.dir.path()), Duration::from_secs(5));
    let m = reflect::method("WatchServiceRoutes").unwrap();
    let req = reflect::from_json(&m.input(), json!({"workspace_scope": {"workspace": "default"}})).unwrap();
    let mut stream = gws.client("fake").unwrap().server_streaming(&m, req, Duration::from_secs(5)).await.unwrap();
    let mut revisions = vec![];
    while let Some(ev) = stream.message().await.unwrap() {
        revisions.push(reflect::to_json(&ev)["snapshot"]["revision"].clone());
    }
    assert_eq!(revisions, [json!("r1"), json!("r2")]);
}

/// RPCs added between d22394370 and a1efbb38 that PR 1 does not allowlist
/// (from `git diff d22394370 a1efbb38 -- proto/openshell.proto`).
/// One name per line, grouped by the branch that may remove it, so PRs 3 and 4 merge cleanly.
const NEW_AT_A1EFBB38_NOT_ALLOWLISTED: &[&str] = &[
    // Never allowlisted (operator-only or secret-revealing):
    "RevealSecret",
    "GetSandboxProviderAccessToken",
    "InlineProviderRefreshSecrets",
    "SetSecretRefreshUse",
    // Read through dedicated GET routes only (PR 5 service routes, PR 4 secret reads):
    "GetServiceRouteSnapshot",
    "WatchServiceRoutes",
    "GetSecret",
    "ListSecrets",
];

#[tokio::test]
async fn the_generic_endpoint_refuses_every_method_off_the_allowlist() {
    let h = harness(false).await;
    // Derived: every method of every resolvable service that is not allowlisted.
    let blocked: Vec<String> = SERVICES
        .iter()
        .flat_map(|s| POOL.get_service_by_name(s).unwrap().methods().map(|m| m.name().to_owned()).collect::<Vec<_>>())
        .filter(|n| rpcs::lookup(n).is_none())
        .collect();
    for n in NEW_AT_A1EFBB38_NOT_ALLOWLISTED {
        assert!(blocked.iter().any(|b| b == n), "{n} must exist and be off the allowlist");
    }
    for n in &blocked {
        let (status, body) = send(&h.app, post(&format!("/api/gw/fake/call/{n}"), json!({}))).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{n}");
        assert!(body["error"].as_str().unwrap().contains("method not available in the WebUI"), "{n}");
    }
    assert!(h.audit.tail(1).is_empty(), "refused before the gateway call, so nothing is audited");
}

#[tokio::test]
async fn error_reasons_reach_the_browser_and_the_audit_log() {
    let h = harness(false).await;
    // DeleteSandbox is not in sensitive::SANITIZED, so its message is unchanged.
    let (status, body) = send(&h.app, post("/api/gw/fake/call/DeleteSandbox", json!({"name": "conflicted"}))).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(
        body,
        json!({"error": "concurrent modification", "code": "Aborted", "reason": "RESOURCE_VERSION_CONFLICT"})
    );
    let entry = &h.audit.tail(1)[0];
    assert_eq!(entry["result"], "Aborted");
    assert_eq!(entry["error"], "concurrent modification");
    assert_eq!(entry["reason"], "RESOURCE_VERSION_CONFLICT");

    let (_, body) = send(&h.app, post("/api/gw/fake/call/DeleteSandbox", json!({"name": "forbidden"}))).await;
    assert!(body.get("reason").is_none());
    assert!(h.audit.tail(1)[0].get("reason").is_none());
}

#[tokio::test]
async fn untrusted_error_details_never_reach_the_browser_or_the_audit_log() {
    let h = harness(false).await;
    // Sanitized method: message, unknown reason and metadata all withheld.
    let (status, body) = send(
        &h.app,
        post(
            "/api/gw/fake/call/ConfigureProviderRefresh?workspace=default",
            json!({"provider": "p", "credential_key": "k"}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, json!({"error": "gateway rejected a field", "code": "InvalidArgument"}));
    // Unsanitized method: message passes through as today, but the unknown reason and metadata do not.
    let (_, body2) =
        send(&h.app, post("/api/gw/fake/call/DeleteSandbox?workspace=default", json!({"name": "sentinel"}))).await;
    assert!(body2.get("reason").is_none());
    for b in [&body, &body2] {
        assert!(!b.to_string().contains(SENTINEL), "{b}");
    }
    let audit = std::fs::read_to_string(h.audit.path()).unwrap();
    assert!(!audit.contains(SENTINEL), "audit file leaks the sentinel");
    assert!(audit.contains("gateway rejected a field"), "the sanitized call is audited with the fixed text");
}

#[tokio::test]
async fn malformed_bodies_of_sanitized_methods_get_a_fixed_message() {
    let h = harness(false).await;
    let (status, body) = send(
        &h.app,
        post(
            "/api/gw/fake/call/ConfigureProviderRefresh",
            json!({"provider": "p", "material": {"token": 7}, "unknown_field": SENTINEL}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, json!({"error": "invalid request body"}));

    // The secret writes (PR 4): a wrong type, an unknown field, not JSON at all.
    for raw in
        [r#"{"name":"db","value":12345678}"#, r#"{"name":"db","valu":"x"}"#, "not json not-a-real-secret-value-7f3a"]
    {
        let req = Request::post("/api/gw/fake/call/CreateSecret?workspace=team")
            .header("host", HOST)
            .header("origin", format!("http://{HOST}"))
            .header("x-csrf-token", CSRF)
            .body(Body::from(raw))
            .unwrap();
        let (s, b) = send(&h.app, req).await;
        assert_eq!((s, b["error"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid request body")), "{raw}");
        assert!(!b.to_string().contains("12345678") && !b.to_string().contains("not-a-real"));
    }
    assert!(h.fake.secret_creates.lock().unwrap().is_empty());
}

#[tokio::test]
async fn secret_reads_need_a_named_workspace() {
    let h = harness(false).await;
    let (s, b) = send(&h.app, get("/api/gw/fake/secrets?workspace=*")).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(b["error"], "pick one workspace: secrets are per workspace");
    assert!(h.fake.secret_lists.lock().unwrap().is_empty());
    let (s, b) = send(&h.app, get("/api/gw/fake/secrets?workspace=team")).await;
    assert_eq!(s, StatusCode::OK);
    let names: Vec<_> = b["secrets"].as_array().unwrap().iter().map(|s| s["metadata"]["name"].clone()).collect();
    assert_eq!(names, [json!("db"), json!("api")]);
    assert_eq!(
        h.fake.secret_lists.lock().unwrap()[0].workspace_scope.clone().and_then(|w| w.selection),
        Some(workspace_selector::Selection::Workspace("team".into()))
    );
    let (s, b) = send(&h.app, get("/api/gw/fake/secrets/db?workspace=team")).await;
    assert_eq!((s, b["secret"]["metadata"]["resource_version"].clone()), (StatusCode::OK, json!("4")));
    assert_eq!(send(&h.app, get("/api/gw/fake/secrets/db?workspace=*")).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(send(&h.app, get("/api/gw/fake/secrets/bad%20name")).await.0, StatusCode::BAD_REQUEST);
    let (s, b) = send(&h.app, get("/api/gw/fake/secrets?workspace=legacy")).await;
    assert_eq!((s, b["code"].as_str()), (StatusCode::NOT_IMPLEMENTED, Some("Unimplemented")));
}

/// A fake secret value; it must never reach a response or the audit log.
const VALUE: &str = "not-a-real-secret-value-7f3a";

#[tokio::test]
async fn secret_writes_reach_the_gateway_and_are_audited_without_values() {
    let h = harness(false).await;
    let body = json!({"name": "db", "value": VALUE, "description": "d", "labels": {"k": "v"},
                      "refresh_use": {"allowed_endpoints": ["https://auth.example.test/token"]}});
    let (s, b) = send(&h.app, post("/api/gw/fake/call/CreateSecret?workspace=team", body)).await;
    assert_eq!(s, StatusCode::OK);
    assert!(!b.to_string().contains(VALUE));
    let req = h.fake.secret_creates.lock().unwrap().pop().unwrap();
    assert_eq!(req.value, VALUE);
    assert_eq!(
        req.workspace_scope.and_then(|w| w.selection),
        Some(workspace_selector::Selection::Workspace("team".into()))
    );
    let audit = std::fs::read_to_string(h.audit.path()).unwrap();
    assert!(!audit.contains(VALUE));
    let entry = &h.audit.tail(1)[0];
    assert_eq!((entry["method"].as_str(), entry["result"].as_str()), (Some("CreateSecret"), Some("ok")));
    assert_eq!(entry["target"], json!({"name": "db"}));
}

#[tokio::test]
async fn gateway_errors_echoing_values_are_sanitized() {
    let h = harness(false).await;
    for (method, body) in [
        ("CreateSecret", json!({"name": "echo", "value": VALUE})),
        ("UpdateSecret", json!({"name": "echo", "value": VALUE, "expected_resource_version": "4"})),
        (
            "ConfigureProviderRefresh",
            json!({"provider": "echo", "credential_key": "T", "material": {"client_secret": VALUE}, "secret_material_keys": ["client_secret"]}),
        ),
    ] {
        let (s, b) = send(&h.app, post(&format!("/api/gw/fake/call/{method}?workspace=team"), body)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{method}");
        assert_eq!(b, json!({"error": "gateway rejected a field", "code": "InvalidArgument"}), "{method}");
    }
    let audit = std::fs::read_to_string(h.audit.path()).unwrap();
    assert!(!audit.contains(VALUE));
    assert!(audit.contains("gateway rejected a field"));
}

#[tokio::test]
async fn secret_writes_need_a_named_workspace() {
    let h = harness(false).await;
    for (m, b) in [
        ("CreateSecret", json!({"name": "db", "value": VALUE})),
        ("UpdateSecret", json!({"name": "db", "description": "x"})),
        ("DeleteSecret", json!({"name": "db"})),
    ] {
        let (s, body) = send(&h.app, post(&format!("/api/gw/fake/call/{m}?workspace=*"), b)).await;
        assert_eq!(
            (s, body["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("pick one workspace: secrets are per workspace")),
            "{m}"
        );
    }
    assert!(
        h.fake.secret_creates.lock().unwrap().is_empty()
            && h.fake.secret_updates.lock().unwrap().is_empty()
            && h.fake.secret_deletes.lock().unwrap().is_empty()
    );
    assert!(h.audit.tail(1).is_empty(), "refused before the gateway call");
}

#[tokio::test]
async fn update_secret_keeps_field_presence() {
    let h = harness(false).await;
    let body = json!({"name": "db", "description": "", "labels": {"labels": {}}, "expected_resource_version": "4"});
    let (s, _) = send(&h.app, post("/api/gw/fake/call/UpdateSecret?workspace=team", body)).await;
    assert_eq!(s, StatusCode::OK);
    let req = h.fake.secret_updates.lock().unwrap().pop().unwrap();
    assert_eq!(req.value, None);
    assert_eq!(req.description.as_deref(), Some(""));
    assert_eq!(req.labels.map(|l| l.labels.len()), Some(0));
    assert_eq!(req.expected_resource_version, Some(4));

    // Absent fields stay absent.
    let (s, _) = send(&h.app, post("/api/gw/fake/call/UpdateSecret?workspace=team", json!({"name": "db"}))).await;
    assert_eq!(s, StatusCode::OK);
    let req = h.fake.secret_updates.lock().unwrap().pop().unwrap();
    assert_eq!((req.description, req.labels, req.expected_resource_version), (None, None, None));
}

#[tokio::test]
async fn secret_write_categories() {
    let h = harness(false).await;
    let call = |m: &str, b: Value| post(&format!("/api/gw/fake/call/{m}?workspace=team"), b);
    let (s, b) = send(
        &h.app,
        call("UpdateSecret", json!({"name": "stale", "description": "x", "expected_resource_version": "4"})),
    )
    .await;
    assert_eq!(
        (s, b),
        (StatusCode::BAD_REQUEST, json!({"error": "secret changed since it was read", "code": "FailedPrecondition"}))
    );
    let (s, b) = send(&h.app, call("DeleteSecret", json!({"name": "in-use"}))).await;
    assert_eq!(
        (s, b),
        (
            StatusCode::BAD_REQUEST,
            json!({"error": "secret is referenced by a provider refresh configuration", "code": "FailedPrecondition"})
        )
    );
    let (s, b) = send(&h.app, call("DeleteSecret", json!({"name": "forbidden"}))).await;
    assert_eq!((s, b), (StatusCode::FORBIDDEN, json!({"error": "permission denied", "code": "PermissionDenied"})));
    let (s, _) = send(&h.app, call("CreateSecret", json!({"name": "db", "value": "[redacted]"}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(h.fake.secret_creates.lock().unwrap().is_empty(), "a masked value never reaches the gateway");
    for m in ["RevealSecret", "SetSecretRefreshUse"] {
        assert_eq!(send(&h.app, call(m, json!({"name": "db"}))).await.0, StatusCode::NOT_FOUND, "{m}");
    }
}

#[tokio::test]
async fn secret_writes_are_refused_in_read_only_mode() {
    let h = harness(true).await;
    for (m, b) in [
        ("CreateSecret", json!({"name": "db", "value": VALUE})),
        ("UpdateSecret", json!({"name": "db", "description": "x"})),
        ("DeleteSecret", json!({"name": "db"})),
    ] {
        assert_eq!(
            send(&h.app, post(&format!("/api/gw/fake/call/{m}?workspace=team"), b)).await.0,
            StatusCode::FORBIDDEN,
            "{m}"
        );
    }
    assert!(
        h.fake.secret_creates.lock().unwrap().is_empty()
            && h.fake.secret_updates.lock().unwrap().is_empty()
            && h.fake.secret_deletes.lock().unwrap().is_empty()
    );
    assert_eq!(send(&h.app, get("/api/gw/fake/secrets?workspace=team")).await.0, StatusCode::OK);
}

#[tokio::test]
async fn refresh_material_from_a_secret_reaches_the_gateway() {
    let h = harness(false).await;
    let body = json!({"provider": "gh", "credential_key": "T", "material": {"client_id": "abc"},
                      "material_secrets": {"client_secret": "oauth-client"},
                      "secret_material_keys": ["client_id", "client_secret"]});
    let (s, _) = send(&h.app, post("/api/gw/fake/call/ConfigureProviderRefresh?workspace=team", body)).await;
    assert_eq!(s, StatusCode::OK);
    let req = h.fake.refresh_configs.lock().unwrap().pop().unwrap();
    assert_eq!(req.material, [("client_id".to_owned(), "abc".to_owned())].into());
    assert_eq!(req.material_secrets, [("client_secret".to_owned(), "oauth-client".to_owned())].into());
    assert_eq!(req.secret_material_keys, ["client_id", "client_secret"]);
}

// ---------- provider models ----------

/// Serves `body` as `/v1/models` and counts the requests.
async fn fake_models(body: Value) -> (SocketAddr, Arc<Mutex<usize>>) {
    fake_models_after(body, Duration::ZERO).await
}

async fn fake_models_after(body: Value, delay: Duration) -> (SocketAddr, Arc<Mutex<usize>>) {
    let hits = Arc::new(Mutex::new(0));
    let counter = hits.clone();
    let app = Router::new().route(
        "/v1/models",
        axum::routing::get(move || {
            *counter.lock().unwrap() += 1;
            let body = body.clone();
            async move {
                tokio::time::sleep(delay).await;
                axum::Json(body)
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (addr, hits)
}

/// A llama.cpp `/v1/models` body with one model.
fn llama_body(model_id: &str) -> Value {
    json!({"object": "list", "data": [{"id": model_id, "owned_by": "llamacpp", "meta": {"n_ctx": 32768}}]})
}

fn local_endpoint(port: u16) -> NetworkEndpoint {
    NetworkEndpoint {
        host: "host.openshell.internal".into(),
        port: port.into(),
        protocol: "rest".into(),
        access: NetworkAccessPreset::ReadWrite.into(),
        ..Default::default()
    }
}

fn provider(ws: &str, name: &str, kind: &str) -> Provider {
    Provider {
        metadata: Some(ObjectMeta { name: name.into(), ..Default::default() }),
        r#type: kind.into(),
        profile_workspace: ws.into(),
        credentials: [("API_KEY".to_owned(), "sk-not-a-real-key".to_owned())].into(),
        ..Default::default()
    }
}

fn inference_profile(endpoints: Vec<NetworkEndpoint>) -> ProviderProfile {
    ProviderProfile { id: "llamacpp-openai".into(), inference_capable: true, endpoints, ..Default::default() }
}

/// A `llamacpp-openai` provider in `ws` whose profile (also in `ws`) points
/// at `host.openshell.internal:{port}`.
fn llama(fake: &FakeGateway, ws: &str, name: &str, port: u16, model_id: &str) {
    let mut p = provider(ws, name, "llamacpp-openai");
    p.config = [("model".to_owned(), model_id.to_owned())].into();
    fake.providers.lock().unwrap().insert((ws.into(), name.into()), p);
    fake.profiles
        .lock()
        .unwrap()
        .insert((ws.into(), "llamacpp-openai".into()), inference_profile(vec![local_endpoint(port)]));
}

async fn models_harness(fake: FakeGateway, allow: Vec<SocketAddr>) -> Harness {
    harness_full(false, Updates::new(None), fake, ModelDiscovery::new(allow)).await
}

fn models_url(name: &str, ws: &str) -> String {
    format!("/api/gw/fake/providers/{name}/models?workspace={ws}")
}

fn unsupported(reason: &str) -> Value {
    json!({"source": "unsupported", "reason": reason})
}

/// A loopback port with nothing listening.
fn closed_port() -> SocketAddr {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap()
}

#[tokio::test]
async fn provider_models_reads_a_loopback_endpoint_per_workspace() {
    let (a, _) = fake_models(llama_body("model-a")).await;
    let (b, _) = fake_models(llama_body("model-b")).await;
    let fake = FakeGateway::default();
    llama(&fake, "a", "llama", a.port(), "model-a");
    llama(&fake, "b", "llama", b.port(), "model-b");
    let h = models_harness(fake, vec![a, b]).await;

    let (status, body) = send(&h.app, get(&models_url("llama", "a"))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!({"source": "endpoint", "server": "llamacpp",
               "models": [{"id": "model-a", "status": "loaded", "context": 32768}]})
    );
    let (status, body) = send(&h.app, get(&models_url("llama", "b"))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["models"][0]["id"], "model-b");
    assert!(body.get("error").is_none());
}

#[tokio::test]
async fn provider_models_rejects_bad_scope_and_unknown_providers() {
    let (a, _) = fake_models(llama_body("m")).await;
    let fake = FakeGateway::default();
    llama(&fake, "a", "llama", a.port(), "m");
    let h = models_harness(fake.clone(), vec![a]).await;
    for path in [
        "/api/gw/fake/providers/llama/models",
        "/api/gw/fake/providers/llama/models?workspace=",
        "/api/gw/fake/providers/llama/models?workspace=%2A",
        "/api/gw/fake/providers/bad%20name/models?workspace=a",
    ] {
        let (status, body) = send(&h.app, get(path)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}");
        assert!(body["error"].is_string(), "{path}");
    }
    assert_eq!(fake.provider_calls.load(SeqCst), 0);

    let (status, body) = send(&h.app, get(&models_url("missing", "a"))).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body, json!({"error": "provider not found", "code": "NotFound"}));
}

#[tokio::test]
async fn provider_models_never_leak_gateway_error_text() {
    let h = models_harness(FakeGateway::default(), vec!["127.0.0.1:9".parse().unwrap()]).await;
    let res = h.app.clone().oneshot(get(&models_url("leaky", "a"))).await.unwrap();
    assert_eq!(res.status(), StatusCode::BAD_GATEWAY);
    let text = String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    let body: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(body["error"], "provider lookup failed");
    assert!(!text.contains("sk-not-a-real-key"), "{text}");
}

#[tokio::test]
async fn provider_models_is_off_without_an_allowlist() {
    let (a, hits) = fake_models(llama_body("m")).await;
    let fake = FakeGateway::default();
    llama(&fake, "a", "llama", a.port(), "m");
    let h = harness_full(false, Updates::new(None), fake.clone(), ModelDiscovery::new(vec![])).await;
    let (status, body) = send(&h.app, get(&models_url("llama", "a"))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, unsupported("discovery-disabled"));
    assert_eq!(fake.provider_calls.load(SeqCst), 0);
    assert_eq!(*hits.lock().unwrap(), 0);
}

#[tokio::test]
async fn provider_models_skips_remote_gateways() {
    let (a, hits) = fake_models(llama_body("m")).await;
    let fake = FakeGateway::default();
    llama(&fake, "a", "llama", a.port(), "m");
    let h = models_harness(fake.clone(), vec![a]).await;
    let fake_meta: Value =
        serde_json::from_str(&std::fs::read_to_string(h._dir.path().join("gateways/fake/metadata.json")).unwrap())
            .unwrap();
    let far = h._dir.path().join("gateways/far");
    std::fs::create_dir_all(&far).unwrap();
    let meta = json!({ "gateway_endpoint": fake_meta["gateway_endpoint"], "is_remote": true });
    std::fs::write(far.join("metadata.json"), meta.to_string()).unwrap();

    let (status, body) = send(&h.app, get("/api/gw/far/providers/llama/models?workspace=a")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, unsupported("remote-gateway"));
    assert_eq!(fake.provider_calls.load(SeqCst), 0);
    assert_eq!(*hits.lock().unwrap(), 0);
}

#[tokio::test]
async fn provider_models_treats_a_missing_profile_as_not_inference() {
    let (a, _) = fake_models(llama_body("m")).await;
    let fake = FakeGateway::default();
    for (name, kind) in [("nope", "nope"), ("old", "old-gw"), ("chat", "chat-only")] {
        fake.providers.lock().unwrap().insert(("a".into(), name.into()), provider("a", name, kind));
    }
    let not_inference =
        ProviderProfile { inference_capable: false, ..inference_profile(vec![local_endpoint(a.port())]) };
    fake.profiles.lock().unwrap().insert(("a".into(), "chat-only".into()), not_inference);
    let h = models_harness(fake, vec![a]).await;
    for name in ["nope", "old", "chat"] {
        let (status, body) = send(&h.app, get(&models_url(name, "a"))).await;
        assert_eq!(status, StatusCode::OK, "{name}");
        assert_eq!(body, unsupported("not-inference"), "{name}");
    }
}

#[tokio::test]
async fn provider_models_reports_selection_reasons() {
    let allowed: SocketAddr = "127.0.0.1:9".parse().unwrap();
    let fake = FakeGateway::default();
    llama(&fake, "a", "llama", 9999, "m");
    fake.providers.lock().unwrap().insert(("b".into(), "cloud".into()), provider("b", "cloud", "llamacpp-openai"));
    let cloud = NetworkEndpoint { host: "api.openai.com".into(), port: 443, ..local_endpoint(443) };
    fake.profiles.lock().unwrap().insert(("b".into(), "llamacpp-openai".into()), inference_profile(vec![cloud]));
    let h = models_harness(fake, vec![allowed]).await;
    assert_eq!(send(&h.app, get(&models_url("llama", "a"))).await.1, unsupported("endpoint-not-allowed"));
    assert_eq!(send(&h.app, get(&models_url("cloud", "b"))).await.1, unsupported("no-local-endpoint"));
}

#[tokio::test]
async fn provider_models_reports_unreachable_without_detail() {
    let addr = closed_port();
    let fake = FakeGateway::default();
    llama(&fake, "a", "llama", addr.port(), "m");
    let h = models_harness(fake, vec![addr]).await;
    let (status, body) = send(&h.app, get(&models_url("llama", "a"))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!({"source": "unreachable", "reason": "refused"}));
}

#[tokio::test]
async fn provider_models_coalesce_distinct_providers_on_one_endpoint() {
    let (a, hits) = fake_models_after(llama_body("m"), Duration::from_millis(100)).await;
    let fake = FakeGateway::default();
    for i in 0..20 {
        llama(&fake, "a", &format!("p{i}"), a.port(), "m");
    }
    let h = models_harness(fake, vec![a]).await;
    let urls: Vec<String> = (0..20).map(|i| models_url(&format!("p{i}"), "a")).collect();
    let results = futures::future::join_all(urls.iter().map(|u| send(&h.app, get(u)))).await;
    for (status, body) in results {
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["source"], "endpoint", "{body}");
    }
    assert_eq!(*hits.lock().unwrap(), 1);
}

#[tokio::test]
async fn provider_models_revalidate_within_the_ttl() {
    let (a, hits) = fake_models(llama_body("m")).await;
    let fake = FakeGateway::default();
    llama(&fake, "a", "llama", a.port(), "m");
    let h = models_harness(fake.clone(), vec![a]).await;
    assert_eq!(send(&h.app, get(&models_url("llama", "a"))).await.1["source"], "endpoint");
    assert_eq!(*hits.lock().unwrap(), 1);

    fake.profiles
        .lock()
        .unwrap()
        .insert(("a".into(), "llamacpp-openai".into()), inference_profile(vec![local_endpoint(9999)]));
    assert_eq!(send(&h.app, get(&models_url("llama", "a"))).await.1, unsupported("endpoint-not-allowed"));

    fake.providers.lock().unwrap().clear();
    let (status, body) = send(&h.app, get(&models_url("llama", "a"))).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], "provider not found");
    assert_eq!(fake.provider_calls.load(SeqCst), 3);
    assert_eq!(*hits.lock().unwrap(), 1);
}

#[tokio::test]
async fn provider_models_bound_concurrency_and_time() {
    let (a, _) = fake_models(llama_body("m")).await;
    let fake = FakeGateway { provider_gate: Some(Arc::new(Notify::new())), ..FakeGateway::default() };
    llama(&fake, "a", "llama", a.port(), "m");
    let limits = Limits { lookup_deadline: Duration::from_millis(300), concurrency: 4, ..Limits::default() };
    let h = harness_full(false, Updates::new(None), fake.clone(), ModelDiscovery::with_limits(vec![a], limits)).await;
    let url = models_url("llama", "a");
    let lookups = futures::future::join_all((0..5).map(|_| send(&h.app, get(&url))));
    // Measured while all four permits are held: once the first four time
    // out, the fifth may get a permit just before its own deadline.
    let while_held = async {
        tokio::time::sleep(Duration::from_millis(150)).await;
        fake.provider_calls.load(SeqCst)
    };
    let (results, calls) = tokio::join!(lookups, while_held);
    assert_eq!(calls, 4, "the fifth lookup must wait for a permit");
    for (status, body) in results {
        assert_eq!(status, StatusCode::GATEWAY_TIMEOUT);
        assert_eq!(body, json!({"error": "provider lookup timed out"}));
    }
}

#[tokio::test]
async fn provider_models_recover_after_a_cancelled_lookup() {
    let (a, hits) = fake_models_after(llama_body("m"), Duration::from_millis(600)).await;
    let fake = FakeGateway::default();
    llama(&fake, "a", "llama", a.port(), "m");
    let limits = Limits {
        lookup_deadline: Duration::from_millis(300),
        fetch_timeout: Duration::from_secs(2),
        ..Limits::default()
    };
    let h = harness_full(false, Updates::new(None), fake, ModelDiscovery::with_limits(vec![a], limits)).await;
    let (status, body) = send(&h.app, get(&models_url("llama", "a"))).await;
    assert_eq!(status, StatusCode::GATEWAY_TIMEOUT);
    assert_eq!(body["error"], "provider lookup timed out");
    tokio::time::sleep(Duration::from_millis(700)).await;
    let (status, body) = send(&h.app, get(&models_url("llama", "a"))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["source"], "endpoint");
    assert_eq!(*hits.lock().unwrap(), 1);
}

#[tokio::test]
async fn provider_models_work_in_read_only_mode_without_writes() {
    let (a, _) = fake_models(llama_body("m")).await;
    let fake = FakeGateway::default();
    llama(&fake, "a", "llama", a.port(), "m");
    let h = harness_full(true, Updates::new(None), fake.clone(), ModelDiscovery::new(vec![a])).await;
    let (status, body) = send(&h.app, get(&models_url("llama", "a"))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["source"], "endpoint");
    assert!(fake.deletes.lock().unwrap().is_empty());
    assert!(fake.profile_deletes.lock().unwrap().is_empty());
    assert!(h.audit.tail(10).is_empty());
}

#[tokio::test]
async fn provider_models_route_is_behind_the_host_guard() {
    let (a, _) = fake_models(llama_body("m")).await;
    let fake = FakeGateway::default();
    llama(&fake, "a", "llama", a.port(), "m");
    let h = models_harness(fake.clone(), vec![a]).await;
    let req = Request::get(models_url("llama", "a")).header("host", "evil.example:8787").body(Body::empty()).unwrap();
    assert_eq!(send(&h.app, req).await.0, StatusCode::MISDIRECTED_REQUEST);
    assert_eq!(fake.provider_calls.load(SeqCst), 0);
}

const REQUEST_ID: &str = "3f1c6c2e-1a2b-4c3d-8e4f-5a6b7c8d9e0f";

#[tokio::test]
async fn update_sandbox_keeps_request_id_and_audits_no_values() {
    let h = harness(false).await;
    let body = json!({
        "name": "sb",
        "expected_resource_version": "7",
        "request_id": REQUEST_ID,
        "environment": {"values": {"API_TOKEN": "fake-value-123"}},
    });
    let (status, _) = send(&h.app, post("/api/gw/fake/call/UpdateSandbox?workspace=team", body)).await;
    assert_eq!(status, StatusCode::OK);
    let req = h.fake.updates.lock().unwrap().pop().unwrap();
    assert_eq!(req.request_id, REQUEST_ID);
    assert_eq!(req.expected_resource_version, 7);
    assert_eq!(
        req.workspace_scope.and_then(|w| w.selection),
        Some(workspace_selector::Selection::Workspace("team".into()))
    );
    let entries = h.audit.tail(10);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["method"], "UpdateSandbox");
    assert_eq!(entries[0]["target"]["name"], "sb");
    assert_eq!(entries[0]["result"], "ok");
    let serialized = entries[0].to_string();
    assert!(!serialized.contains("fake-value-123") && !serialized.contains("API_TOKEN"), "{serialized}");
}

#[tokio::test]
async fn gateway_error_messages_of_lifecycle_methods_are_sanitized() {
    let h = harness(false).await;
    let (status, body) = send(&h.app, post("/api/gw/fake/call/UpdateSandbox", json!({"name": "leaky"}))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, json!({"error": "gateway rejected a field", "code": "InvalidArgument"}));
    let entry = &h.audit.tail(1)[0];
    assert_eq!(entry["result"], "InvalidArgument");
    assert_eq!(entry["error"], "gateway rejected a field");

    let (status, body) = send(&h.app, post("/api/gw/fake/call/SuspendSandbox", json!({"name": "no-retain"}))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        body,
        json!({"error": "gateway refused the request in its current state", "code": "FailedPrecondition"})
    );

    // Methods off the list are unchanged.
    let (_, body) = send(&h.app, post("/api/gw/fake/call/DeleteSandbox", json!({"name": "forbidden"}))).await;
    assert_eq!(body["error"], "not yours");
    assert_eq!(h.audit.tail(1)[0]["error"], "not yours");

    let audit = std::fs::read_to_string(h.audit.path()).unwrap();
    assert!(!audit.contains(UPDATE_SENTINEL), "audit file leaks the sentinel");
    assert!(!audit.contains("compute driver"), "audit file has the gateway message");
}

#[tokio::test]
async fn lifecycle_error_reasons_reach_the_browser() {
    let h = harness(false).await;
    let body = json!({"name": "sb", "expected_resource_version": "6", "image": "img:2"});
    let (status, body) = send(&h.app, post("/api/gw/fake/call/UpdateSandbox", body)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(
        body,
        json!({"error": "the resource changed since it was read", "code": "Aborted", "reason": "RESOURCE_VERSION_CONFLICT"})
    );
    assert_eq!(h.audit.tail(1)[0]["reason"], "RESOURCE_VERSION_CONFLICT");

    let (status, body) = send(&h.app, post("/api/gw/fake/call/UpdateSandbox", json!({"name": "uncertain"}))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["reason"], "REQUEST_OUTCOME_UNCERTAIN");
    assert_eq!(body["error"], "the gateway has not confirmed the outcome of the request");
}

#[tokio::test]
async fn update_sandbox_rejects_a_malformed_request_id_before_the_gateway() {
    let h = harness(false).await;
    let body = json!({"name": "sb", "expected_resource_version": "7", "image": "img:2", "request_id": "abc"});
    let (status, body) = send(&h.app, post("/api/gw/fake/call/UpdateSandbox", body)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid request_id: expected a nonzero UUID");
    assert!(h.fake.updates.lock().unwrap().is_empty());
    assert!(h.audit.tail(1).is_empty());
}

#[tokio::test]
async fn malformed_lifecycle_bodies_get_a_fixed_message() {
    let h = harness(false).await;
    let req = Request::post("/api/gw/fake/call/UpdateSandbox")
        .header("host", HOST)
        .header("origin", format!("http://{HOST}"))
        .header("x-csrf-token", CSRF)
        .body(Body::from(r#"{"name":"sb","environment":{"values":{"K":12345}}}"#))
        .unwrap();
    let (status, body) = send(&h.app, req).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, json!({"error": "invalid request body"}));
    assert!(!body.to_string().contains("12345"));
    assert!(h.fake.updates.lock().unwrap().is_empty());
}

#[tokio::test]
async fn suspend_and_resume_reach_the_gateway() {
    let h = harness(false).await;
    let (status, _) = send(&h.app, post("/api/gw/fake/call/SuspendSandbox", json!({"name": "sb"}))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(h.fake.suspends.lock().unwrap()[0].name, "sb");
    let (status, _) =
        send(&h.app, post("/api/gw/fake/call/ResumeSandbox", json!({"name": "sb", "restart_if_restore_fails": true})))
            .await;
    assert_eq!(status, StatusCode::OK);
    let resumes = h.fake.resumes.lock().unwrap();
    assert_eq!(resumes[0].name, "sb");
    assert!(resumes[0].restart_if_restore_fails);
}

#[tokio::test]
async fn update_sandbox_on_an_older_gateway_is_unimplemented() {
    let h = harness_without_sandbox_updates().await;
    let body = json!({"name": "sb", "expected_resource_version": "7", "image": "img:2"});
    let (status, body) = send(&h.app, post("/api/gw/fake/call/UpdateSandbox", body)).await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
    assert_eq!(body["code"], "Unimplemented");
    assert_eq!(body["error"], "not supported by this gateway");
}

#[tokio::test]
async fn lifecycle_writes_are_refused_in_read_only_mode() {
    let h = harness(true).await;
    for (method, body) in [
        ("SuspendSandbox", json!({"name": "sb"})),
        ("ResumeSandbox", json!({"name": "sb"})),
        ("UpdateSandbox", json!({"name": "sb", "expected_resource_version": "7", "image": "img:2"})),
    ] {
        let (status, _) = send(&h.app, post(&format!("/api/gw/fake/call/{method}"), body)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method}");
    }
    assert!(h.fake.suspends.lock().unwrap().is_empty());
    assert!(h.fake.resumes.lock().unwrap().is_empty());
    assert!(h.fake.updates.lock().unwrap().is_empty());
}

fn named(ws: &str) -> Option<WorkspaceSelector> {
    Some(WorkspaceSelector { selection: Some(workspace_selector::Selection::Workspace(ws.into())) })
}

fn all_workspaces() -> Option<WorkspaceSelector> {
    Some(WorkspaceSelector {
        selection: Some(workspace_selector::Selection::AllWorkspaces(
            openshell_webui::proto::openshell::datamodel::v1::AllWorkspaces {},
        )),
    })
}

#[tokio::test]
async fn service_route_snapshot_is_scoped_and_uses_proto_names() {
    let h = harness(false).await;
    let (status, body) = send(&h.app, get("/api/gw/fake/service-routes?workspace=team")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["snapshot"]["revision"], "r1");
    let routes = body["snapshot"]["routes"].as_array().unwrap();
    assert_eq!(routes.len(), 2);
    assert_eq!(
        routes[0],
        json!({"workspace":"team","sandbox":"sb","name":"web","hostname":"web.apps.test",
            "endpoint":{"host":"10.0.0.5","port":8443},"installation_version":"i1","declaration_revision":"3",
            "expires_at":"2100-01-01T00:00:00Z"})
    );
    assert_eq!(h.fake.route_scopes.lock().unwrap().pop().unwrap(), named("team"));

    assert_eq!(send(&h.app, get("/api/gw/fake/service-routes")).await.0, StatusCode::OK);
    assert_eq!(h.fake.route_scopes.lock().unwrap().pop().unwrap(), named("default"));

    assert_eq!(send(&h.app, get("/api/gw/fake/service-routes?workspace=*")).await.0, StatusCode::OK);
    assert_eq!(h.fake.route_scopes.lock().unwrap().pop().unwrap(), all_workspaces());
}

#[tokio::test]
async fn service_route_snapshot_errors_are_fixed_text_with_code_and_reason() {
    let h = harness(false).await;
    let cases = [
        (
            "legacy",
            StatusCode::NOT_IMPLEMENTED,
            json!({"error":"not supported by this gateway","code":"Unimplemented"}),
        ),
        ("denied", StatusCode::FORBIDDEN, json!({"error":"permission denied","code":"PermissionDenied"})),
        (
            "disabled",
            StatusCode::BAD_REQUEST,
            json!({"error":"gateway refused the request in its current state","code":"FailedPrecondition"}),
        ),
        (
            "conflicted",
            StatusCode::CONFLICT,
            json!({"error":"the resource changed since it was read","code":"Aborted","reason":"RESOURCE_VERSION_CONFLICT"}),
        ),
    ];
    for (ws, want_status, want_body) in cases {
        let res = h.app.clone().oneshot(get(&format!("/api/gw/fake/service-routes?workspace={ws}"))).await.unwrap();
        assert_eq!(res.status(), want_status, "{ws}");
        let raw = String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
        assert_eq!(serde_json::from_str::<Value>(&raw).unwrap(), want_body, "{ws}");
        assert!(!raw.contains("detail-not-for-browser") && !raw.contains("supervisor app listener"), "{raw}");
    }
}

/// Reads an SSE response: status, raw body, and the frames as
/// `(event name or "", parsed data)`, skipping comments.
async fn sse(app: &Router, path: &str) -> (StatusCode, String, String, Vec<(String, Value)>) {
    let res = app.clone().oneshot(get(path)).await.unwrap();
    let status = res.status();
    let content_type = res.headers().get("content-type").map(|v| v.to_str().unwrap().to_owned()).unwrap_or_default();
    let bytes = tokio::time::timeout(Duration::from_secs(5), res.into_body().collect())
        .await
        .expect("the stream ended")
        .unwrap()
        .to_bytes();
    let raw = String::from_utf8(bytes.to_vec()).unwrap();
    let mut frames = vec![];
    for block in raw.split("\n\n").filter(|b| !b.trim().is_empty()) {
        let (mut event, mut data, mut any) = (String::new(), String::new(), false);
        for line in block.lines() {
            if let Some(v) = line.strip_prefix("event:") {
                event = v.trim().to_owned();
                any = true;
            } else if let Some(v) = line.strip_prefix("data:") {
                data.push_str(v.strip_prefix(' ').unwrap_or(v));
                any = true;
            }
        }
        if any {
            frames.push((event, serde_json::from_str(&data).unwrap_or(Value::Null)));
        }
    }
    (status, content_type, raw, frames)
}

fn route_json(ws: &str, name: &str) -> Value {
    let host = if name.is_empty() { "sb" } else { name };
    json!({"workspace": ws, "sandbox": "sb", "name": name, "hostname": format!("{host}.apps.test"),
        "endpoint": {"host": "10.0.0.5", "port": 8443}, "installation_version": "i1",
        "declaration_revision": "3", "expires_at": "2100-01-01T00:00:00Z"})
}

#[tokio::test]
async fn service_route_watch_streams_full_snapshots_then_end() {
    let h = harness(false).await;
    let (status, content_type, _, frames) = sse(&h.app, "/api/gw/fake/service-routes/watch?workspace=team").await;
    assert_eq!(status, StatusCode::OK);
    assert!(content_type.starts_with("text/event-stream"), "{content_type}");
    assert_eq!(frames.len(), 3, "{frames:?}");
    let mut unnamed = route_json("team", "");
    unnamed.as_object_mut().unwrap().remove("name");
    assert_eq!(
        frames[0],
        (String::new(), json!({"snapshot": {"revision": "r1", "routes": [route_json("team", "web"), unnamed]}}))
    );
    assert_eq!(frames[1].1["snapshot"]["revision"], "r2");
    assert_eq!(frames[1].1["snapshot"]["routes"].as_array().unwrap().len(), 1);
    assert_eq!(frames[1].1["snapshot"]["routes"][0]["name"], "web");
    assert_eq!(frames[2], ("end".to_owned(), json!({})));
    assert_eq!(h.fake.route_scopes.lock().unwrap().pop().unwrap(), named("team"));
}

#[tokio::test]
async fn service_route_watch_reports_mid_stream_errors_by_code_only() {
    let h = harness(false).await;
    let (status, _, raw, frames) = sse(&h.app, "/api/gw/fake/service-routes/watch?workspace=broken").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(frames.len(), 2, "{frames:?}");
    assert_eq!(frames[0].0, "");
    assert_eq!(frames[0].1["snapshot"]["revision"], "r1");
    assert_eq!(frames[1], ("error".to_owned(), json!({"code": "Unavailable"})));
    assert!(!raw.contains("detail-not-for-browser-3"), "{raw}");
}

#[tokio::test]
async fn service_route_watch_reports_open_failures_as_events() {
    let h = harness(false).await;
    let cases = [
        ("legacy", json!({"code": "Unimplemented"})),
        ("denied", json!({"code": "PermissionDenied"})),
        ("disabled", json!({"code": "FailedPrecondition"})),
        ("conflicted", json!({"code": "Aborted", "reason": "RESOURCE_VERSION_CONFLICT"})),
    ];
    for (ws, data) in cases {
        let (status, content_type, raw, frames) =
            sse(&h.app, &format!("/api/gw/fake/service-routes/watch?workspace={ws}")).await;
        assert_eq!(status, StatusCode::OK, "{ws}");
        assert!(content_type.starts_with("text/event-stream"), "{ws}: {content_type}");
        assert_eq!(frames, vec![("error".to_owned(), data)], "{ws}");
        assert!(!raw.contains("detail-not-for-browser") && !raw.contains("supervisor app listener"), "{raw}");
    }
}

#[tokio::test]
async fn sandbox_watch_still_returns_http_errors_when_open_fails() {
    let h = harness(false).await;
    let (status, body) = send(&h.app, get("/api/gw/fake/sandboxes/sb/watch?status=1")).await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED, "{body}");
    assert_eq!(body["code"], "Unimplemented");
}
