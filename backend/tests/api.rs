//! End-to-end tests of the HTTP API against an in-process fake gateway.

mod common;

use common::fake_issuer::{FAKE_ACCESS, FAKE_REFRESH, FakeIssuer, TokenMode};

use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering, Ordering::SeqCst},
    },
    time::{Duration, Instant},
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
    diagnostics,
    error::{status_with_error_info, status_with_reason},
    forward::{Forwards, Limits as ForwardLimits, StartForward, Target, texts},
    gateway::{
        Gateways, Registry, endpoint, registry_ops,
        registry_write::{RegistryWriteError, RegistryWriter},
    },
    http::router,
    local::{
        docker::Docker,
        gateway_log::LogSource,
        host_dirs::{HostDirs, OUTSIDE_ROOTS},
    },
    models::{Limits, ModelDiscovery},
    oauth,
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
    provider_oauth, reflect, rpcs, sensitive,
    ssh_host_key::testing::{
        BANNER, FINGERPRINT_A, KEY_A, KEY_B, ed25519_blob, kex_reply, kexinit, newkeys, server_hello,
    },
    state::{self, AppState, Inner},
    workspace::Workspace,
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
/// Like `SENTINEL`, echoed only by a failed `RevokeSshSession`.
const REVOKE_SENTINEL: &str = "REVOKE-not-a-real-secret-8";

/// A gateway that implements just enough methods for the tests and records
/// the write requests it receives.
#[derive(Default, Clone)]
struct FakeGateway {
    /// The version `Health` reports.
    version: String,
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
    /// Port forwarding (PR 7; PR 13 extends these): every `ForwardTcp` init
    /// frame, the echo streams still open, `CreateSshSession` calls, sandboxes
    /// deleted by a test, and `GetSandbox` calls.
    forward_inits: Arc<Mutex<Vec<TcpForwardInit>>>,
    forward_streams: Arc<AtomicUsize>,
    ssh_sessions: Arc<AtomicUsize>,
    deleted: Arc<Mutex<HashSet<String>>>,
    get_sandbox_calls: Arc<AtomicUsize>,
    /// While set, `GetSandbox` never answers.
    hang_get_sandbox: Arc<AtomicBool>,
    /// Sandboxes a test marked as being deleted: `GetSandbox` reports `Deleting`.
    deleting: Arc<Mutex<HashSet<String>>>,
    /// PR 13: every SSH session token issued, and every token revoked.
    ssh_tokens: Arc<Mutex<Vec<String>>>,
    ssh_revokes: Arc<Mutex<Vec<String>>>,
    /// Holds back the `CreateSshSession` answer for `sb-slow`, after its token is issued.
    create_gate: Arc<tokio::sync::Notify>,
    /// The fake issuer's base URL, set per test (profile token URLs use it).
    issuer: Arc<Mutex<String>>,
    rotates: Arc<Mutex<Vec<RotateProviderCredentialRequest>>>,
    provider_gets: Arc<Mutex<Vec<GetProviderRequest>>>,
    /// Provider ids by name (default `id-{name}`); a test replaces one to
    /// simulate delete and re-create.
    provider_ids: Arc<Mutex<std::collections::HashMap<String, String>>>,
    /// Replaces the platform profile's `access_token` token URL.
    token_url_override: Arc<Mutex<Option<String>>>,
    /// `("configure", refresh_token)` and `("rotate", provider)`, in arrival order.
    events: Arc<Mutex<Vec<(&'static str, String)>>>,
    /// Every `ConfigureProviderRefresh` takes (and keeps) one permit.
    configure_gate: Gate,
    /// Every `RotateProviderCredential` takes (and keeps) one permit.
    rotate_gate: Gate,
    /// An `sso*` `GetProvider` waits for a permit after it is recorded.
    provider_get_gate: Gate,
}

type FrameStream = std::pin::Pin<Box<dyn futures::Stream<Item = Result<TcpForwardFrame, Status>> + Send>>;

/// Decrements an open-stream counter when the echo task ends.
struct StreamGuard(Arc<AtomicUsize>);

impl Drop for StreamGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A semaphore that starts open; tests close it and release calls one by one.
#[derive(Clone)]
struct Gate(Arc<tokio::sync::Semaphore>);

impl Default for Gate {
    fn default() -> Self {
        Self(Arc::new(tokio::sync::Semaphore::new(1 << 20)))
    }
}

impl Gate {
    fn close(&self) {
        self.0.forget_permits(usize::MAX);
    }

    fn release(&self, n: usize) {
        self.0.add_permits(n);
    }
}

const SSO_SCOPES: [&str; 2] = ["openid", "offline_access"];

fn sso_cred(name: &str, env: &[&str], token_url: &str, required: &[&str]) -> ProviderProfileCredential {
    ProviderProfileCredential {
        name: name.into(),
        env_vars: env.iter().map(|s| (*s).to_owned()).collect(),
        refresh: Some(ProviderCredentialRefresh {
            strategy: ProviderCredentialRefreshStrategy::Oauth2RefreshToken as i32,
            token_url: token_url.into(),
            scopes: SSO_SCOPES.iter().map(|s| (*s).to_owned()).collect(),
            material: required
                .iter()
                .map(|m| ProviderCredentialRefreshMaterial { name: (*m).into(), required: true, ..Default::default() })
                .collect(),
            ..Default::default()
        }),
        ..Default::default()
    }
}

/// The `corp-sso` profile in `scope`, whose `access_token` uses `access_url`.
fn sso_profile(scope: &str, issuer: &str, access_url: &str) -> ProviderProfile {
    let token = format!("{issuer}/token");
    ProviderProfile {
        id: "corp-sso".into(),
        scope: scope.into(),
        credentials: vec![
            sso_cred("access_token", &["SSO_TOKEN"], access_url, &[]),
            sso_cred("multi", &["A_TOKEN", "B_TOKEN"], &token, &[]),
            sso_cred("user-token", &[], &token, &[]),
            sso_cred("shared_a", &["SHARED"], &token, &[]),
            sso_cred("SHARED", &[], &token, &[]),
            sso_cred("confidential", &[], &token, &["client_secret"]),
            sso_cred("other_idp", &[], "https://other.example.test/token", &[]),
        ],
        ..Default::default()
    }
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
        Ok(Response::new(HealthResponse { status: ServiceStatus::Healthy.into(), version: self.version.clone() }))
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

    /// By name: deleted names and `gone` are not found, `starting` is
    /// provisioning, every other name is ready.
    async fn get_sandbox(&self, req: tonic::Request<GetSandboxRequest>) -> Result<Response<SandboxResponse>, Status> {
        self.get_sandbox_calls.fetch_add(1, Ordering::SeqCst);
        if self.hang_get_sandbox.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        let name = req.into_inner().name;
        if name == "gone" || self.deleted.lock().unwrap().contains(&name) {
            return Err(Status::not_found(format!("sandbox {SENTINEL} not found")));
        }
        let phase = if name == "starting" {
            SandboxPhase::Provisioning
        } else if self.deleting.lock().unwrap().contains(&name) {
            SandboxPhase::Deleting
        } else {
            SandboxPhase::Ready
        };
        let mut sb = sandbox(&name);
        sb.status = Some(SandboxStatus { phase: phase.into(), ..Default::default() });
        // PR 13: an id and a host key; `sb-*` names vary the SSH metadata.
        if let Some(meta) = sb.metadata.as_mut() {
            meta.id = format!("id-{name}");
        }
        if name != "sb-nokey" {
            sb.host_key_fingerprint = FINGERPRINT_A.into();
        }
        let mut res = Response::new(SandboxResponse { sandbox: Some(sb), ..Default::default() });
        let md = res.metadata_mut();
        match name.as_str() {
            "sb-direct" | "sb-direct-denied" | "sb-wrongkey" | "sb-routed" => {
                md.insert("x-openshell-direct-ssh", "1".parse().unwrap());
            }
            "sb-badflag" => {
                md.insert("x-openshell-direct-ssh", "true".parse().unwrap());
            }
            _ => {}
        }
        if name == "sb-routed" {
            md.insert("x-openshell-owner", "r1".parse().unwrap());
        }
        Ok(res)
    }

    /// Counts calls (the WebUI must never create an SSH session for a tcp
    /// forward). PR 13: the `sb-*` session sandboxes get a recorded fake token.
    async fn create_ssh_session(
        &self,
        req: tonic::Request<CreateSshSessionRequest>,
    ) -> Result<Response<CreateSshSessionResponse>, Status> {
        let n = self.ssh_sessions.fetch_add(1, Ordering::SeqCst);
        let name = req.into_inner().sandbox;
        let mut sandbox_id = format!("id-{name}");
        let mut token = format!("SSHTOKEN-not-a-real-secret-{n}");
        match name.as_str() {
            "sb-ssh" | "sb-fwdfail" | "sb-hang" | "sb-slow" => {}
            "sb-denied" => return Err(Status::permission_denied(SENTINEL)),
            "sb-replaced" => sandbox_id = "id-other".into(),
            "sb-badsession" => token = format!("bad token;{n}"),
            "sb-revokefail" => token = format!("SSHTOKEN-not-a-real-secret-revokefail-{n}"),
            _ => return Err(Status::unimplemented("not in the fake")),
        }
        self.ssh_tokens.lock().unwrap().push(token.clone());
        if name == "sb-slow" {
            self.create_gate.notified().await;
        }
        Ok(Response::new(CreateSshSessionResponse {
            sandbox_id,
            token,
            gateway_scheme: "http".into(),
            gateway_host: "127.0.0.1".into(),
            gateway_port: 1,
            host_key_fingerprint: FINGERPRINT_A.into(),
            ..Default::default()
        }))
    }

    /// Records the token; for a token of `sb-revokefail`, then fails with a
    /// message that echoes it.
    async fn revoke_ssh_session(
        &self,
        req: tonic::Request<RevokeSshSessionRequest>,
    ) -> Result<Response<RevokeSshSessionResponse>, Status> {
        let token = req.into_inner().token;
        self.ssh_revokes.lock().unwrap().push(token.clone());
        if token.contains("revokefail") {
            return Err(Status::internal(format!("cannot revoke {token} {REVOKE_SENTINEL}")));
        }
        Ok(Response::new(RevokeSshSessionResponse { outcome: DeletionOutcome::Completed.into() }))
    }

    /// Records the init frame, then behaves by target port: 9000 old gateway,
    /// 9001 not found, 9002 failed precondition, 9003 unavailable, 9004 never
    /// completes establishment; any other
    /// port echoes every data frame until the inbound stream ends.
    async fn forward_tcp(
        &self,
        req: tonic::Request<tonic::Streaming<TcpForwardFrame>>,
    ) -> Result<Response<FrameStream>, Status> {
        use futures::StreamExt;
        let routed = req.metadata().get("x-openshell-replica").is_some();
        let mut input = req.into_inner();
        let Some(Ok(TcpForwardFrame { payload: Some(tcp_forward_frame::Payload::Init(init)) })) = input.next().await
        else {
            return Err(Status::invalid_argument("expected init"));
        };
        let port = match &init.target {
            Some(tcp_forward_init::Target::Tcp(t)) => t.port,
            _ => 0,
        };
        let ssh = matches!(
            init.target,
            Some(tcp_forward_init::Target::Ssh(_) | tcp_forward_init::Target::DirectSshSandboxId(_))
        );
        let name = init.sandbox.clone();
        let session = matches!(init.target, Some(tcp_forward_init::Target::Ssh(_)));
        let token = init.authorization_token.clone();
        self.forward_inits.lock().unwrap().push(init);
        if session {
            let issued = self.ssh_tokens.lock().unwrap().contains(&token);
            let revoked = self.ssh_revokes.lock().unwrap().contains(&token);
            if !issued || revoked {
                return Err(Status::unauthenticated("invalid session token"));
            }
            match name.as_str() {
                "sb-fwdfail" => return Err(Status::internal(format!("bad token {token} {SENTINEL}"))),
                "sb-hang" => std::future::pending::<()>().await,
                _ => {}
            }
        }
        // PR 13: an SSH target sends the server's handshake (in three frames), then echoes.
        let mut prelude = Vec::new();
        if ssh {
            match name.as_str() {
                "sb-direct-denied" => return Err(Status::permission_denied(SENTINEL)),
                "sb-routed" if routed => return Err(Status::unavailable("")),
                _ => {}
            }
            let key = if name == "sb-wrongkey" { KEY_B } else { KEY_A };
            prelude = vec![[BANNER, &kexinit()].concat(), kex_reply(31, &ed25519_blob(key)), newkeys()];
        } else {
            match port {
                9000 => return Err(Status::unauthenticated("authorization_token is required")),
                9001 => return Err(Status::not_found(format!("sandbox {SENTINEL} not found"))),
                9002 => return Err(Status::failed_precondition(SENTINEL)),
                9003 => return Err(Status::unavailable(SENTINEL)),
                9004 => std::future::pending::<()>().await,
                _ => {}
            }
        }
        let (tx, rx) = tokio::sync::mpsc::channel(16);
        self.forward_streams.fetch_add(1, Ordering::SeqCst);
        let guard = StreamGuard(self.forward_streams.clone());
        tokio::spawn(async move {
            let _guard = guard;
            for d in prelude {
                if tx.send(Ok(TcpForwardFrame { payload: Some(tcp_forward_frame::Payload::Data(d)) })).await.is_err() {
                    return;
                }
            }
            while let Some(Ok(frame)) = input.next().await {
                if let Some(tcp_forward_frame::Payload::Data(d)) = frame.payload
                    && tx
                        .send(Ok(TcpForwardFrame { payload: Some(tcp_forward_frame::Payload::Data(d)) }))
                        .await
                        .is_err()
                {
                    break;
                }
            }
        });
        Ok(Response::new(Box::pin(tokio_stream::wrappers::ReceiverStream::new(rx))))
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

    /// `sso*` providers live in workspace `team` with type `Corp-SSO` and a
    /// platform profile; others are an anthropic provider.
    async fn get_provider(
        &self,
        req: tonic::Request<GetProviderRequest>,
    ) -> Result<Response<ProviderResponse>, Status> {
        self.provider_calls.fetch_add(1, SeqCst);
        if let Some(gate) = &self.provider_gate {
            gate.notified().await;
        }
        let req = req.into_inner();
        if req.name.starts_with("sso") {
            self.provider_gets.lock().unwrap().push(req.clone());
            drop(self.provider_get_gate.0.acquire().await.unwrap());
            let id = self.provider_ids.lock().unwrap().get(&req.name).cloned().unwrap_or(format!("id-{}", req.name));
            let provider = Provider {
                metadata: Some(ObjectMeta { name: req.name, workspace: "team".into(), id, ..Default::default() }),
                r#type: "Corp-SSO".into(),
                profile_workspace: String::new(),
                credentials: [("SSO_TOKEN".to_owned(), "fake-sso-credential".to_owned())].into(),
                ..Default::default()
            };
            return Ok(Response::new(ProviderResponse { provider: Some(provider), ..Default::default() }));
        }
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
        self.configure_gate.0.acquire().await.unwrap().forget();
        if req.provider == "sso-deny" {
            return Err(Status::permission_denied(format!("denied {SENTINEL}")));
        }
        let token = req.material.get("refresh_token").cloned().unwrap_or_default();
        self.events.lock().unwrap().push(("configure", token));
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

    /// Workspace `team` sees a workspace and a platform `corp-sso` profile; the
    /// workspace one points `access_token` at another token URL.
    async fn list_provider_profiles(
        &self,
        req: tonic::Request<ListProviderProfilesRequest>,
    ) -> Result<Response<ListProviderProfilesResponse>, Status> {
        let req = req.into_inner();
        let mut profiles = Vec::new();
        if is_workspace(&req.workspace_scope, "team") {
            let issuer = self.issuer.lock().unwrap().clone();
            let access = self.token_url_override.lock().unwrap().clone().unwrap_or_else(|| format!("{issuer}/token"));
            profiles.push(sso_profile("workspace", &issuer, "https://wrong.example.test/token"));
            profiles.push(sso_profile("platform", &issuer, &access));
        }
        Ok(Response::new(ListProviderProfilesResponse { profiles, next_page_token: String::new() }))
    }

    /// `sso-rotate-fails` reports an error status whose text echoes a value;
    /// `sso-rotate-refused` and `sso-rotate-lost` fail the call itself;
    /// `sso-rotate-empty` answers without a status, and
    /// `sso-rotate-status-{s}` with status `s`.
    async fn rotate_provider_credential(
        &self,
        req: tonic::Request<RotateProviderCredentialRequest>,
    ) -> Result<Response<RotateProviderCredentialResponse>, Status> {
        let req = req.into_inner();
        self.rotate_gate.0.acquire().await.unwrap().forget();
        self.events.lock().unwrap().push(("rotate", req.provider.clone()));
        match req.provider.as_str() {
            "sso-rotate-refused" => return Err(Status::failed_precondition(format!("refused {SENTINEL}"))),
            "sso-rotate-lost" => return Err(Status::unavailable(format!("connection lost {SENTINEL}"))),
            "sso-rotate-empty" => return Ok(Response::new(RotateProviderCredentialResponse { status: None })),
            _ => {}
        }
        let status = if let Some(s) = req.provider.strip_prefix("sso-rotate-status-") {
            ProviderCredentialRefreshStatus { status: s.into(), ..Default::default() }
        } else if req.provider == "sso-rotate-fails" {
            ProviderCredentialRefreshStatus {
                status: "error".into(),
                last_error: format!("boom {SENTINEL}"),
                ..Default::default()
            }
        } else {
            ProviderCredentialRefreshStatus { status: "refreshed".into(), ..Default::default() }
        };
        self.rotates.lock().unwrap().push(req);
        Ok(Response::new(RotateProviderCredentialResponse { status: Some(status) }))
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
    state: AppState,
}

async fn harness(read_only: bool) -> Harness {
    harness_with(read_only, Updates::new(None)).await
}

async fn harness_with(read_only: bool, updates: Updates) -> Harness {
    harness_full(read_only, updates, test_fake(), ModelDiscovery::new(vec![])).await
}

/// The redirect URI the harness gives browser sign-in unless a test asks for none.
const OAUTH_REDIRECT: &str = "http://127.0.0.1:8787/callback";

/// The harness's own fake gateway, whose `Health` reports version `test`.
fn test_fake() -> FakeGateway {
    FakeGateway { version: "test".into(), ..Default::default() }
}

async fn harness_with_oauth(read_only: bool, updates: Updates, oauth_redirect: Option<&str>) -> Harness {
    harness_with_docker(read_only, updates, oauth_redirect, None).await
}

async fn harness_with_docker(
    read_only: bool,
    updates: Updates,
    oauth_redirect: Option<&str>,
    docker: Option<Docker>,
) -> Harness {
    harness_on(read_only, updates, test_fake(), ModelDiscovery::new(vec![]), true, oauth_redirect, docker).await
}

/// A gateway from before `SandboxUpdates`: only the `OpenShell` service.
async fn harness_without_sandbox_updates() -> Harness {
    harness_on(false, Updates::new(None), test_fake(), ModelDiscovery::new(vec![]), false, Some(OAUTH_REDIRECT), None)
        .await
}

async fn harness_full(read_only: bool, updates: Updates, fake: FakeGateway, models: ModelDiscovery) -> Harness {
    harness_on(read_only, updates, fake, models, true, Some(OAUTH_REDIRECT), None).await
}

/// Serves `fake` on an ephemeral loopback port.
async fn serve_fake(fake: FakeGateway) -> SocketAddr {
    serve_fake_with(fake, true).await
}

/// Serves `fake`; without the `SandboxUpdates` service unless `with_sandbox_updates`.
async fn serve_fake_with(fake: FakeGateway, with_sandbox_updates: bool) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = OpenShellServer::new(fake.clone());
    let updates_server = with_sandbox_updates.then(|| SandboxUpdatesServer::new(fake.clone()));
    let discovery_server = ServiceDiscoveryServer::new(fake);
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(server)
            .add_optional_service(updates_server)
            .add_service(discovery_server)
            .serve_with_incoming(TcpListenerStream::new(listener))
            .await
            .unwrap();
    });
    addr
}

/// A second fake gateway whose `Health` reports `version`.
async fn spawn_fake(version: &str) -> SocketAddr {
    serve_fake(FakeGateway { version: version.into(), ..Default::default() }).await
}

async fn harness_on(
    read_only: bool,
    updates: Updates,
    fake: FakeGateway,
    models: ModelDiscovery,
    with_sandbox_updates: bool,
    oauth_redirect: Option<&str>,
    docker: Option<Docker>,
) -> Harness {
    let addr = serve_fake_with(fake.clone(), with_sandbox_updates).await;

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
    let state = AppState::new(Inner {
        gateways: Gateways::new(Registry::new(dir.path()), Duration::from_secs(5)),
        audit: audit.clone(),
        docker,
        gateway_logs: LogSource::Files(dir.path().join("logs")),
        read_only,
        csrf_token: CSRF.into(),
        allowed_hosts: state::allowed_hosts(HOST.parse::<SocketAddr>().unwrap(), &[]),
        write_timeout: Duration::from_secs(5),
        updates,
        host_dirs: HostDirs::new(std::slice::from_ref(&root)).unwrap(),
        models,
        forwards: Forwards::new(Duration::from_millis(100)),
        oauth: oauth::Flows::new(oauth_redirect.map(str::to_owned)),
        registry_writer: RegistryWriter::new(dir.path().to_path_buf()),
        credential_locks: Default::default(),
        local_tls_dirs: vec![dir.path().join("local-tls")],
        login_epochs: Default::default(),
    });
    let app = router(state.clone());
    let dir = Arc::new(dir);
    Harness { app, fake, audit, root, _dir: dir.clone(), dir, state }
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

fn delete(path: &str) -> Request<Body> {
    Request::delete(path)
        .header("host", HOST)
        .header("origin", format!("http://{HOST}"))
        .header("x-csrf-token", CSRF)
        .body(Body::empty())
        .unwrap()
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
    assert_eq!(
        body,
        json!({
            "csrf_token": CSRF,
            "read_only": true,
            "model_discovery": false,
            "registry_writable": true,
            "oauth_redirect_uri": "http://127.0.0.1:8787/callback",
        })
    );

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
async fn session_reports_oauth_unavailable() {
    let h = harness_with_oauth(false, Updates::new(None), None).await;
    let (_, body) = send(&h.app, get("/api/session")).await;
    assert_eq!(body["oauth_redirect_uri"], Value::Null);
    assert_eq!(body["registry_writable"], true);
    assert!(h.state.oauth.redirect_uri().is_none());
}

/// Loading the session (any page load) must not touch the CLI configuration.
#[cfg(unix)]
#[tokio::test]
async fn session_changes_nothing_on_disk() {
    use std::time::SystemTime;

    /// Every path under `dir` (and `dir` itself) with its modification time.
    fn snapshot(dir: &std::path::Path) -> Vec<(std::path::PathBuf, SystemTime)> {
        let mut out = vec![(dir.to_path_buf(), std::fs::metadata(dir).unwrap().modified().unwrap())];
        for e in std::fs::read_dir(dir).unwrap() {
            let path = e.unwrap().path();
            if path.is_dir() {
                out.extend(snapshot(&path));
            } else {
                out.push((path.clone(), std::fs::metadata(&path).unwrap().modified().unwrap()));
            }
        }
        out.sort();
        out
    }
    // An old time, so that any change shows whatever the clock resolution.
    let age = |dir: &std::path::Path| {
        std::fs::File::open(dir).unwrap().set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000)).unwrap()
    };

    for read_only in [true, false] {
        let h = harness(read_only).await;
        let root = h.dir.path();
        let gws = root.join("gateways");
        age(&gws);
        age(root);
        let before = snapshot(root);
        let (_, body) = send(&h.app, get("/api/session")).await;
        assert_eq!(body["registry_writable"], true, "read_only: {read_only}");
        assert_eq!(snapshot(root), before, "existing gateways/, read_only: {read_only}");

        std::fs::remove_dir_all(&gws).unwrap();
        age(root);
        let before = snapshot(root);
        let (_, body) = send(&h.app, get("/api/session")).await;
        assert_eq!(body["registry_writable"], true, "read_only: {read_only}");
        assert_eq!(snapshot(root), before, "no gateways/, read_only: {read_only}");
    }
}

#[cfg(unix)]
#[tokio::test]
async fn session_reports_a_read_only_registry() {
    use std::os::unix::fs::PermissionsExt;
    let h = harness(false).await;
    let gws = h.dir.path().join("gateways");
    std::fs::set_permissions(&gws, std::fs::Permissions::from_mode(0o555)).unwrap();
    let root = std::fs::write(gws.join(".root-probe"), b"x").is_ok();
    let (_, body) = send(&h.app, get("/api/session")).await;
    std::fs::set_permissions(&gws, std::fs::Permissions::from_mode(0o755)).unwrap();
    if root {
        eprintln!("skipped: running with permission overrides (root)");
        return;
    }
    assert_eq!(body["registry_writable"], false);
    let (_, body) = send(&h.app, get("/api/session")).await;
    assert_eq!(body["registry_writable"], true, "checked on every call");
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

// ---- Provider OAuth authorize (PR 11) ----

const CODE: &str = "fake-code";
const CLIENT_ID: &str = "openshell-provider";

/// A fake issuer whose discovery the `sso*` providers' profile matches.
async fn sso_harness(read_only: bool) -> (Harness, FakeIssuer) {
    let h = harness(read_only).await;
    let iss = FakeIssuer::start().await;
    *h.fake.issuer.lock().unwrap() = iss.issuer.clone();
    (h, iss)
}

async fn authorize(h: &Harness, provider: &str, ws: &str, key: &str, issuer: &str) -> (StatusCode, Value) {
    let body = json!({"credential_key": key, "issuer": issuer, "client_id": CLIENT_ID});
    send(&h.app, post(&format!("/api/gw/fake/providers/{provider}/oauth-authorize?workspace={ws}"), body)).await
}

fn url_query(url: &str) -> std::collections::HashMap<String, String> {
    url::Url::parse(url).unwrap().query_pairs().into_owned().collect()
}

async fn flow_status(h: &Harness, id: &str) -> Value {
    let (status, body) = send(&h.app, get(&format!("/api/oauth/flows/{id}"))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body
}

/// Audit entries of the provider authorization's own method.
fn authorize_entries(h: &Harness) -> Vec<Value> {
    h.audit.tail(100).into_iter().filter(|e| e["method"] == "ProviderOAuthAuthorize").collect()
}

#[tokio::test]
async fn authorize_start_returns_an_issuer_url() {
    let (h, iss) = sso_harness(false).await;
    let (status, body) = authorize(&h, "sso", "team", "access_token", &iss.issuer).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let keys: Vec<&String> = body.as_object().unwrap().keys().collect();
    assert_eq!(keys, ["authorize_url", "credential_key", "flow_id"]);
    assert_eq!(body["credential_key"], "SSO_TOKEN", "the key the backend resolved, not the one given");
    let url = url::Url::parse(body["authorize_url"].as_str().unwrap()).unwrap();
    assert_eq!(format!("http://{}", url.host_str().unwrap()) + &format!(":{}", url.port().unwrap()), iss.issuer);
    assert!(!url.as_str().contains("fixed="), "the endpoint's query is stripped");
    let q = url_query(url.as_str());
    assert_eq!(q["response_type"], "code");
    assert_eq!(q["client_id"], CLIENT_ID);
    assert_eq!(q["redirect_uri"], "http://127.0.0.1:8787/callback");
    assert_eq!(q["scope"], "openid offline_access");
    assert_eq!(q["code_challenge_method"], "S256");
    assert!(!q["state"].is_empty());
    let flow = flow_status(&h, body["flow_id"].as_str().unwrap()).await;
    assert_eq!(flow, json!({"status": "pending"}));
    let entry = h.audit.tail(1).pop().unwrap();
    assert_eq!(entry["method"], "ProviderOAuthAuthorize");
    assert_eq!(entry["workspace"], "team");
    assert_eq!(entry["target"], json!({"provider": "sso", "credential_key": "access_token", "step": "start"}));
    assert_eq!(entry["result"], "ok");
    let get = h.fake.provider_gets.lock().unwrap()[0].clone();
    assert!(
        get.workspace_scope
            .is_some_and(|w| w.selection == Some(workspace_selector::Selection::Workspace("team".into())))
    );
}

#[tokio::test]
async fn token_url_mismatch_is_refused_before_any_redirect() {
    let (h, iss) = sso_harness(false).await;
    let (status, body) = authorize(&h, "sso", "team", "other_idp", &iss.issuer).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "the issuer's discovered token endpoint does not match the profile refresh token URL");
    assert!(body.get("authorize_url").is_none());
    assert!(iss.token_requests().is_empty());
    let entry = h.audit.tail(1).pop().unwrap();
    assert_eq!(entry["target"]["step"], "start");
    assert_eq!(entry["result"], "Error");
}

#[tokio::test]
async fn ambiguous_key_is_refused_before_discovery() {
    let (h, _iss) = sso_harness(false).await;
    // Nothing listens there: discovery would answer 502.
    let (status, body) = authorize(&h, "sso", "team", "SHARED", "http://127.0.0.1:9").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        body["error"],
        "ambiguous credential 'SHARED' matches both 'shared_a' and 'SHARED' in profile 'corp-sso'"
    );
}

#[tokio::test]
async fn platform_provider_uses_the_platform_profile() {
    let (h, iss) = sso_harness(false).await;
    // The workspace profile names wrong.example.test; a platform provider never uses it.
    let (status, body) = authorize(&h, "sso", "team", "access_token", &iss.issuer).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn a_new_start_cancels_a_pending_flow_for_the_same_credential() {
    let (h, iss) = sso_harness(false).await;
    let (sa, a) = authorize(&h, "sso", "team", "access_token", &iss.issuer).await;
    let (sb, b) = authorize(&h, "sso", "team", "SSO_TOKEN", &iss.issuer).await;
    assert_eq!((sa, sb), (StatusCode::OK, StatusCode::OK));
    assert_eq!(flow_status(&h, a["flow_id"].as_str().unwrap()).await, json!({"status": "cancelled"}));
    assert_eq!(flow_status(&h, b["flow_id"].as_str().unwrap()).await, json!({"status": "pending"}));
    let outcomes: Vec<Value> =
        authorize_entries(&h).into_iter().filter(|e| e["target"]["step"] == "complete").collect();
    assert_eq!(outcomes.len(), 1, "{outcomes:?}");
    assert_eq!(outcomes[0]["error"], oauth::CANCELLED_TEXT);
    assert_eq!(outcomes[0]["target"]["credential_key"], "access_token");

    let (sc, _) = authorize(&h, "sso", "team", "user-token", &iss.issuer).await;
    assert_eq!(sc, StatusCode::OK);
    assert_eq!(flow_status(&h, b["flow_id"].as_str().unwrap()).await, json!({"status": "pending"}));
}

#[tokio::test]
async fn authorize_is_refused_in_read_only_mode() {
    let (h, iss) = sso_harness(true).await;
    let (status, body) = authorize(&h, "sso", "team", "access_token", &iss.issuer).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "the WebUI runs in read-only mode");
    assert!(h.fake.provider_gets.lock().unwrap().is_empty());
    assert!(iss.token_requests().is_empty());
    assert!(h.audit.tail(10).is_empty());
}

#[tokio::test]
async fn authorize_start_refusals() {
    let (h, iss) = sso_harness(false).await;
    let (status, body) = authorize(&h, "sso", "*", "access_token", &iss.issuer).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("pick one workspace: provider refresh is per workspace"))
    );
    let (status, body) = authorize(&h, "sso", "team", "access_token", "http://sso.example.test").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body["error"].as_str().unwrap().starts_with("OIDC issuer "), "{body}");
    let req = json!({"credential_key": "access_token", "issuer": iss.issuer, "client_id": "  "});
    let (status, body) = send(&h.app, post("/api/gw/fake/providers/sso/oauth-authorize?workspace=team", req)).await;
    assert_eq!((status, body["error"].as_str()), (StatusCode::BAD_REQUEST, Some("client id is required")));
    let (status, body) = authorize(&h, "sso", "team", "confidential", &iss.issuer).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        body["error"],
        "browser authorization for a public client cannot supply required material 'client_secret'"
    );

    let no_csrf = Request::post("/api/gw/fake/providers/sso/oauth-authorize?workspace=team")
        .header("host", HOST)
        .header("origin", format!("http://{HOST}"))
        .body(Body::from(
            json!({"credential_key": "access_token", "issuer": iss.issuer, "client_id": CLIENT_ID}).to_string(),
        ))
        .unwrap();
    assert_eq!(send(&h.app, no_csrf).await.0, StatusCode::FORBIDDEN);

    let h2 = harness_with_oauth(false, Updates::new(None), None).await;
    *h2.fake.issuer.lock().unwrap() = iss.issuer.clone();
    let (status, body) = authorize(&h2, "sso", "team", "access_token", &iss.issuer).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "browser sign-in needs the WebUI on a loopback address");
    assert!(h2.fake.provider_gets.lock().unwrap().is_empty());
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

/// Registers another gateway in the harness's CLI config directory.
fn add_gateway(h: &Harness, name: &str, meta: Value) {
    let dir = h.dir.path().join("gateways").join(name);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("metadata.json"), meta.to_string()).unwrap();
}

/// The fake gateway's endpoint, for more registry entries that point at it.
fn fake_endpoint(h: &Harness) -> String {
    let meta: Value =
        serde_json::from_slice(&std::fs::read(h.dir.path().join("gateways/fake/metadata.json")).unwrap()).unwrap();
    meta["gateway_endpoint"].as_str().unwrap().to_owned()
}

fn row<'a>(r: &'a Value, name: &str) -> &'a Value {
    r["gateways"].as_array().unwrap().iter().find(|g| g["name"] == name).unwrap()
}

#[tokio::test]
async fn a_hanging_gateway_does_not_block_the_others() {
    let h = harness(false).await;
    // Accepts TCP and never answers; the accepted sockets stay open.
    let hang = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let hang_addr = hang.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut held = Vec::new();
        for s in hang.incoming() {
            held.push(s);
        }
    });
    add_gateway(&h, "hang", json!({ "gateway_endpoint": format!("http://{hang_addr}") }));
    add_gateway(&h, "oidc-gw", json!({ "gateway_endpoint": fake_endpoint(&h), "auth_mode": "oidc" }));

    let gws = Gateways::new(Registry::new(h.dir.path()), Duration::from_secs(5));
    let t = std::time::Instant::now();
    let r = diagnostics::collect(&gws, None, Duration::from_millis(500)).await.unwrap();
    assert!(t.elapsed() < Duration::from_millis(1500), "took {:?}", t.elapsed());
    let r = serde_json::to_value(&r).unwrap();

    let fake = row(&r, "fake");
    assert_eq!(fake["health"], "ok");
    assert!(fake["latency_ms"].is_u64());
    let hung = row(&r, "hang");
    assert_eq!(hung["health"], "error");
    assert_eq!(hung["error"], "timed out");
    assert!(hung.get("latency_ms").is_none());
    let oidc = row(&r, "oidc-gw");
    assert_eq!(oidc["health"], "ok", "Health needs no bearer");
    assert_eq!(oidc["oidc_token"], json!({"state": "missing"}));
    assert_eq!(oidc["login_prompt_required"], false);
    assert_eq!(r["docker"]["available"], false);
}

#[tokio::test]
async fn diagnostics_without_docker() {
    let h = harness(false).await;
    let (status, body) = send(&h.app, get("/api/diagnostics")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["docker"], json!({"available": false, "error": "docker CLI not found on the WebUI's PATH"}));
    let mut row = body["gateways"][0].clone();
    assert!(row["latency_ms"].is_u64(), "{row}");
    row["latency_ms"] = json!(0);
    assert_eq!(
        row,
        json!({"name": "fake", "auth_mode": "plaintext", "health": "ok", "latency_ms": 0,
               "oidc_token": null, "login_prompt_required": false})
    );
}

#[tokio::test]
async fn diagnostics_never_returns_token_strings() {
    let h = harness(false).await;
    add_gateway(&h, "oidc-gw", json!({ "gateway_endpoint": fake_endpoint(&h), "auth_mode": "oidc" }));
    let dir = h.dir.path().join("gateways/oidc-gw");
    std::fs::write(
        dir.join("oidc_token.json"),
        json!({"access_token": SENTINEL, "refresh_token": "SENTINEL-refresh", "expires_at": 99_999_999_999u64,
               "issuer": "https://idp.test", "client_id": "c"})
        .to_string(),
    )
    .unwrap();
    std::fs::write(dir.join("oidc_login_prompt_required"), "").unwrap();

    let res = h.app.clone().oneshot(get("/api/diagnostics")).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let text = String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(!text.contains(SENTINEL) && !text.contains("SENTINEL-refresh"), "{text}");
    let body: Value = serde_json::from_str(&text).unwrap();
    let r = row(&body, "oidc-gw");
    assert_eq!(r["oidc_token"], json!({"state": "valid", "expires_at": "5138-11-16T09:46:39Z"}));
    assert_eq!(r["login_prompt_required"], true);

    std::fs::write(dir.join("oidc_token.json"), "{}").unwrap();
    let (_, body) = send(&h.app, get("/api/diagnostics")).await;
    assert_eq!(row(&body, "oidc-gw")["oidc_token"], json!({"state": "no_access_token"}));
    assert!(h.audit.tail(10).is_empty(), "diagnostics is a read and is not audited");
}

// ---- Gateway registry (add, remove, set as CLI default) ----

fn audit_text(h: &Harness) -> String {
    std::fs::read_to_string(h.dir.path().join("audit.jsonl")).unwrap_or_default()
}

fn audit_lines(h: &Harness) -> Vec<Value> {
    audit_text(h).lines().map(|l| serde_json::from_str(l).unwrap()).collect()
}

/// Every file under `dir`, concatenated (lossy), for leak checks.
fn all_file_text(dir: &std::path::Path) -> String {
    let mut out = String::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else {
                out.push_str(&p.display().to_string());
                out.push_str(&String::from_utf8_lossy(&std::fs::read(&p).unwrap_or_default()));
            }
        }
    }
    out
}

fn gw_path(h: &Harness, name: &str) -> std::path::PathBuf {
    h.dir.path().join("gateways").join(name)
}

fn active(h: &Harness) -> Option<String> {
    std::fs::read_to_string(h.dir.path().join("active_gateway")).ok().map(|s| s.trim().to_owned())
}

const UNREACHABLE: &str = registry_ops::UNREACHABLE;

#[tokio::test]
async fn add_plaintext_gateway_lists_it_and_is_reachable() {
    let h = harness(false).await;
    let second = spawn_fake("second").await;
    let (status, body) = send(
        &h.app,
        post("/api/gateways", json!({"mode": "plaintext", "endpoint": format!("http://{second}"), "name": "second"})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["reachable"], true);
    assert!(body.get("warning").is_none());
    assert_eq!(body["gateway"]["name"], "second");
    assert_eq!(body["gateway"]["auth_mode"], "plaintext");
    let (_, list) = send(&h.app, get("/api/gateways")).await;
    assert!(list.as_array().unwrap().iter().any(|g| g["name"] == "second"));
    let (status, health) = send(&h.app, get("/api/gw/second/health")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(health["version"], "second");
    assert_eq!(active(&h).as_deref(), Some("second"));
}

#[tokio::test]
async fn unreachable_gateway_is_added_with_a_warning() {
    let h = harness(false).await;
    let (status, body) = send(
        &h.app,
        post("/api/gateways", json!({"mode": "plaintext", "endpoint": "http://127.0.0.1:1", "name": "down"})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["reachable"], false);
    assert_eq!(body["warning"], UNREACHABLE);
    let (_, list) = send(&h.app, get("/api/gateways")).await;
    assert!(list.as_array().unwrap().iter().any(|g| g["name"] == "down"));
    let line = audit_lines(&h).pop().unwrap();
    assert_eq!(line["method"], "GatewayAdd");
    assert_eq!(line["result"], "ok");
}

#[tokio::test]
async fn add_existing_name_is_conflict() {
    let h = harness(false).await;
    let before = std::fs::read(gw_path(&h, "fake").join("metadata.json")).unwrap();
    let (status, body) = send(
        &h.app,
        post("/api/gateways", json!({"mode": "plaintext", "endpoint": "http://127.0.0.1:1", "name": "fake"})),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"], RegistryWriteError::Exists.text());
    assert_eq!(std::fs::read(gw_path(&h, "fake").join("metadata.json")).unwrap(), before);
}

#[tokio::test]
async fn ssh_and_edge_are_refused_with_cli_text() {
    let h = harness(false).await;
    let (status, body) = send(&h.app, post("/api/gateways", json!({"mode": "mtls", "endpoint": "ssh://u@h:22"}))).await;
    assert_eq!((status, body["error"].as_str()), (StatusCode::BAD_REQUEST, Some(endpoint::SSH_UNSUPPORTED)));
    let (status, body) =
        send(&h.app, post("/api/gateways", json!({"mode": "cloudflare_jwt", "endpoint": "https://gw.test"}))).await;
    assert_eq!((status, body["error"].as_str()), (StatusCode::BAD_REQUEST, Some(registry_ops::EDGE_UNSUPPORTED)));
    let (status, body) = send(&h.app, post("/api/gateways", json!({"mode": "plaintext", "endpoint": 7}))).await;
    assert_eq!((status, body["error"].as_str()), (StatusCode::BAD_REQUEST, Some(registry_ops::INVALID_BODY)));
}

#[tokio::test]
async fn endpoint_credentials_never_reach_response_disk_or_audit() {
    let h = harness(false).await;
    for endpoint in ["https://alice:hunter2@gw.test", "alice:hunter2@gw.test"] {
        let (status, body) = send(&h.app, post("/api/gateways", json!({"mode": "mtls", "endpoint": endpoint}))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], endpoint::CREDENTIALS_IN_URL);
        let text = body.to_string();
        assert!(!text.contains("hunter2") && !text.contains("alice"), "{text}");
    }
    let disk = all_file_text(h.dir.path());
    assert!(!disk.contains("hunter2") && !disk.contains("alice"));
    assert!(!gw_path(&h, "gw.test").exists());
}

#[tokio::test]
async fn endpoint_with_path_or_query_is_refused() {
    let h = harness(false).await;
    for endpoint in ["https://gw.test/x", "https://gw.test?token=SENTINEL"] {
        let (status, body) = send(&h.app, post("/api/gateways", json!({"mode": "mtls", "endpoint": endpoint}))).await;
        assert_eq!((status, body["error"].as_str()), (StatusCode::BAD_REQUEST, Some(endpoint::PATH_IN_URL)));
        assert!(!body.to_string().contains("SENTINEL"));
    }
    assert!(!audit_text(&h).contains("SENTINEL"));
    assert!(!gw_path(&h, "gw.test").exists());
}

#[tokio::test]
async fn ipv6_loopback_is_named_openshell() {
    let h = harness(false).await;
    let (status, body) =
        send(&h.app, post("/api/gateways", json!({"mode": "plaintext", "endpoint": "http://[::1]:1"}))).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["gateway"]["name"], "openshell");
    assert_eq!(body["gateway"]["local"], true);
    assert_eq!(body["gateway"]["endpoint"], "http://[::1]:1");
}

#[tokio::test]
async fn traversal_names_are_refused_before_io() {
    let h = harness(false).await;
    std::fs::write(h.dir.path().join("root.txt"), "sentinel").unwrap();
    for name in ["../evil", "a/b", "..", "."] {
        let (status, body) = send(
            &h.app,
            post("/api/gateways", json!({"mode": "plaintext", "endpoint": "http://127.0.0.1:1", "name": name})),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{name}");
        assert_eq!(body["error"], RegistryWriteError::InvalidName.text(), "{name}");
    }
    for path in ["/api/gateways/%2E%2E", "/api/gateways/..%2Fx", "/api/gateways/..%2F..%2Froot.txt"] {
        let (status, body) = send(&h.app, delete(path)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}");
        assert_eq!(body["error"], RegistryWriteError::InvalidName.text(), "{path}");
        let (status, _) = send(&h.app, post(&format!("{path}/default"), json!({}))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}/default");
    }
    assert!(h.dir.path().join("root.txt").is_file());
    assert!(gw_path(&h, "fake").join("metadata.json").is_file());
    assert!(!h.dir.path().join("evil").exists());
    assert!(audit_text(&h).is_empty(), "refused requests are not audited");
}

#[tokio::test]
async fn mtls_local_bundle_missing_key_leaves_no_entry() {
    let h = harness(false).await;
    let local = h.dir.path().join("local-tls");
    std::fs::create_dir_all(local.join("client")).unwrap();
    std::fs::write(local.join("ca.crt"), "fake-ca").unwrap();
    std::fs::write(local.join("client/tls.crt"), "fake-cert").unwrap();
    let (status, body) =
        send(&h.app, post("/api/gateways", json!({"mode": "mtls", "endpoint": "https://127.0.0.1:17670"}))).await;
    assert_eq!((status, body["error"].as_str()), (StatusCode::BAD_REQUEST, Some(registry_ops::NO_TLS)));
    assert!(!gw_path(&h, "openshell").exists());
    assert_eq!(active(&h), None);
}

#[tokio::test]
async fn remove_and_set_default_round_trip() {
    let h = harness(false).await;
    let (status, body) = send(&h.app, post("/api/gateways/fake/default", json!({}))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["active"], "fake");
    assert_eq!(active(&h).as_deref(), Some("fake"));
    let (status, _) = send(&h.app, delete("/api/gateways/fake")).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(active(&h), None);
    assert!(!gw_path(&h, "fake").exists());
    let (_, list) = send(&h.app, get("/api/gateways")).await;
    assert_eq!(list, json!([]));
    let (status, body) = send(&h.app, delete("/api/gateways/fake")).await;
    assert_eq!((status, body["error"].as_str()), (StatusCode::NOT_FOUND, Some(RegistryWriteError::NotFound.text())));
    let (status, _) = send(&h.app, post("/api/gateways/fake/default", json!({}))).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn remove_then_readd_redials() {
    let h = harness(false).await;
    let (_, health) = send(&h.app, get("/api/gw/fake/health")).await;
    assert_eq!(health["version"], "test");
    let (status, _) = send(&h.app, delete("/api/gateways/fake")).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let second = spawn_fake("v2").await;
    let (status, _) = send(
        &h.app,
        post("/api/gateways", json!({"mode": "plaintext", "endpoint": format!("http://{second}"), "name": "fake"})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (_, health) = send(&h.app, get("/api/gw/fake/health")).await;
    assert_eq!(health["version"], "v2");
}

#[tokio::test]
async fn concurrent_add_and_remove_leave_no_half_entry() {
    let h = harness(false).await;
    for _ in 0..20 {
        let add = send(
            &h.app,
            post("/api/gateways", json!({"mode": "plaintext", "endpoint": "http://127.0.0.1:1", "name": "race"})),
        );
        let remove = send(&h.app, delete("/api/gateways/race"));
        let ((a, _), (r, _)) = tokio::join!(add, remove);
        assert!(matches!(a, StatusCode::CREATED | StatusCode::CONFLICT), "{a}");
        assert!(matches!(r, StatusCode::NO_CONTENT | StatusCode::NOT_FOUND), "{r}");
        let dir = gw_path(&h, "race");
        assert!(!dir.exists() || dir.join("metadata.json").is_file(), "half entry");
    }
}

#[cfg(unix)]
#[tokio::test]
async fn diagnostics_never_returns_docker_host_secrets() {
    const PARTS: [&str; 4] = ["SENTINEL-user", "SENTINEL-pass", "SENTINEL-query", "SENTINEL-fragment"];
    // A docker CLI that fails and repeats its DOCKER_HOST, as the real one
    // does. A child `sh` writes it, so no write handle can be inherited by
    // another test's fork ("Text file busy").
    let dir = tempfile::tempdir().unwrap();
    let bin = dir.path().join("docker");
    let body = "#!/bin/sh\necho \"$DOCKER_HOST\"\necho \"cannot connect to $DOCKER_HOST\" >&2\nexit 1\n";
    let status = std::process::Command::new("/bin/sh")
        .args(["-c", r#"printf '%s' "$1" > "$2" && chmod 755 "$2""#, "sh", body])
        .arg(&bin)
        .status()
        .unwrap();
    assert!(status.success());

    let hidden = "(set to a value the WebUI does not show)";
    for (host, shown) in [
        (
            "tcp://SENTINEL-user:SENTINEL-pass@docker.test:2376/?t=SENTINEL-query#SENTINEL-fragment",
            "tcp://docker.test:2376",
        ),
        ("ssh://SENTINEL-user:SENTINEL-pass@docker.test?t=SENTINEL-query#SENTINEL-fragment", "ssh://docker.test"),
        ("unix:///run/docker.sock?t=SENTINEL-query#SENTINEL-fragment", "unix:///run/docker.sock"),
        ("https://SENTINEL-user:SENTINEL-pass@docker.test?t=SENTINEL-query#SENTINEL-fragment", hidden),
        ("SENTINEL-user SENTINEL-pass ?SENTINEL-query#SENTINEL-fragment", hidden),
    ] {
        let docker = Docker::with_bin(bin.to_str().unwrap(), Some(host.into()));
        let h = harness_with_docker(false, Updates::new(None), None, Some(docker)).await;
        let res = h.app.clone().oneshot(get("/api/diagnostics")).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let text = String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
        for part in PARTS {
            assert!(!text.contains(part), "{part} in {text}");
        }
        let body: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            body["docker"],
            json!({"available": false, "docker_host": shown, "error": "docker info failed (exit status 1)"})
        );
    }
}

#[tokio::test]
async fn sandbox_watch_still_returns_http_errors_when_open_fails() {
    let h = harness(false).await;
    let (status, body) = send(&h.app, get("/api/gw/fake/sandboxes/sb/watch?status=1")).await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED, "{body}");
    assert_eq!(body["code"], "Unimplemented");
}

// ---- Port forwarding ----

fn tcp_req(sandbox: &str, port: u16, local: u16) -> StartForward {
    StartForward {
        gw: "fake".into(),
        workspace: Workspace::Named("default".into()),
        sandbox: sandbox.into(),
        target: Target::Tcp { host: "127.0.0.1".into(), port },
        local_port: local,
    }
}

/// Polls `f` every 20 ms for at most 2 s.
async fn eventually(f: impl Fn() -> bool) {
    eventually_within(Duration::from_secs(2), f).await;
}

/// Polls `f` every 20 ms for at most `within`.
async fn eventually_within(within: Duration, f: impl Fn() -> bool) {
    let deadline = Instant::now() + within;
    while !f() {
        assert!(Instant::now() < deadline, "condition not met within {within:?}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Polls `connect` every 20 ms; the first refusal must come within 1 s.
async fn refused_within_1s(addr: &str) {
    let deadline = Instant::now() + Duration::from_secs(1);
    while !refused(addr).await {
        assert!(Instant::now() < deadline, "{addr} still accepts connections after 1 s");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn refused(addr: &str) -> bool {
    tokio::net::TcpStream::connect(addr).await.is_err()
}

/// Polls until `addr` refuses connections; panics after 2 s.
async fn eventually_refused(addr: &str) {
    let deadline = Instant::now() + Duration::from_secs(2);
    while !refused(addr).await {
        assert!(Instant::now() < deadline, "{addr} still accepts connections");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Writes `data`, half-closes, and reads everything back concurrently.
async fn round_trip(addr: &str, data: Vec<u8>) -> Vec<u8> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let sock = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (mut r, mut w) = sock.into_split();
    let writer = tokio::spawn(async move {
        w.write_all(&data).await.unwrap();
        w.shutdown().await.unwrap();
    });
    let mut got = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), r.read_to_end(&mut got)).await.unwrap().unwrap();
    writer.await.unwrap();
    got
}

/// Sends `msg` on an open connection and reads the same number of bytes back.
async fn echo(sock: &mut tokio::net::TcpStream, msg: &[u8]) -> Vec<u8> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    sock.write_all(msg).await.unwrap();
    let mut buf = vec![0u8; msg.len()];
    tokio::time::timeout(Duration::from_secs(2), sock.read_exact(&mut buf)).await.unwrap().unwrap();
    buf
}

/// Whether the socket reaches EOF (or an error) within `within`.
async fn reads_eof(sock: &mut tokio::net::TcpStream, within: Duration) -> bool {
    use tokio::io::AsyncReadExt;
    let mut buf = [0u8; 1024];
    let deadline = Instant::now() + within;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(left, sock.read(&mut buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) => return true,
            Ok(Ok(_)) => continue,
            Err(_) => return false,
        }
    }
}

#[tokio::test]
async fn a_forward_relays_bytes_both_ways_and_half_closes() {
    let h = harness(false).await;
    let f = h.state.forwards.start(h.state.clone(), tcp_req("sb", 8080, 0)).await.unwrap();
    let data: Vec<u8> = (0..200 * 1024).map(|i| (i % 251) as u8).collect();
    assert_eq!(round_trip(&f.local_addr, data.clone()).await, data);
    let inits = h.fake.forward_inits.lock().unwrap().clone();
    assert_eq!(
        inits,
        vec![TcpForwardInit {
            sandbox: "sb".into(),
            workspace: "default".into(),
            service_id: "webui-forward:sb:127.0.0.1:8080".into(),
            target: Some(tcp_forward_init::Target::Tcp(TcpRelayTarget { host: "127.0.0.1".into(), port: 8080 })),
            authorization_token: String::new(),
        }]
    );
    round_trip(&f.local_addr, b"x".to_vec()).await;
    assert_eq!(h.fake.forward_inits.lock().unwrap().len(), 2, "one init per connection");
    assert_eq!(h.fake.ssh_sessions.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn forward_info_has_the_contract_shape() {
    let h = harness(false).await;
    let f = h.state.forwards.start(h.state.clone(), tcp_req("sb", 8080, 0)).await.unwrap();
    let v = serde_json::to_value(&f).unwrap();
    let keys: HashSet<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
    assert_eq!(keys, ["id", "gw", "workspace", "sandbox", "target", "local_addr", "created_at", "connections"].into());
    assert_eq!(v["target"], json!({"kind":"tcp","target_host":"127.0.0.1","target_port":8080}));
    assert!(f.local_addr.starts_with("127.0.0.1:"), "{}", f.local_addr);
    let mut sock = tokio::net::TcpStream::connect(&f.local_addr).await.unwrap();
    assert_eq!(echo(&mut sock, b"hi").await, b"hi");
    assert_eq!(h.state.forwards.list()[0].connections, 1);
}

#[tokio::test]
async fn local_port_zero_or_absent_binds_a_free_port() {
    let h = harness(false).await;
    let f = h.state.forwards.start(h.state.clone(), tcp_req("sb", 8080, 0)).await.unwrap();
    let addr: SocketAddr = f.local_addr.parse().unwrap();
    assert_eq!(addr.ip(), std::net::Ipv4Addr::LOCALHOST);
    assert_ne!(addr.port(), 0);
    assert!(tokio::net::TcpStream::connect(addr).await.is_ok());
}

#[tokio::test]
async fn a_busy_local_port_is_409() {
    let h = harness(false).await;
    let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = held.local_addr().unwrap().port();
    let e = h.state.forwards.start(h.state.clone(), tcp_req("sb", 8080, port)).await.unwrap_err();
    assert_eq!((e.status, e.message.as_str()), (StatusCode::CONFLICT, texts::LOCAL_PORT_IN_USE));
    assert!(h.state.forwards.list().is_empty());
}

#[tokio::test]
async fn the_33rd_forward_is_refused() {
    let h = harness(false).await;
    // A long health interval keeps the GetSandbox count exact.
    let fw = Forwards::new(Duration::from_secs(3600));
    let mut ids = Vec::new();
    for _ in 0..32 {
        ids.push(fw.start(h.state.clone(), tcp_req("sb", 8080, 0)).await.unwrap().id);
    }
    let e = fw.start(h.state.clone(), tcp_req("sb", 8080, 0)).await.unwrap_err();
    assert_eq!((e.status, e.message.as_str()), (StatusCode::TOO_MANY_REQUESTS, texts::LIMIT));
    assert_eq!(fw.list().len(), 32);
    assert_eq!(h.fake.get_sandbox_calls.load(Ordering::SeqCst), 32, "no RPC for the refusal");
    fw.stop(&ids[0]).unwrap();
    assert!(fw.start(h.state.clone(), tcp_req("sb", 8080, 0)).await.is_ok());
}

#[tokio::test]
async fn a_sandbox_that_is_missing_not_ready_or_all_workspaces_is_refused() {
    let h = harness(false).await;
    let fw = &h.state.forwards;
    let e = fw.start(h.state.clone(), tcp_req("gone", 8080, 0)).await.unwrap_err();
    assert_eq!((e.status, e.message.as_str()), (StatusCode::NOT_FOUND, "not found"));
    let e = fw.start(h.state.clone(), tcp_req("starting", 8080, 0)).await.unwrap_err();
    assert_eq!((e.status, e.message.as_str()), (StatusCode::CONFLICT, texts::NOT_READY));
    let mut all = tcp_req("sb", 8080, 0);
    all.workspace = Workspace::All;
    let e = fw.start(h.state.clone(), all).await.unwrap_err();
    assert_eq!((e.status, e.message.as_str()), (StatusCode::BAD_REQUEST, texts::ONE_WORKSPACE));
    assert!(fw.list().is_empty());
}

#[tokio::test]
async fn a_client_closing_mid_transfer_leaks_nothing() {
    use tokio::io::AsyncWriteExt;
    let h = harness(false).await;
    let f = h.state.forwards.start(h.state.clone(), tcp_req("sb", 8080, 0)).await.unwrap();
    let mut sock = tokio::net::TcpStream::connect(&f.local_addr).await.unwrap();
    let big = vec![7u8; 1 << 20];
    let _ = tokio::time::timeout(Duration::from_secs(1), sock.write_all(&big)).await;
    drop(sock);
    let fw = &h.state.forwards;
    let streams = h.fake.forward_streams.clone();
    eventually(|| fw.list()[0].connections == 0 && streams.load(Ordering::SeqCst) == 0).await;
    assert_eq!(round_trip(&f.local_addr, b"again".to_vec()).await, b"again");
    assert_eq!(fw.list()[0].last_error, None);
}

#[tokio::test]
async fn stop_closes_the_listener_and_its_connections() {
    let h = harness(false).await;
    let fw = &h.state.forwards;
    let f = fw.start(h.state.clone(), tcp_req("sb", 8080, 0)).await.unwrap();
    let mut sock = tokio::net::TcpStream::connect(&f.local_addr).await.unwrap();
    assert_eq!(echo(&mut sock, b"a").await, b"a");
    fw.stop(&f.id).unwrap();
    assert!(reads_eof(&mut sock, Duration::from_secs(2)).await);
    eventually_refused(&f.local_addr).await;
    assert!(fw.list().is_empty());
    let streams = h.fake.forward_streams.clone();
    eventually(|| streams.load(Ordering::SeqCst) == 0).await;
    let e = fw.stop(&f.id).unwrap_err();
    assert_eq!((e.status, e.message.as_str()), (StatusCode::NOT_FOUND, texts::NO_SUCH_FORWARD));
}

/// The single forward of `fw`, by id.
fn info(fw: &Forwards, id: &str) -> openshell_webui::forward::ForwardInfo {
    fw.get(id).expect("the forward is listed")
}

#[tokio::test]
async fn deleting_the_sandbox_ends_the_forward_and_its_connections() {
    let h = harness(false).await;
    let fw = &h.state.forwards;
    let f = fw.start(h.state.clone(), tcp_req("sb", 8080, 0)).await.unwrap();
    let mut sock = tokio::net::TcpStream::connect(&f.local_addr).await.unwrap();
    assert_eq!(echo(&mut sock, b"a").await, b"a");
    h.fake.deleted.lock().unwrap().insert("sb".into());
    assert!(reads_eof(&mut sock, Duration::from_secs(2)).await);
    eventually(|| info(fw, &f.id).ended_at.is_some()).await;
    let ended = info(fw, &f.id);
    assert_eq!(ended.last_error.as_deref(), Some(texts::SANDBOX_GONE));
    eventually(|| info(fw, &f.id).connections == 0).await;
    eventually_refused(&f.local_addr).await;
    let streams = h.fake.forward_streams.clone();
    eventually(|| streams.load(Ordering::SeqCst) == 0).await;
}

#[tokio::test]
async fn an_old_gateway_ends_the_forward_with_the_cli_hint() {
    let h = harness(false).await;
    let fw = &h.state.forwards;
    let f = fw.start(h.state.clone(), tcp_req("sb", 9000, 0)).await.unwrap();
    let mut sock = tokio::net::TcpStream::connect(&f.local_addr).await.unwrap();
    assert!(reads_eof(&mut sock, Duration::from_secs(2)).await);
    eventually(|| info(fw, &f.id).ended_at.is_some()).await;
    assert_eq!(info(fw, &f.id).last_error.as_deref(), Some(texts::OLD_GATEWAY));
    assert_eq!(h.fake.forward_inits.lock().unwrap().len(), 1, "no retry");
    assert_eq!(h.fake.ssh_sessions.load(Ordering::SeqCst), 0, "no CreateSshSession");
    eventually_refused(&f.local_addr).await;
}

#[tokio::test]
async fn not_found_and_failed_precondition_from_the_stream_end_the_forward() {
    let h = harness(false).await;
    let fw = &h.state.forwards;
    for (port, text) in [(9001, texts::SANDBOX_GONE), (9002, texts::REFUSED)] {
        let f = fw.start(h.state.clone(), tcp_req("sb", port, 0)).await.unwrap();
        let mut sock = tokio::net::TcpStream::connect(&f.local_addr).await.unwrap();
        assert!(reads_eof(&mut sock, Duration::from_secs(2)).await);
        eventually(|| info(fw, &f.id).ended_at.is_some()).await;
        assert_eq!(info(fw, &f.id).last_error.as_deref(), Some(text), "{port}");
    }
    assert!(!serde_json::to_string(&fw.list()).unwrap().contains(SENTINEL));
}

#[tokio::test]
async fn other_connection_errors_are_recorded_but_the_forward_keeps_running() {
    let h = harness(false).await;
    let fw = &h.state.forwards;
    let f = fw.start(h.state.clone(), tcp_req("sb", 9003, 0)).await.unwrap();
    let mut sock = tokio::net::TcpStream::connect(&f.local_addr).await.unwrap();
    assert!(reads_eof(&mut sock, Duration::from_secs(2)).await);
    eventually(|| info(fw, &f.id).last_error.as_deref() == Some(texts::CONNECTION_FAILED)).await;
    assert_eq!(info(fw, &f.id).ended_at, None);
    let mut sock = tokio::net::TcpStream::connect(&f.local_addr).await.unwrap();
    assert!(reads_eof(&mut sock, Duration::from_secs(2)).await);
    let inits = h.fake.forward_inits.clone();
    eventually(|| inits.lock().unwrap().len() == 2).await;
    assert!(!serde_json::to_string(&fw.list()).unwrap().contains(SENTINEL));
}

#[tokio::test]
async fn an_ended_forward_frees_its_slot_and_can_be_removed() {
    let h = harness(false).await;
    let fw = &h.state.forwards;
    let doomed = fw.start(h.state.clone(), tcp_req("doomed", 8080, 0)).await.unwrap();
    for _ in 0..31 {
        fw.start(h.state.clone(), tcp_req("sb", 8080, 0)).await.unwrap();
    }
    h.fake.deleted.lock().unwrap().insert("doomed".into());
    eventually(|| info(fw, &doomed.id).ended_at.is_some()).await;
    fw.start(h.state.clone(), tcp_req("sb", 8080, 0)).await.expect("an ended forward does not count");
    assert_eq!(fw.list().len(), 33);
    fw.stop(&doomed.id).unwrap();
    assert!(fw.get(&doomed.id).is_none());
    assert_eq!(fw.list().len(), 32);
}

#[tokio::test]
async fn shutdown_closes_every_listener() {
    let h = harness(false).await;
    let fw = &h.state.forwards;
    let a = fw.start(h.state.clone(), tcp_req("sb", 8080, 0)).await.unwrap();
    let b = fw.start(h.state.clone(), tcp_req("sb", 8081, 0)).await.unwrap();
    let mut sock = tokio::net::TcpStream::connect(&a.local_addr).await.unwrap();
    assert_eq!(echo(&mut sock, b"a").await, b"a");
    fw.shutdown().await;
    assert!(refused(&a.local_addr).await && refused(&b.local_addr).await);
    assert!(reads_eof(&mut sock, Duration::from_secs(1)).await);
    assert!(fw.list().is_empty());
    let e = fw.start(h.state.clone(), tcp_req("sb", 8080, 0)).await.unwrap_err();
    assert_eq!((e.status, e.message.as_str()), (StatusCode::SERVICE_UNAVAILABLE, texts::SHUT_DOWN));
}

#[tokio::test]
async fn shutdown_waits_for_tracked_cleanup_at_most_3s() {
    let fw = Forwards::new(Duration::from_millis(100));
    let done = Arc::new(AtomicUsize::new(0));
    let d = done.clone();
    fw.spawn_tracked(async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        d.store(1, Ordering::SeqCst);
    });
    fw.shutdown().await;
    assert_eq!(done.load(Ordering::SeqCst), 1, "shutdown waited for the cleanup");

    let fw = Forwards::new(Duration::from_millis(100));
    fw.spawn_tracked(tokio::time::sleep(Duration::from_secs(10)));
    let t = Instant::now();
    fw.shutdown().await;
    assert!(t.elapsed() < Duration::from_millis(3500), "{:?}", t.elapsed());
}

#[tokio::test]
async fn stop_is_immediate_while_a_stream_open_hangs() {
    let h = harness(false).await;
    let fw = &h.state.forwards;
    let f = fw.start(h.state.clone(), tcp_req("sb", 9004, 0)).await.unwrap();
    let mut sock = tokio::net::TcpStream::connect(&f.local_addr).await.unwrap();
    let inits = h.fake.forward_inits.clone();
    eventually(|| inits.lock().unwrap().len() == 1).await;
    fw.stop(&f.id).unwrap();
    refused_within_1s(&f.local_addr).await;
    assert!(reads_eof(&mut sock, Duration::from_secs(1)).await);
    eventually(|| fw.live_tasks() == 0).await;
    assert!(fw.list().is_empty());
}

#[tokio::test]
async fn stop_is_immediate_while_get_sandbox_hangs() {
    let h = harness(false).await;
    let fw = &h.state.forwards;
    let f = fw.start(h.state.clone(), tcp_req("sb", 8080, 0)).await.unwrap();
    h.fake.hang_get_sandbox.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(300)).await;
    fw.stop(&f.id).unwrap();
    refused_within_1s(&f.local_addr).await;
    eventually(|| fw.live_tasks() == 0).await;
}

#[tokio::test]
async fn stop_ends_a_connection_blocked_on_a_local_write() {
    use tokio::io::AsyncWriteExt;
    let h = harness(false).await;
    let fw = &h.state.forwards;
    let f = fw.start(h.state.clone(), tcp_req("sb", 8080, 0)).await.unwrap();
    let sock = tokio::net::TcpStream::connect(&f.local_addr).await.unwrap();
    let (_r, mut w) = sock.into_split();
    let writer = tokio::spawn(async move {
        let _ = w.write_all(&vec![1u8; 8 << 20]).await;
    });
    // The echo fills the client's receive buffer; the relay's local write blocks.
    tokio::time::sleep(Duration::from_millis(500)).await;
    fw.stop(&f.id).unwrap();
    let streams = h.fake.forward_streams.clone();
    eventually_within(Duration::from_secs(1), || fw.live_tasks() == 0 && streams.load(Ordering::SeqCst) == 0).await;
    writer.abort();
}

#[tokio::test]
async fn shutdown_is_immediate_while_gateway_calls_hang() {
    let h = harness(false).await;
    let fw = &h.state.forwards;
    let a = fw.start(h.state.clone(), tcp_req("sb", 9004, 0)).await.unwrap();
    let b = fw.start(h.state.clone(), tcp_req("sb", 8080, 0)).await.unwrap();
    let _sock = tokio::net::TcpStream::connect(&a.local_addr).await.unwrap();
    let inits = h.fake.forward_inits.clone();
    eventually(|| inits.lock().unwrap().len() == 1).await;
    h.fake.hang_get_sandbox.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let t = Instant::now();
    fw.shutdown().await;
    assert!(t.elapsed() < Duration::from_secs(1), "{:?}", t.elapsed());
    assert!(refused(&a.local_addr).await && refused(&b.local_addr).await);
    assert_eq!(fw.live_tasks(), 0);
}

#[tokio::test]
async fn a_start_in_flight_during_shutdown_inserts_nothing() {
    let h = harness(false).await;
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    h.fake.hang_get_sandbox.store(true, Ordering::SeqCst);
    let st = h.state.clone();
    let start = tokio::spawn(async move { st.forwards.start(st.clone(), tcp_req("sb", 8080, port)).await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    h.state.forwards.shutdown().await;
    let e = tokio::time::timeout(Duration::from_secs(1), start).await.unwrap().unwrap().unwrap_err();
    assert_eq!((e.status, e.message.as_str()), (StatusCode::SERVICE_UNAVAILABLE, texts::SHUT_DOWN));
    assert!(h.state.forwards.list().is_empty());
    assert!(refused(&format!("127.0.0.1:{port}")).await);
}

#[tokio::test]
async fn connections_past_the_per_forward_limit_are_closed() {
    let h = harness(false).await;
    let fw = Forwards::with_limits(Duration::from_millis(100), ForwardLimits { per_forward: 2, total: 10, opening: 8 });
    let f = fw.start(h.state.clone(), tcp_req("sb", 8080, 0)).await.unwrap();
    let mut one = tokio::net::TcpStream::connect(&f.local_addr).await.unwrap();
    let mut two = tokio::net::TcpStream::connect(&f.local_addr).await.unwrap();
    assert_eq!(echo(&mut one, b"1").await, b"1");
    assert_eq!(echo(&mut two, b"2").await, b"2");
    let mut three = tokio::net::TcpStream::connect(&f.local_addr).await.unwrap();
    assert!(reads_eof(&mut three, Duration::from_millis(500)).await);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(h.fake.forward_inits.lock().unwrap().len(), 2, "no stream for the refused connection");
    assert_eq!(info(&fw, &f.id).last_error.as_deref(), Some(texts::TOO_MANY_CONNECTIONS));
    drop(one);
    eventually(|| info(&fw, &f.id).connections == 1).await;
    let mut four = tokio::net::TcpStream::connect(&f.local_addr).await.unwrap();
    assert_eq!(echo(&mut four, b"4").await, b"4");
}

#[tokio::test]
async fn connections_past_the_total_limit_are_closed() {
    let h = harness(false).await;
    let fw = Forwards::with_limits(Duration::from_millis(100), ForwardLimits { per_forward: 10, total: 3, opening: 8 });
    let a = fw.start(h.state.clone(), tcp_req("sb", 8080, 0)).await.unwrap();
    let b = fw.start(h.state.clone(), tcp_req("sb", 8081, 0)).await.unwrap();
    let mut socks = Vec::new();
    for addr in [&a.local_addr, &a.local_addr, &b.local_addr] {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        assert_eq!(echo(&mut s, b"x").await, b"x");
        socks.push(s);
    }
    let mut extra = tokio::net::TcpStream::connect(&b.local_addr).await.unwrap();
    assert!(reads_eof(&mut extra, Duration::from_millis(500)).await);
    assert_eq!(info(&fw, &b.id).last_error.as_deref(), Some(texts::TOO_MANY_CONNECTIONS));
    assert_eq!(info(&fw, &a.id).last_error, None);
}

#[tokio::test]
async fn stream_openings_are_limited_per_forward() {
    let h = harness(false).await;
    let fw =
        Forwards::with_limits(Duration::from_millis(100), ForwardLimits { per_forward: 10, total: 10, opening: 1 });
    let f = fw.start(h.state.clone(), tcp_req("sb", 9004, 0)).await.unwrap();
    let mut one = tokio::net::TcpStream::connect(&f.local_addr).await.unwrap();
    let mut two = tokio::net::TcpStream::connect(&f.local_addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(h.fake.forward_inits.lock().unwrap().len(), 1);
    assert_eq!(info(&fw, &f.id).connections, 2, "the second waits; it is not closed");
    fw.stop(&f.id).unwrap();
    assert!(reads_eof(&mut one, Duration::from_secs(1)).await);
    assert!(reads_eof(&mut two, Duration::from_secs(1)).await);
    eventually(|| fw.live_tasks() == 0).await;
}

const FORWARDS_SB: &str = "/api/gw/fake/sandboxes/sb/forwards";

#[tokio::test]
async fn forward_routes_start_list_and_stop() {
    let h = harness(false).await;
    let (status, body) =
        send(&h.app, post(&format!("{FORWARDS_SB}?workspace=team"), json!({"kind":"tcp","target_port":8080}))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["workspace"], "team");
    assert_eq!(body["target"], json!({"kind":"tcp","target_host":"127.0.0.1","target_port":8080}));
    let addr = body["local_addr"].as_str().unwrap().to_owned();
    assert_eq!(round_trip(&addr, b"hi".to_vec()).await, b"hi");
    let id = body["id"].as_str().unwrap().to_owned();
    let (status, list) = send(&h.app, get("/api/forwards")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list.as_array().unwrap().iter().map(|f| f["id"].clone()).collect::<Vec<_>>(), vec![json!(id)]);
    assert_eq!(send(&h.app, delete(&format!("/api/forwards/{id}"))).await, (StatusCode::OK, json!({})));
    assert_eq!(send(&h.app, get("/api/forwards")).await, (StatusCode::OK, json!([])));
    assert_eq!(
        send(&h.app, delete(&format!("/api/forwards/{id}"))).await,
        (StatusCode::NOT_FOUND, json!({"error": "no such port forward"}))
    );
}

#[tokio::test]
async fn a_non_loopback_target_is_refused_before_any_rpc() {
    let h = harness(false).await;
    let cases = [
        (FORWARDS_SB.to_owned(), json!({"kind":"tcp","target_host":"10.0.0.5","target_port":80}), texts::TARGET_HOST),
        (FORWARDS_SB.to_owned(), json!({"kind":"tcp","target_port":0}), texts::TARGET_PORT),
        (FORWARDS_SB.to_owned(), json!({"kind":"tcp","target_port":70000}), "invalid request body"),
        (FORWARDS_SB.to_owned(), json!({"target_port":80}), "invalid request body"),
        (format!("{FORWARDS_SB}?workspace=*"), json!({"kind":"tcp","target_port":80}), texts::ONE_WORKSPACE),
        (
            "/api/gw/fake/sandboxes/..%2Fx/forwards".to_owned(),
            json!({"kind":"tcp","target_port":80}),
            "invalid sandbox name",
        ),
    ];
    for (path, body, text) in cases {
        let (status, got) = send(&h.app, post(&path, body.clone())).await;
        assert_eq!((status, got), (StatusCode::BAD_REQUEST, json!({ "error": text })), "{path} {body}");
    }
    assert_eq!(h.fake.get_sandbox_calls.load(Ordering::SeqCst), 0);
    assert!(h.fake.forward_inits.lock().unwrap().is_empty());
    assert!(h.audit.tail(1).is_empty());
}

#[tokio::test]
async fn a_busy_local_port_is_409_over_http() {
    let h = harness(false).await;
    let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = held.local_addr().unwrap().port();
    let (status, body) =
        send(&h.app, post(FORWARDS_SB, json!({"kind":"tcp","target_port":8080,"local_port":port}))).await;
    assert_eq!((status, body), (StatusCode::CONFLICT, json!({"error": "the local port is already in use"})));
    let entry = &h.audit.tail(1)[0];
    assert_eq!(entry["method"], "ForwardStart");
    assert_eq!(entry["result"], "Error");
    assert_eq!(entry["error"], texts::LOCAL_PORT_IN_USE);
    assert_eq!(entry["target"]["local_port"], port.to_string());
}

#[tokio::test]
async fn read_only_refuses_start_and_stop() {
    let h = harness(true).await;
    let ro = json!({"error": "the WebUI runs in read-only mode"});
    assert_eq!(
        send(&h.app, post(FORWARDS_SB, json!({"kind":"tcp","target_port":8080}))).await,
        (StatusCode::FORBIDDEN, ro.clone())
    );
    assert_eq!(send(&h.app, delete("/api/forwards/x")).await, (StatusCode::FORBIDDEN, ro));
    assert_eq!(send(&h.app, get("/api/forwards")).await, (StatusCode::OK, json!([])));
    assert!(h.state.forwards.list().is_empty());
    assert!(h.audit.tail(1).is_empty());
}

#[tokio::test]
async fn forward_writes_need_origin_and_csrf() {
    let h = harness(false).await;
    let mut no_token = post(FORWARDS_SB, json!({"kind":"tcp","target_port":8080}));
    no_token.headers_mut().remove("x-csrf-token");
    assert_eq!(send(&h.app, no_token).await.0, StatusCode::FORBIDDEN);
    let mut no_origin = delete("/api/forwards/x");
    no_origin.headers_mut().remove("origin");
    assert_eq!(send(&h.app, no_origin).await.0, StatusCode::FORBIDDEN);
    assert!(h.state.forwards.list().is_empty());
}

#[tokio::test]
async fn forward_audit_records_target_only() {
    let h = harness(false).await;
    let body = json!({"kind":"tcp","target_port":8080,"note":SENTINEL,"authorization_token":SENTINEL});
    let (status, f) = send(&h.app, post(FORWARDS_SB, body)).await;
    assert_eq!(status, StatusCode::OK);
    let id = f["id"].as_str().unwrap();
    assert_eq!(send(&h.app, delete(&format!("/api/forwards/{id}"))).await.0, StatusCode::OK);
    assert!(!std::fs::read_to_string(h.audit.path()).unwrap().contains(SENTINEL));
    let entries = h.audit.tail(2);
    let methods: Vec<&str> = entries.iter().map(|e| e["method"].as_str().unwrap()).collect();
    assert_eq!(methods, ["ForwardStart", "ForwardStop"]);
    let allowed: HashSet<&str> = ["time", "gateway", "workspace", "method", "target", "result"].into();
    let port = f["local_addr"].as_str().unwrap().rsplit(':').next().unwrap().to_owned();
    for e in &entries {
        assert!(e.as_object().unwrap().keys().all(|k| allowed.contains(k.as_str())), "{e}");
        let keys: HashSet<&str> = e["target"].as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(keys, ["sandbox", "target", "local_port"].into());
        assert_eq!(e["target"]["target"], "tcp:127.0.0.1:8080");
        assert_eq!(e["target"]["sandbox"], "sb");
        assert_eq!(e["target"]["local_port"], port);
    }
}

/// Removal and the audited info are one registry step: of several concurrent
/// DELETEs one wins, and the others are plain unknown ids with no audit entry.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_stops_remove_and_audit_once() {
    let h = harness(false).await;
    for _ in 0..200 {
        let f = h.state.forwards.start(h.state.clone(), tcp_req("sb", 8080, 0)).await.unwrap();
        let start = Arc::new(tokio::sync::Barrier::new(4));
        let stops: Vec<_> = (0..4)
            .map(|_| {
                let (app, start, path) = (h.app.clone(), start.clone(), format!("/api/forwards/{}", f.id));
                tokio::spawn(async move {
                    start.wait().await;
                    send(&app, delete(&path)).await
                })
            })
            .collect();
        let mut removed = 0;
        for stop in stops {
            match stop.await.unwrap() {
                (StatusCode::OK, _) => removed += 1,
                other => assert_eq!(other, (StatusCode::NOT_FOUND, json!({"error": texts::NO_SUCH_FORWARD}))),
            }
        }
        assert_eq!(removed, 1);
    }
    let entries = h.audit.tail(1000);
    assert_eq!(entries.len(), 200, "one ForwardStop per forward");
    assert!(entries.iter().all(|e| e["method"] == "ForwardStop" && e["result"] == "ok"), "{entries:?}");
}

#[tokio::test]
async fn forward_tcp_is_refused_on_the_call_endpoint() {
    let h = harness(false).await;
    let (status, body) = send(&h.app, post("/api/gw/fake/call/ForwardTcp", json!({}))).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(body["error"].as_str().unwrap().contains("method not available in the WebUI"));
    assert!(h.fake.forward_inits.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_sandbox_being_deleted_ends_the_forward_as_gone() {
    let h = harness(false).await;
    let fw = &h.state.forwards;
    let f = fw.start(h.state.clone(), tcp_req("sb", 8080, 0)).await.unwrap();
    h.fake.deleting.lock().unwrap().insert("sb".into());
    eventually(|| info(fw, &f.id).ended_at.is_some()).await;
    assert_eq!(info(fw, &f.id).last_error.as_deref(), Some(texts::SANDBOX_GONE));
}

// ---- PR 13: SSH ports ----

fn ssh_req(sandbox: &str) -> StartForward {
    StartForward {
        gw: "fake".into(),
        workspace: Workspace::Named("default".into()),
        sandbox: sandbox.into(),
        target: Target::Ssh,
        local_port: 0,
    }
}

fn ssh_path(sandbox: &str) -> String {
    format!("/api/gw/fake/sandboxes/{sandbox}/forwards?workspace=default")
}

/// Reads exactly `n` bytes within 2 s.
async fn read_n(sock: &mut tokio::net::TcpStream, n: usize) -> Vec<u8> {
    use tokio::io::AsyncReadExt;
    let mut buf = vec![0u8; n];
    tokio::time::timeout(Duration::from_secs(2), sock.read_exact(&mut buf)).await.unwrap().unwrap();
    buf
}

/// Reads until EOF within 2 s.
async fn read_to_eof(sock: &mut tokio::net::TcpStream) -> Vec<u8> {
    use tokio::io::AsyncReadExt;
    let mut got = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), sock.read_to_end(&mut got)).await.unwrap();
    got
}

/// Connects to an SSH port and reads the (checked) server hello.
async fn ssh_connect(addr: &str) -> tokio::net::TcpStream {
    let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
    let hello = server_hello(KEY_A);
    assert_eq!(read_n(&mut sock, hello.len()).await, hello);
    sock
}

fn ssh_inits(f: &FakeGateway, sandbox: &str) -> Vec<TcpForwardInit> {
    f.forward_inits.lock().unwrap().iter().filter(|i| i.sandbox == sandbox).cloned().collect()
}

#[tokio::test]
async fn ssh_forward_relays_after_the_host_key_is_checked() {
    let h = harness(false).await;
    let (status, body) = send(&h.app, post(&ssh_path("sb-direct"), json!({"kind":"ssh"}))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["target"], json!({"kind":"ssh"}));
    let addr = body["local_addr"].as_str().unwrap().to_owned();
    let mut sock = ssh_connect(&addr).await;
    assert_eq!(echo(&mut sock, b"ping").await, b"ping");
    let init = h.fake.forward_inits.lock().unwrap().last().cloned().unwrap();
    assert_eq!(
        init,
        TcpForwardInit {
            sandbox: "sb-direct".into(),
            workspace: "default".into(),
            service_id: "webui-ssh:sb-direct".into(),
            target: Some(tcp_forward_init::Target::DirectSshSandboxId("id-sb-direct".into())),
            authorization_token: String::new(),
        }
    );
    let entry = &h.audit.tail(1)[0];
    assert_eq!(entry["method"], "ForwardStart");
    let port = addr.rsplit(':').next().unwrap();
    assert_eq!(entry["target"], json!({"sandbox":"sb-direct","target":"ssh","local_port":port}));
}

#[tokio::test]
async fn a_denied_direct_connection_is_not_retried_with_a_session() {
    let h = harness(false).await;
    let fw = &h.state.forwards;
    let f = fw.start(h.state.clone(), ssh_req("sb-direct-denied")).await.unwrap();
    let mut sock = tokio::net::TcpStream::connect(&f.local_addr).await.unwrap();
    assert!(reads_eof(&mut sock, Duration::from_secs(2)).await);
    eventually(|| info(fw, &f.id).last_error.as_deref() == Some(texts::DIRECT_DENIED)).await;
    assert!(info(fw, &f.id).ended_at.is_none());
    assert_eq!(ssh_inits(&h.fake, "sb-direct-denied").len(), 1);
    assert_eq!(h.fake.ssh_sessions.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_wrong_host_key_never_reaches_the_client() {
    let h = harness(false).await;
    let fw = &h.state.forwards;
    let f = fw.start(h.state.clone(), ssh_req("sb-wrongkey")).await.unwrap();
    let mut sock = tokio::net::TcpStream::connect(&f.local_addr).await.unwrap();
    assert_eq!(read_to_eof(&mut sock).await, [BANNER, &kexinit()].concat());
    eventually(|| info(fw, &f.id).last_error.as_deref() == Some(texts::HOST_KEY_MISMATCH)).await;
}

#[tokio::test]
async fn an_invalid_direct_flag_is_refused() {
    let h = harness(false).await;
    let (status, body) = send(&h.app, post(&ssh_path("sb-badflag"), json!({"kind":"ssh"}))).await;
    assert_eq!((status, body), (StatusCode::BAD_REQUEST, json!({"error": texts::BAD_DIRECT_FLAG})));
    assert!(h.state.forwards.list().is_empty());
}

#[tokio::test]
async fn an_ssh_port_needs_a_published_fingerprint() {
    let h = harness(false).await;
    let (status, body) = send(&h.app, post(&ssh_path("sb-nokey"), json!({"kind":"ssh"}))).await;
    assert_eq!((status, body), (StatusCode::BAD_REQUEST, json!({"error": texts::NO_FINGERPRINT})));
    assert!(h.state.forwards.list().is_empty());
}

#[tokio::test]
async fn a_failed_routed_open_is_retried_once_unrouted_without_losing_bytes() {
    use tokio::io::AsyncWriteExt;
    let h = harness(false).await;
    let f = h.state.forwards.start(h.state.clone(), ssh_req("sb-routed")).await.unwrap();
    let mut sock = tokio::net::TcpStream::connect(&f.local_addr).await.unwrap();
    // Written before the stream is open: the retry must still carry it.
    sock.write_all(b"ping").await.unwrap();
    let hello = server_hello(KEY_A);
    assert_eq!(read_n(&mut sock, hello.len()).await, hello);
    assert_eq!(read_n(&mut sock, 4).await, b"ping");
    assert_eq!(ssh_inits(&h.fake, "sb-routed").len(), 2, "one routed attempt, one unrouted retry");
}

#[tokio::test]
async fn ssh_ports_are_refused_in_read_only_mode() {
    let h = harness(true).await;
    let (status, _) = send(&h.app, post(&ssh_path("sb-direct"), json!({"kind":"ssh"}))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(h.state.forwards.list().is_empty());
}

#[tokio::test]
async fn ssh_ports_share_the_forward_limit() {
    let h = harness(false).await;
    for _ in 0..32 {
        h.state.forwards.start(h.state.clone(), tcp_req("sb", 8080, 0)).await.unwrap();
    }
    let (status, body) = send(&h.app, post(&ssh_path("sb-direct"), json!({"kind":"ssh"}))).await;
    assert_eq!((status, body), (StatusCode::TOO_MANY_REQUESTS, json!({"error": texts::LIMIT})));
}

#[tokio::test]
async fn ssh_forward_ends_when_the_sandbox_stops() {
    let h = harness(false).await;
    let fw = &h.state.forwards;
    let f = fw.start(h.state.clone(), ssh_req("sb-direct")).await.unwrap();
    let mut sock = ssh_connect(&f.local_addr).await;
    h.fake.deleted.lock().unwrap().insert("sb-direct".into());
    eventually(|| info(fw, &f.id).ended_at.is_some()).await;
    assert_eq!(info(fw, &f.id).last_error.as_deref(), Some(texts::SANDBOX_GONE));
    assert!(reads_eof(&mut sock, Duration::from_secs(2)).await);
    eventually_refused(&f.local_addr).await;
}

#[tokio::test]
async fn shutdown_closes_ssh_ports() {
    let h = harness(false).await;
    let f = h.state.forwards.start(h.state.clone(), ssh_req("sb-direct")).await.unwrap();
    let mut sock = ssh_connect(&f.local_addr).await;
    h.state.forwards.shutdown().await;
    assert!(refused(&f.local_addr).await);
    assert!(reads_eof(&mut sock, Duration::from_secs(2)).await);
}

/// Every issued token was revoked exactly once, and nothing else was revoked.
fn assert_revoked_once_each(f: &FakeGateway) {
    let mut tokens = f.ssh_tokens.lock().unwrap().clone();
    let mut revokes = f.ssh_revokes.lock().unwrap().clone();
    tokens.sort();
    revokes.sort();
    let distinct: HashSet<&String> = revokes.iter().collect();
    assert_eq!(distinct.len(), revokes.len(), "a token was revoked twice: {revokes:?}");
    assert_eq!(tokens, revokes);
}

fn revoked_once_each(f: &FakeGateway) -> bool {
    let mut tokens = f.ssh_tokens.lock().unwrap().clone();
    let mut revokes = f.ssh_revokes.lock().unwrap().clone();
    tokens.sort();
    revokes.sort();
    tokens == revokes
}

fn session_inits(f: &FakeGateway, sandbox: &str) -> Vec<TcpForwardInit> {
    ssh_inits(f, sandbox).into_iter().filter(|i| matches!(i.target, Some(tcp_forward_init::Target::Ssh(_)))).collect()
}

#[tokio::test]
async fn session_tokens_are_used_once_and_revoked_right_after_the_open() {
    let h = harness(false).await;
    let f = h.state.forwards.start(h.state.clone(), ssh_req("sb-ssh")).await.unwrap();
    let mut sock = ssh_connect(&f.local_addr).await;
    assert_eq!(h.fake.ssh_revokes.lock().unwrap().len(), 1, "revoked before the relay starts");
    assert_eq!(echo(&mut sock, b"ping").await, b"ping");
    let inits = session_inits(&h.fake, "sb-ssh");
    assert_eq!(inits.len(), 1);
    assert!(inits[0].authorization_token.starts_with("SSHTOKEN-"));
    assert_eq!(inits[0].service_id, "webui-ssh:sb-ssh");
    assert_eq!(inits[0].target, Some(tcp_forward_init::Target::Ssh(SshRelayTarget {})));
    assert_revoked_once_each(&h.fake);
}

#[tokio::test]
async fn a_failed_forward_after_create_still_revokes() {
    let h = harness(false).await;
    let fw = &h.state.forwards;
    let f = fw.start(h.state.clone(), ssh_req("sb-fwdfail")).await.unwrap();
    let mut sock = tokio::net::TcpStream::connect(&f.local_addr).await.unwrap();
    assert!(reads_eof(&mut sock, Duration::from_secs(2)).await);
    eventually(|| info(fw, &f.id).last_error.as_deref() == Some(texts::CONNECTION_FAILED)).await;
    assert_eq!(h.fake.ssh_tokens.lock().unwrap().len(), 1);
    eventually(|| revoked_once_each(&h.fake)).await;
    assert_revoked_once_each(&h.fake);
}

#[tokio::test]
async fn a_denied_session_sets_a_fixed_error_and_keeps_listening() {
    let h = harness(false).await;
    let fw = &h.state.forwards;
    let f = fw.start(h.state.clone(), ssh_req("sb-denied")).await.unwrap();
    let mut sock = tokio::net::TcpStream::connect(&f.local_addr).await.unwrap();
    assert!(reads_eof(&mut sock, Duration::from_secs(2)).await);
    eventually(|| info(fw, &f.id).last_error.as_deref() == Some(texts::SESSION_DENIED)).await;
    assert!(info(fw, &f.id).ended_at.is_none());
    let mut sock = tokio::net::TcpStream::connect(&f.local_addr).await.unwrap();
    assert!(reads_eof(&mut sock, Duration::from_secs(2)).await);
    eventually(|| h.fake.ssh_sessions.load(Ordering::SeqCst) == 2).await;
    assert!(h.fake.ssh_revokes.lock().unwrap().is_empty());
    assert!(ssh_inits(&h.fake, "sb-denied").is_empty());
}

#[tokio::test]
async fn an_invalid_session_response_is_revoked_and_refused() {
    let h = harness(false).await;
    let fw = &h.state.forwards;
    let f = fw.start(h.state.clone(), ssh_req("sb-badsession")).await.unwrap();
    let mut sock = tokio::net::TcpStream::connect(&f.local_addr).await.unwrap();
    assert!(reads_eof(&mut sock, Duration::from_secs(2)).await);
    eventually(|| info(fw, &f.id).last_error.as_deref() == Some(texts::BAD_SESSION)).await;
    eventually(|| *h.fake.ssh_revokes.lock().unwrap() == ["bad token;0"]).await;
    assert_revoked_once_each(&h.fake);
    assert!(ssh_inits(&h.fake, "sb-badsession").is_empty());
}

#[tokio::test]
async fn a_replaced_sandbox_is_revoked_and_refused() {
    let h = harness(false).await;
    let fw = &h.state.forwards;
    let f = fw.start(h.state.clone(), ssh_req("sb-replaced")).await.unwrap();
    let mut sock = tokio::net::TcpStream::connect(&f.local_addr).await.unwrap();
    assert!(reads_eof(&mut sock, Duration::from_secs(2)).await);
    eventually(|| info(fw, &f.id).last_error.as_deref() == Some(texts::REPLACED)).await;
    eventually(|| h.fake.ssh_revokes.lock().unwrap().len() == 1).await;
    assert_revoked_once_each(&h.fake);
    assert!(ssh_inits(&h.fake, "sb-replaced").is_empty());
}

#[tokio::test]
async fn an_immediate_disconnect_still_revokes() {
    let h = harness(false).await;
    let f = h.state.forwards.start(h.state.clone(), ssh_req("sb-ssh")).await.unwrap();
    drop(tokio::net::TcpStream::connect(&f.local_addr).await.unwrap());
    eventually(|| h.fake.ssh_tokens.lock().unwrap().len() == 1 && h.fake.ssh_revokes.lock().unwrap().len() == 1).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_revoked_once_each(&h.fake);
}

/// Starts an `sb-hang` SSH port and connects until its stream open is in
/// flight, after `CreateSshSession` returned.
async fn hung_mid_handshake(h: &Harness) -> (String, tokio::net::TcpStream) {
    let (status, body) = send(&h.app, post(&ssh_path("sb-hang"), json!({"kind":"ssh"}))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let sock = tokio::net::TcpStream::connect(body["local_addr"].as_str().unwrap()).await.unwrap();
    eventually(|| !session_inits(&h.fake, "sb-hang").is_empty()).await;
    assert!(h.fake.ssh_revokes.lock().unwrap().is_empty(), "still open: not revoked yet");
    (body["id"].as_str().unwrap().to_owned(), sock)
}

/// Cancelled after the token was delivered, before the stream is established.
#[tokio::test]
async fn cancellation_mid_handshake_revokes_exactly_once() {
    let h = harness(false).await;
    let (id, mut sock) = hung_mid_handshake(&h).await;
    assert_eq!(send(&h.app, delete(&format!("/api/forwards/{id}"))).await.0, StatusCode::OK);
    assert!(read_to_eof(&mut sock).await.is_empty(), "nothing was relayed");
    eventually(|| h.fake.ssh_revokes.lock().unwrap().len() == 1).await;
    // Waits for all tracked cleanup, so a second revoke would be recorded by now.
    h.state.forwards.shutdown().await;
    assert_eq!(h.fake.ssh_revokes.lock().unwrap().len(), 1);
    assert_revoked_once_each(&h.fake);
}

#[tokio::test]
async fn shutdown_mid_handshake_revokes_exactly_once() {
    let h = harness(false).await;
    let (_id, _sock) = hung_mid_handshake(&h).await;
    h.state.forwards.shutdown().await;
    assert_eq!(h.fake.ssh_revokes.lock().unwrap().len(), 1, "shutdown waits for the revoke");
    assert_revoked_once_each(&h.fake);
}

/// Cancelled before the `CreateSshSession` answer is delivered. The gateway has
/// issued a token that the WebUI never learned, so nothing can be revoked: a
/// documented limitation, with the gateway's session TTL as the backstop.
/// `cancellation_mid_handshake_revokes_exactly_once` covers the next stage.
#[tokio::test]
async fn a_cancel_before_the_session_answer_opens_no_stream_and_revokes_nothing() {
    let h = harness(false).await;
    let f = h.state.forwards.start(h.state.clone(), ssh_req("sb-slow")).await.unwrap();
    let mut sock = tokio::net::TcpStream::connect(&f.local_addr).await.unwrap();
    eventually(|| h.fake.ssh_tokens.lock().unwrap().len() == 1).await;
    h.state.forwards.stop(&f.id).unwrap();
    // The socket closes only after the call was dropped; then the answer comes too late.
    assert!(read_to_eof(&mut sock).await.is_empty(), "nothing was relayed");
    h.fake.create_gate.notify_one();
    // Waits for the connection task and any tracked revoke.
    h.state.forwards.shutdown().await;
    assert!(ssh_inits(&h.fake, "sb-slow").is_empty(), "no stream was opened");
    assert_eq!(h.fake.ssh_tokens.lock().unwrap().len(), 1);
    assert!(h.fake.ssh_revokes.lock().unwrap().is_empty(), "the WebUI never learned the token");
}

#[tokio::test]
async fn rapid_connections_never_share_a_token() {
    let h = harness(false).await;
    let f = h.state.forwards.start(h.state.clone(), ssh_req("sb-ssh")).await.unwrap();
    let conns: Vec<_> = (0..20)
        .map(|_| {
            let addr = f.local_addr.clone();
            tokio::spawn(async move { ssh_connect(&addr).await })
        })
        .collect();
    let mut socks = Vec::new();
    for c in conns {
        socks.push(c.await.unwrap());
    }
    let tokens: HashSet<String> = session_inits(&h.fake, "sb-ssh").into_iter().map(|i| i.authorization_token).collect();
    assert_eq!(tokens.len(), 20);
    assert_revoked_once_each(&h.fake);
    drop(socks);
}

#[tokio::test]
async fn the_direct_path_never_creates_a_session() {
    let h = harness(false).await;
    let f = h.state.forwards.start(h.state.clone(), ssh_req("sb-direct")).await.unwrap();
    let mut sock = ssh_connect(&f.local_addr).await;
    assert_eq!(echo(&mut sock, b"ping").await, b"ping");
    assert_eq!(h.fake.ssh_sessions.load(Ordering::SeqCst), 0);
    assert!(h.fake.ssh_tokens.lock().unwrap().is_empty());
}

#[tokio::test]
async fn the_call_endpoint_refuses_the_ssh_handoff_rpcs() {
    let h = harness(false).await;
    for name in ["CreateSshSession", "RevokeSshSession", "ForwardTcp"] {
        let (status, body) = send(&h.app, post(&format!("/api/gw/fake/call/{name}"), json!({}))).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{name}");
        assert!(body["error"].as_str().unwrap().contains("method not available in the WebUI"), "{name}: {body}");
    }
    assert_eq!(h.fake.ssh_sessions.load(Ordering::SeqCst), 0);
    assert!(h.fake.ssh_revokes.lock().unwrap().is_empty());
    assert!(h.fake.forward_inits.lock().unwrap().is_empty());
    assert!(h.audit.tail(1).is_empty());
}

thread_local! {
    /// Where this thread's log events go while a test captures them.
    static CAPTURE: std::cell::RefCell<Option<Arc<Mutex<Vec<u8>>>>> = const { std::cell::RefCell::new(None) };
}

/// Writes a log line into the calling thread's capture buffer, if any.
struct ThreadCapture;

impl std::io::Write for ThreadCapture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        CAPTURE.with(|c| {
            if let Some(out) = c.borrow().as_ref() {
                out.lock().unwrap().extend_from_slice(buf);
            }
        });
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Captures every log event (any level) emitted on this thread from now on.
/// One global subscriber records only on threads that opted in: a scoped
/// `set_default` misses events when other test threads race the callsite
/// cache. With a `current_thread` runtime every task of the test runs here.
fn capture_logs_on_this_thread() -> Arc<Mutex<Vec<u8>>> {
    use tracing_subscriber::{Layer, layer::SubscriberExt, util::SubscriberInitExt};
    static INSTALL: std::sync::Once = std::sync::Once::new();
    INSTALL.call_once(|| {
        // Dynamic: `filter_fn` would cache its first answer per callsite, for every thread.
        let capturing = tracing_subscriber::filter::DynFilterFn::new(|_, _| CAPTURE.with(|c| c.borrow().is_some()))
            .with_callsite_filter(|_| tracing::subscriber::Interest::sometimes());
        let layer =
            tracing_subscriber::fmt::layer().with_ansi(false).with_writer(|| ThreadCapture).with_filter(capturing);
        tracing_subscriber::registry().with(layer).try_init().expect("no other global subscriber in tests");
    });
    let out = Arc::new(Mutex::new(Vec::new()));
    CAPTURE.with(|c| *c.borrow_mut() = Some(Arc::clone(&out)));
    out
}

/// Sends a request and returns the raw body text.
async fn send_text(app: &Router, req: Request<Body>) -> (StatusCode, String) {
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

#[tokio::test(flavor = "current_thread")]
async fn session_tokens_never_reach_responses_logs_or_the_audit_log() {
    let log = capture_logs_on_this_thread();

    let h = harness(false).await;
    let mut bodies = String::new();
    let mut ids = Vec::new();
    for sb in ["sb-ssh", "sb-denied", "sb-fwdfail", "sb-badsession", "sb-revokefail"] {
        let (status, text) = send_text(&h.app, post(&ssh_path(sb), json!({"kind":"ssh"}))).await;
        assert_eq!(status, StatusCode::OK, "{sb}: {text}");
        let v: Value = serde_json::from_str(&text).unwrap();
        bodies.push_str(&text);
        ids.push(v["id"].as_str().unwrap().to_owned());
        let addr = v["local_addr"].as_str().unwrap().to_owned();
        for _ in 0..3 {
            // A failed revoke does not end the connection.
            if matches!(sb, "sb-ssh" | "sb-revokefail") {
                let mut sock = ssh_connect(&addr).await;
                assert_eq!(echo(&mut sock, b"ping").await, b"ping");
            } else {
                let mut sock = tokio::net::TcpStream::connect(&addr).await.unwrap();
                assert!(reads_eof(&mut sock, Duration::from_secs(2)).await, "{sb}");
            }
        }
    }
    eventually(|| h.fake.ssh_tokens.lock().unwrap().len() == 12 && revoked_once_each(&h.fake)).await;
    let (_, text) = send_text(&h.app, get("/api/forwards")).await;
    bodies.push_str(&text);
    for id in &ids {
        let (status, text) = send_text(&h.app, delete(&format!("/api/forwards/{id}"))).await;
        assert_eq!(status, StatusCode::OK);
        bodies.push_str(&text);
    }
    h.state.forwards.shutdown().await;

    CAPTURE.with(|c| c.borrow_mut().take());
    let log = String::from_utf8_lossy(&log.lock().unwrap()).into_owned();
    let audit = std::fs::read_to_string(h.audit.path()).unwrap();
    assert!(!log.is_empty(), "nothing was logged: the capture is not working");
    assert!(log.contains("TRACE"), "trace events were not captured");
    assert!(!h.fake.ssh_tokens.lock().unwrap().is_empty(), "no tokens were issued");
    assert_eq!(log.matches("could not revoke an SSH session token").count(), 3, "each failed revoke is warned about");
    for needle in ["SSHTOKEN-", "bad token;", SENTINEL, REVOKE_SENTINEL] {
        assert!(!bodies.contains(needle), "an HTTP body contains {needle}");
        assert!(!audit.contains(needle), "the audit log contains {needle}");
        assert!(!log.contains(needle), "the log contains {needle}");
    }
    assert_revoked_once_each(&h.fake);
}

#[tokio::test]
async fn health_is_not_callable_from_the_browser() {
    let h = harness(false).await;
    let (status, body) = send(&h.app, post("/api/gw/fake/call/Health", json!({}))).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(body["error"].as_str().unwrap().contains("method not available in the WebUI"), "{body}");
}

#[tokio::test]
async fn route_reports_cli_found_and_cli_command() {
    let h = harness(false).await;
    let (status, body) = send(&h.app, get("/api/gw/fake/sandboxes/demo/ssh-config?workspace=team")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let text = body["text"].as_str().unwrap();
    assert!(text.starts_with("Host openshell-demo.team\n    User sandbox\n"), "{text}");
    let pin = format!("UserKnownHostsFile \"{}/known_hosts/fake/openshell-demo.team\"", h.dir.path().display());
    assert!(text.contains(&pin), "{text}");
    assert!(text.contains(" ssh-proxy --gateway-name fake --name demo --workspace team --known-hosts "), "{text}");
    assert_eq!(body["cli_command"], "openshell -g fake --workspace team sandbox ssh-config demo");
    let found = openshell_webui::local::command::which("openshell").is_some();
    assert_eq!(body["cli_found"], found);
    if !found {
        assert!(text.contains("    ProxyCommand openshell ssh-proxy "), "{text}");
    }

    let (status, body) = send(&h.app, get("/api/gw/fake/sandboxes/demo/ssh-config?workspace=*")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "ssh-config needs the sandbox's workspace");
    let (status, _) = send(&h.app, get("/api/gw/fake/sandboxes/bad%20name/ssh-config?workspace=team")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = send(&h.app, get("/api/gw/nope/sandboxes/demo/ssh-config?workspace=team")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, body) = send(&h.app, get("/api/gw/fake/sandboxes/demo/ssh-config")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["text"].as_str().unwrap().contains("openshell-demo.default"));
}

/// Completes a started flow through `/callback` with `CODE`; returns the
/// callback page and the flow's status (terminal once the callback returned).
async fn complete(h: &Harness, started: &Value) -> (String, Value) {
    let state = url_query(started["authorize_url"].as_str().unwrap())["state"].clone();
    let (_, page) = send_text(&h.app, get(&format!("/callback?state={state}&code={CODE}"))).await;
    (page, flow_status(h, started["flow_id"].as_str().unwrap()).await)
}

fn is_team(scope: &Option<openshell_webui::proto::openshell::datamodel::v1::WorkspaceSelector>) -> bool {
    is_workspace(scope, "team")
}

fn outcome_entries(h: &Harness) -> Vec<Value> {
    authorize_entries(h).into_iter().filter(|e| e["target"]["step"] == "complete").collect()
}

#[tokio::test]
async fn authorize_round_trip_saves_material_without_leaking() {
    let (h, iss) = sso_harness(false).await;
    let (status, started) = authorize(&h, "sso", "team", "access_token", &iss.issuer).await;
    assert_eq!(status, StatusCode::OK, "{started}");
    let (page, poll) = complete(&h, &started).await;
    assert_eq!(poll, json!({"status": "succeeded"}));

    let configs = h.fake.refresh_configs.lock().unwrap().clone();
    assert_eq!(configs.len(), 1);
    let c = &configs[0];
    assert_eq!((c.provider.as_str(), c.credential_key.as_str()), ("sso", "SSO_TOKEN"));
    assert_eq!(c.strategy, ProviderCredentialRefreshStrategy::Oauth2RefreshToken as i32);
    assert_eq!(
        c.material,
        [("client_id".to_owned(), CLIENT_ID.to_owned()), ("refresh_token".to_owned(), FAKE_REFRESH.to_owned())].into()
    );
    assert_eq!(c.secret_material_keys, ["refresh_token"]);
    assert!(is_team(&c.workspace_scope), "the start request's workspace");
    let rotates = h.fake.rotates.lock().unwrap().clone();
    assert_eq!(rotates.len(), 1);
    assert_eq!((rotates[0].provider.as_str(), rotates[0].credential_key.as_str()), ("sso", "SSO_TOKEN"));
    assert!(is_team(&rotates[0].workspace_scope));

    let form = iss.token_requests()[0].clone();
    assert_eq!(form["grant_type"], "authorization_code");
    assert_eq!(form["code"], CODE);
    assert_eq!(form["client_id"], CLIENT_ID);
    assert_eq!(form["redirect_uri"], "http://127.0.0.1:8787/callback");
    let verifier = form["code_verifier"].clone();
    assert!(!verifier.is_empty());

    let audit_file = std::fs::read_to_string(h.audit.path()).unwrap();
    for text in [started.to_string(), page, poll.to_string(), audit_file] {
        for secret in [FAKE_REFRESH, FAKE_ACCESS, CODE, verifier.as_str()] {
            assert!(!text.contains(secret), "{secret} in {text}");
        }
    }
    let entries = h.audit.tail(100);
    let methods: Vec<&str> = entries.iter().map(|e| e["method"].as_str().unwrap()).collect();
    assert_eq!(
        methods[methods.len() - 4..],
        ["ProviderOAuthAuthorize", "ConfigureProviderRefresh", "RotateProviderCredential", "ProviderOAuthAuthorize"]
    );
    let last = entries.last().unwrap();
    assert_eq!(last["target"], json!({"provider": "sso", "credential_key": "access_token", "step": "complete"}));
    assert_eq!(last["result"], "ok");
    assert!(entries.iter().all(|e| e["target"].get("material").is_none()));
    for e in &entries[entries.len() - 3..entries.len() - 1] {
        assert_eq!(e["workspace"], "team");
        assert_eq!(e["result"], "ok");
    }
}

async fn failed_with(h: &Harness, iss: &FakeIssuer, provider: &str, key: &str) -> Value {
    let (status, started) = authorize(h, provider, "team", key, &iss.issuer).await;
    assert_eq!(status, StatusCode::OK, "{started}");
    complete(h, &started).await.1
}

#[tokio::test]
async fn missing_refresh_token_fails_with_the_offline_access_hint() {
    let (h, iss) = sso_harness(false).await;
    iss.set_mode(TokenMode::MissingRefresh);
    let poll = failed_with(&h, &iss, "sso", "access_token").await;
    assert_eq!(poll, json!({"status": "failed", "error": sensitive::text("oauthNoRefreshToken")}));
    assert!(h.fake.refresh_configs.lock().unwrap().is_empty());
    assert!(h.fake.rotates.lock().unwrap().is_empty());
}

#[tokio::test]
async fn blank_refresh_token_is_missing() {
    let (h, iss) = sso_harness(false).await;
    iss.set_mode(TokenMode::BlankRefresh);
    let poll = failed_with(&h, &iss, "sso", "access_token").await;
    assert_eq!(poll, json!({"status": "failed", "error": sensitive::text("oauthNoRefreshToken")}));
    assert!(h.fake.refresh_configs.lock().unwrap().is_empty());
    assert!(h.fake.provider_gets.lock().unwrap().len() == 1, "no re-capture, no gateway call");
}

#[tokio::test]
async fn whitespace_refresh_token_is_missing() {
    let (h, iss) = sso_harness(false).await;
    let snap = provider_oauth::capture(&h.state, "fake", &Workspace::Named("team".into()), "sso", "access_token")
        .await
        .unwrap();
    let completion = provider_oauth::Completion::new(&h.state, snap, CLIENT_ID.into());
    let err = completion.run(tokens("  ")).await.unwrap_err();
    assert_eq!(err.0, sensitive::text("oauthNoRefreshToken"));
    assert!(h.fake.refresh_configs.lock().unwrap().is_empty());
    let _ = iss;
}

fn tokens(refresh: &str) -> oauth::Tokens {
    oauth::Tokens {
        access_token: FAKE_ACCESS.into(),
        refresh_token: Some(refresh.into()),
        id_token: None,
        expires_in: None,
        token_type: None,
    }
}

#[tokio::test]
async fn rotate_failure_reports_saved_material() {
    let (h, iss) = sso_harness(false).await;
    let poll = failed_with(&h, &iss, "sso-rotate-fails", "access_token").await;
    assert_eq!(poll["error"], sensitive::text("oauthSavedRotateFailed"));
    assert_eq!(h.fake.refresh_configs.lock().unwrap().len(), 1);
    let audit_file = std::fs::read_to_string(h.audit.path()).unwrap();
    for text in [poll.to_string(), audit_file] {
        assert!(!text.contains("boom") && !text.contains(SENTINEL), "{text}");
    }
}

#[tokio::test]
async fn a_refused_rotation_is_a_confirmed_failure() {
    let (h, iss) = sso_harness(false).await;
    let poll = failed_with(&h, &iss, "sso-rotate-refused", "access_token").await;
    assert_eq!(poll["error"], sensitive::text("oauthSavedRotateFailed"));
    assert!(!std::fs::read_to_string(h.audit.path()).unwrap().contains(SENTINEL));
}

/// The call failed without the gateway's verdict: it may still be rotating.
#[tokio::test]
async fn a_rotation_without_an_answer_is_unconfirmed() {
    let (h, iss) = sso_harness(false).await;
    let poll = failed_with(&h, &iss, "sso-rotate-lost", "access_token").await;
    assert_eq!(poll["error"], sensitive::text("oauthSavedRotateUnconfirmed"));
    assert_eq!(h.fake.refresh_configs.lock().unwrap().len(), 1);
    assert!(!std::fs::read_to_string(h.audit.path()).unwrap().contains(SENTINEL));
}

/// The gateway answered, but without saying that the rotation failed.
#[tokio::test]
async fn a_rotation_answer_without_a_verdict_is_unconfirmed() {
    for provider in ["sso-rotate-empty", "sso-rotate-status-", "sso-rotate-status-refresh_in_progress"] {
        let (h, iss) = sso_harness(false).await;
        let poll = failed_with(&h, &iss, provider, "access_token").await;
        assert_eq!(poll["error"], sensitive::text("oauthSavedRotateUnconfirmed"), "{provider}");
    }
}

#[tokio::test]
async fn a_rotation_answer_that_needs_reauthorization_is_a_confirmed_failure() {
    let (h, iss) = sso_harness(false).await;
    let poll = failed_with(&h, &iss, "sso-rotate-status-reauthorization_required", "access_token").await;
    assert_eq!(poll["error"], sensitive::text("oauthSavedRotateFailed"));
}

#[tokio::test]
async fn configure_failure_is_sanitized() {
    let (h, iss) = sso_harness(false).await;
    let poll = failed_with(&h, &iss, "sso-deny", "access_token").await;
    assert_eq!(poll, json!({"status": "failed", "error": "permission denied"}));
    assert!(h.fake.rotates.lock().unwrap().is_empty());
    assert!(h.fake.refresh_configs.lock().unwrap().is_empty());
    assert!(!std::fs::read_to_string(h.audit.path()).unwrap().contains(SENTINEL));
}

#[tokio::test]
async fn a_refused_sign_in_is_audited_once_via_on_failure() {
    let (h, iss) = sso_harness(false).await;
    let (_, started) = authorize(&h, "sso", "team", "access_token", &iss.issuer).await;
    let state = url_query(started["authorize_url"].as_str().unwrap())["state"].clone();
    send_text(&h.app, get(&format!("/callback?state={state}&error=access_denied"))).await;
    let poll = flow_status(&h, started["flow_id"].as_str().unwrap()).await;
    assert_eq!(poll["status"], "failed");
    assert!(iss.token_requests().is_empty());
    assert!(h.fake.refresh_configs.lock().unwrap().is_empty());
    let outcomes = outcome_entries(&h);
    assert_eq!(outcomes.len(), 1, "{outcomes:?}");
    assert_eq!(outcomes[0]["result"], "Error");
    assert_eq!(outcomes[0]["error"], "the identity provider rejected the authorization");
}

#[tokio::test]
async fn broker_only_credential_is_configured_under_its_name() {
    let (h, iss) = sso_harness(false).await;
    let (_, started) = authorize(&h, "sso", "team", "user-token", &iss.issuer).await;
    assert_eq!(complete(&h, &started).await.1, json!({"status": "succeeded"}));
    assert_eq!(h.fake.refresh_configs.lock().unwrap()[0].credential_key, "user-token");
}

/// Starts, lets `change` alter the world, completes: nothing may be written.
async fn changed_during_authorization(change: impl FnOnce(&Harness, &FakeIssuer)) {
    let (h, iss) = sso_harness(false).await;
    let (status, started) = authorize(&h, "sso", "team", "access_token", &iss.issuer).await;
    assert_eq!(status, StatusCode::OK, "{started}");
    change(&h, &iss);
    let (_, poll) = complete(&h, &started).await;
    assert_eq!(poll, json!({"status": "failed", "error": sensitive::text("oauthChanged")}));
    assert!(h.fake.refresh_configs.lock().unwrap().is_empty());
    assert!(h.fake.rotates.lock().unwrap().is_empty());
    let outcomes = outcome_entries(&h);
    assert_eq!(outcomes.len(), 1);
    assert_eq!(outcomes[0]["error"], sensitive::text("oauthChanged"));
}

#[tokio::test]
async fn provider_deleted_and_recreated_during_authorization_writes_nothing() {
    changed_during_authorization(|h, _| {
        h.fake.provider_ids.lock().unwrap().insert("sso".into(), "id-sso-2".into());
    })
    .await;
}

#[tokio::test]
async fn profile_token_url_changed_during_authorization_writes_nothing() {
    changed_during_authorization(|h, iss| {
        *h.fake.token_url_override.lock().unwrap() = Some(format!("{}/token2", iss.issuer));
    })
    .await;
}

#[tokio::test]
async fn gateway_reregistered_during_authorization_writes_nothing() {
    changed_during_authorization(|h, _| {
        let path = h.dir.path().join("gateways/fake/metadata.json");
        let mut meta: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        meta["auth_mode"] = json!("plaintext");
        std::fs::write(&path, meta.to_string()).unwrap();
    })
    .await;
}

#[tokio::test]
async fn a_cancel_during_completion_writes_nothing() {
    let (h, iss) = sso_harness(false).await;
    let (_, started) = authorize(&h, "sso", "team", "access_token", &iss.issuer).await;
    assert_eq!(h.fake.provider_gets.lock().unwrap().len(), 1);
    // The completion's re-capture is recorded, then waits: the exchange is over
    // and on_tokens is running, right before the commit checks.
    h.fake.provider_get_gate.close();
    let app = h.app.clone();
    let state = url_query(started["authorize_url"].as_str().unwrap())["state"].clone();
    let cb = tokio::spawn(async move { send_text(&app, get(&format!("/callback?state={state}&code={CODE}"))).await });
    for _ in 0..300 {
        if h.fake.provider_gets.lock().unwrap().len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(h.fake.provider_gets.lock().unwrap().len(), 2, "the completion is re-capturing");
    h.state.oauth.cancel_key("provider-oauth:fake:team:sso:SSO_TOKEN");
    h.fake.provider_get_gate.release(1 << 10);
    cb.await.unwrap();
    let id = started["flow_id"].as_str().unwrap();
    assert_eq!(flow_status(&h, id).await, json!({"status": "cancelled"}));
    assert!(h.fake.refresh_configs.lock().unwrap().is_empty());
    assert!(h.fake.rotates.lock().unwrap().is_empty());
    let outcomes = outcome_entries(&h);
    assert_eq!(outcomes.len(), 1);
    assert_eq!(outcomes[0]["error"], oauth::CANCELLED_TEXT);
}

async fn wait_for_audit(h: &Harness, method: &str) {
    for _ in 0..300 {
        if h.audit.tail(100).iter().any(|e| e["method"] == method) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("no {method} audit entry");
}

async fn slow_completion(h: &Harness) -> Result<(), oauth::FlowError> {
    let ws = Workspace::Named("team".into());
    let snap = provider_oauth::capture(&h.state, "fake", &ws, "sso", "access_token").await.unwrap();
    let c = provider_oauth::Completion::new(&h.state, snap, CLIENT_ID.into()).with_budget(Duration::from_millis(300));
    tokio::time::timeout(Duration::from_secs(3), c.run(tokens(FAKE_REFRESH)))
        .await
        .expect("the completion answers within its budget")
}

#[tokio::test]
async fn a_save_past_the_budget_is_reported_uncertain_and_still_audited() {
    let (h, _iss) = sso_harness(false).await;
    h.fake.configure_gate.close();
    let err = slow_completion(&h).await.unwrap_err();
    assert_eq!(err.0, sensitive::text("outcomeUncertain"));
    // The write was not dropped halfway: it finishes and is audited.
    h.fake.configure_gate.release(1);
    wait_for_audit(&h, "ConfigureProviderRefresh").await;
    wait_for_audit(&h, "RotateProviderCredential").await;
    assert_eq!(h.fake.refresh_configs.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_rotation_past_the_budget_reports_saved_material() {
    let (h, _iss) = sso_harness(false).await;
    h.fake.rotate_gate.close();
    let err = slow_completion(&h).await.unwrap_err();
    // Not a failed rotation: the write task is still rotating.
    assert_eq!(err.0, sensitive::text("oauthSavedRotateUnconfirmed"));
    assert!(h.fake.rotates.lock().unwrap().is_empty());
    h.fake.rotate_gate.release(1);
    wait_for_audit(&h, "RotateProviderCredential").await;
    assert_eq!(h.fake.rotates.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn completions_for_one_credential_do_not_interleave() {
    let (h, _iss) = sso_harness(false).await;
    let ws = Workspace::Named("team".into());
    let snap = provider_oauth::capture(&h.state, "fake", &ws, "sso", "access_token").await.unwrap();
    let a = provider_oauth::Completion::new(&h.state, snap.clone(), CLIENT_ID.into());
    let b = provider_oauth::Completion::new(&h.state, snap, CLIENT_ID.into());
    h.fake.configure_gate.close();
    let ta = tokio::spawn(a.run(tokens("fake-refresh-A")));
    tokio::time::sleep(Duration::from_millis(200)).await;
    let tb = tokio::spawn(b.run(tokens("fake-refresh-B")));
    tokio::time::sleep(Duration::from_millis(200)).await;
    // Both permits at once: without the per-credential lock both saves would
    // run before either rotation.
    h.fake.configure_gate.release(2);
    assert_eq!(ta.await.unwrap(), Ok(()));
    assert_eq!(tb.await.unwrap(), Ok(()));
    let events = h.fake.events.lock().unwrap().clone();
    assert_eq!(
        events,
        [
            ("configure", "fake-refresh-A".to_owned()),
            ("rotate", "sso".to_owned()),
            ("configure", "fake-refresh-B".to_owned()),
            ("rotate", "sso".to_owned()),
        ]
    );
}

#[tokio::test]
async fn a_start_during_completion_is_refused() {
    let (h, iss) = sso_harness(false).await;
    let (_, started) = authorize(&h, "sso", "team", "access_token", &iss.issuer).await;
    h.fake.configure_gate.close();
    let app = h.app.clone();
    let state = url_query(started["authorize_url"].as_str().unwrap())["state"].clone();
    let cb = tokio::spawn(async move { send_text(&app, get(&format!("/callback?state={state}&code={CODE}"))).await });
    let id = started["flow_id"].as_str().unwrap().to_owned();
    for _ in 0..200 {
        if flow_status(&h, &id).await["status"] == "completing" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(flow_status(&h, &id).await["status"], "completing");
    let (status, body) = authorize(&h, "sso", "team", "SSO_TOKEN", &iss.issuer).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"], oauth::KEY_BUSY_TEXT);
    h.fake.configure_gate.release(1);
    cb.await.unwrap();
    assert_eq!(flow_status(&h, &id).await, json!({"status": "succeeded"}));
}

#[cfg(unix)]
#[tokio::test]
async fn read_only_registry_mount_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let h = harness(false).await;
    let (root, gws) = (h.dir.path().to_path_buf(), h.dir.path().join("gateways"));
    let set = |mode| {
        std::fs::set_permissions(&gws, std::fs::Permissions::from_mode(mode)).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    set(0o555);
    if std::fs::write(gws.join(".root-probe"), b"x").is_ok() {
        set(0o755);
        eprintln!("skipped: running with permission overrides (root)");
        return;
    }
    let add = send(
        &h.app,
        post("/api/gateways", json!({"mode": "plaintext", "endpoint": "http://127.0.0.1:1", "name": "new"})),
    )
    .await;
    let remove = send(&h.app, delete("/api/gateways/fake")).await;
    let select = send(&h.app, post("/api/gateways/fake/default", json!({}))).await;
    let (_, session) = send(&h.app, get("/api/session")).await;
    set(0o755);
    for (status, body) in [add, remove, select] {
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"], RegistryWriteError::NotWritable.text());
    }
    assert_eq!(session["registry_writable"], false);
    assert!(gw_path(&h, "fake").join("metadata.json").is_file());
    assert!(!gw_path(&h, "new").exists());
}

#[tokio::test]
async fn registry_writes_are_refused_in_read_only_mode() {
    let h = harness(true).await;
    let before = all_file_text(h.dir.path());
    let add = send(
        &h.app,
        post("/api/gateways", json!({"mode": "plaintext", "endpoint": "http://127.0.0.1:1", "name": "new"})),
    )
    .await;
    let remove = send(&h.app, delete("/api/gateways/fake")).await;
    let select = send(&h.app, post("/api/gateways/fake/default", json!({}))).await;
    for (status, body) in [add, remove, select] {
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"], openshell_webui::error::ApiError::read_only().message);
    }
    assert_eq!(all_file_text(h.dir.path()), before);
}

#[tokio::test]
async fn removing_a_gateway_cancels_its_pending_login() {
    let h = harness(false).await;
    let issuer = common::fake_issuer::FakeIssuer::start().await;
    let discovery = oauth::discover(h.state.oauth.http(), &issuer.issuer).await.unwrap();
    let started = h
        .state
        .oauth
        .start(oauth::FlowSpec {
            discovery,
            client_id: "webui-client".into(),
            scopes: vec!["openid".into()],
            extra_params: vec![],
            key: Some("gateway-login:fake".into()),
            on_tokens: Box::new(|_| Box::pin(async { Ok(()) })),
            on_failure: None,
        })
        .unwrap();
    let (_, body) = send(&h.app, get(&format!("/api/oauth/flows/{}", started.flow_id))).await;
    assert_eq!(body["status"], "pending");
    let (status, _) = send(&h.app, delete("/api/gateways/fake")).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, body) = send(&h.app, get(&format!("/api/oauth/flows/{}", started.flow_id))).await;
    assert_eq!(body["status"], "cancelled");
}

#[tokio::test]
async fn registry_writes_need_origin_and_csrf() {
    let h = harness(false).await;
    let body = json!({"mode": "plaintext", "endpoint": "http://127.0.0.1:1", "name": "new"}).to_string();
    let no_csrf = Request::post("/api/gateways")
        .header("host", HOST)
        .header("origin", format!("http://{HOST}"))
        .body(Body::from(body.clone()))
        .unwrap();
    assert_eq!(send(&h.app, no_csrf).await.0, StatusCode::FORBIDDEN);
    let cross = Request::delete("/api/gateways/fake")
        .header("host", HOST)
        .header("origin", "http://evil.example")
        .header("x-csrf-token", CSRF)
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&h.app, cross).await.0, StatusCode::FORBIDDEN);
    assert!(!gw_path(&h, "new").exists());
    assert!(gw_path(&h, "fake").exists());
}

#[tokio::test]
async fn registry_writes_are_audited_without_credentials() {
    let h = harness(false).await;
    send(&h.app, post("/api/gateways", json!({"mode": "plaintext", "endpoint": "http://127.0.0.1:1", "name": "p"})))
        .await;
    let (status, _) = send(
        &h.app,
        post(
            "/api/gateways",
            json!({"mode": "oidc", "endpoint": "https://127.0.0.1:1", "name": "o", "issuer": "https://idp.example.test/r",
                "client_id": "fake-client-SENTINEL", "audience": "fake-aud", "scopes": "fake:scope"}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    send(&h.app, post("/api/gateways/p/default", json!({}))).await;
    send(&h.app, delete("/api/gateways/p")).await;
    let lines = audit_lines(&h);
    let methods: Vec<_> = lines.iter().map(|l| l["method"].as_str().unwrap().to_owned()).collect();
    assert_eq!(methods, ["GatewayAdd", "GatewayAdd", "GatewaySelect", "GatewayRemove"]);
    assert_eq!(lines[0]["gateway"], "p");
    assert_eq!(lines[0]["target"], json!({"auth_mode": "plaintext", "endpoint": "http://127.0.0.1:1"}));
    assert_eq!(lines[1]["target"], json!({"auth_mode": "oidc", "endpoint": "https://127.0.0.1:1"}));
    assert!(lines[2].get("target").is_none() && lines[3].get("target").is_none());
    let text = audit_text(&h);
    for leak in ["issuer", "client_id", "scopes", "SENTINEL", "idp.example.test", "fake-aud"] {
        assert!(!text.contains(leak), "{leak}");
    }
    // A failed add is audited with the fixed text.
    send(&h.app, post("/api/gateways", json!({"mode": "plaintext", "endpoint": "http://127.0.0.1:1", "name": "fake"})))
        .await;
    let last = audit_lines(&h).pop().unwrap();
    assert_eq!(last["error"], RegistryWriteError::Exists.text());
}

// --- gateway login and logout (PR 12) ----------------------------------------

mod gateway_auth {
    use std::{collections::HashMap, os::unix::fs::PermissionsExt, path::PathBuf};

    use common::fake_issuer::{FAKE_ACCESS, FakeIssuer, TokenMode};
    use openshell_webui::{gateway::login, oauth::OAuthError};

    use super::*;

    fn tok(c: &str) -> String {
        format!("fake-access-for-{c}")
    }

    fn rtok(c: &str) -> String {
        format!("fake-refresh-for-{c}")
    }

    fn gw_dir(h: &Harness, name: &str) -> PathBuf {
        h.dir.path().join("gateways").join(name)
    }

    fn add_oidc_gateway(h: &Harness, name: &str, issuer: &str, extra: Value) {
        let mut meta = json!({"gateway_endpoint": "https://127.0.0.1:1", "auth_mode": "oidc", "oidc_issuer": issuer});
        for (k, v) in extra.as_object().cloned().unwrap_or_default() {
            meta[k] = v;
        }
        std::fs::create_dir_all(gw_dir(h, name)).unwrap();
        std::fs::write(gw_dir(h, name).join("metadata.json"), meta.to_string()).unwrap();
    }

    async fn login_req(h: &Harness, name: &str) -> (StatusCode, Value) {
        send(&h.app, post(&format!("/api/gateways/{name}/login"), json!({}))).await
    }

    async fn logout_req(h: &Harness, name: &str) -> (StatusCode, Value) {
        send(&h.app, post(&format!("/api/gateways/{name}/logout"), json!({}))).await
    }

    fn query(url: &str) -> HashMap<String, String> {
        url::Url::parse(url).unwrap().query_pairs().into_owned().collect()
    }

    /// Starts a login; returns `(flow_id, state)`.
    async fn start_login(h: &Harness, name: &str) -> (String, String) {
        let (status, body) = login_req(h, name).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let state = query(body["authorize_url"].as_str().unwrap())["state"].clone();
        (body["flow_id"].as_str().unwrap().to_owned(), state)
    }

    async fn fetch_text(app: &Router, req: Request<Body>) -> (StatusCode, String) {
        let res = app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    async fn callback(app: &Router, state: &str, code: &str) -> StatusCode {
        fetch_text(app, get(&format!("/callback?state={state}&code={code}"))).await.0
    }

    async fn flow(h: &Harness, id: &str) -> Value {
        send(&h.app, get(&format!("/api/oauth/flows/{id}"))).await.1
    }

    async fn wait_flow(h: &Harness, id: &str, status: &str) {
        for _ in 0..300 {
            if flow(h, id).await["status"] == status {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("flow {id} never reached {status}: {}", flow(h, id).await);
    }

    fn token_json(h: &Harness, name: &str) -> Option<Value> {
        std::fs::read(gw_dir(h, name).join("oidc_token.json")).ok().map(|b| serde_json::from_slice(&b).unwrap())
    }

    fn marker(h: &Harness, name: &str) -> bool {
        gw_dir(h, name).join("oidc_login_prompt_required").exists()
    }

    fn mode(path: &std::path::Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    fn audits(h: &Harness, method: &str) -> Vec<Value> {
        h.audit.tail(100).into_iter().filter(|e| e["method"] == method).collect()
    }

    async fn summary(h: &Harness, name: &str) -> Value {
        let (_, body) = send(&h.app, get("/api/gateways")).await;
        body.as_array().unwrap().iter().find(|g| g["name"] == name).unwrap()["oidc_token"].clone()
    }

    #[tokio::test]
    async fn login_round_trip_writes_the_cli_bundle() {
        let h = harness(false).await;
        let iss = FakeIssuer::start().await;
        iss.set_mode(TokenMode::PerCodeTokens);
        add_oidc_gateway(
            &h,
            "corp",
            &iss.issuer,
            json!({"oidc_client_id":"webui-test","oidc_audience":"api://gw","oidc_scopes":"profile"}),
        );
        assert_eq!(summary(&h, "corp").await, "missing");
        let (status, body) = login_req(&h, "corp").await;
        assert_eq!(status, StatusCode::OK);
        let mut keys: Vec<_> = body.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        assert_eq!(keys, ["authorize_url", "flow_id"]);
        let url = body["authorize_url"].as_str().unwrap();
        assert!(url.starts_with(&format!("{}/authorize?", iss.issuer)), "{url}");
        let q = query(url);
        assert_eq!(q["fixed"], "1");
        assert_eq!(q["client_id"], "webui-test");
        assert_eq!(q["scope"], "openid profile");
        assert_eq!(q["audience"], "api://gw");
        assert_eq!(q["code_challenge_method"], "S256");
        assert!(!q.contains_key("prompt"));
        let id = body["flow_id"].as_str().unwrap();

        assert_eq!(callback(&h.app, &q["state"], "c1").await, StatusCode::OK);
        assert_eq!(flow(&h, id).await["status"], "succeeded");
        let file = gw_dir(&h, "corp").join("oidc_token.json");
        assert_eq!(
            token_json(&h, "corp").unwrap(),
            json!({"access_token": tok("c1"), "refresh_token": rtok("c1"), "issuer": iss.issuer, "client_id": "webui-test"})
        );
        assert_eq!(mode(&file), 0o600);
        assert_eq!(summary(&h, "corp").await, "valid");
        let entries = audits(&h, "GatewayLogin");
        assert_eq!(entries.len(), 1);
        assert_eq!((entries[0]["gateway"].as_str(), entries[0]["result"].as_str()), (Some("corp"), Some("ok")));
        // A plaintext gateway carries no summary.
        let (_, list) = send(&h.app, get("/api/gateways")).await;
        assert!(list.as_array().unwrap().iter().find(|g| g["name"] == "fake").unwrap().get("oidc_token").is_none());
    }

    #[tokio::test]
    async fn logout_then_login_prompts_again() {
        let h = harness(false).await;
        let iss = FakeIssuer::start().await;
        iss.set_mode(TokenMode::PerCodeTokens);
        add_oidc_gateway(&h, "corp", &iss.issuer, json!({}));
        let (_, state) = start_login(&h, "corp").await;
        assert_eq!(callback(&h.app, &state, "c1").await, StatusCode::OK);
        assert_eq!(logout_req(&h, "corp").await, (StatusCode::OK, json!({})));
        assert!(token_json(&h, "corp").is_none());
        assert!(marker(&h, "corp"));
        assert_eq!(audits(&h, "GatewayLogout").last().unwrap()["result"], "ok");
        assert_eq!(summary(&h, "corp").await, "missing");

        let (status, body) = login_req(&h, "corp").await;
        assert_eq!(status, StatusCode::OK);
        let q = query(body["authorize_url"].as_str().unwrap());
        assert_eq!(q["prompt"], "login");
        assert_eq!(callback(&h.app, &q["state"], "c2").await, StatusCode::OK);
        assert!(!marker(&h, "corp"));
        assert_eq!(token_json(&h, "corp").unwrap()["access_token"], tok("c2"));
    }

    #[tokio::test]
    async fn logout_without_token_succeeds_and_sets_marker() {
        let h = harness(false).await;
        add_oidc_gateway(&h, "corp", "https://idp.test", json!({}));
        assert_eq!(logout_req(&h, "corp").await, (StatusCode::OK, json!({})));
        assert_eq!(std::fs::read(gw_dir(&h, "corp").join("oidc_login_prompt_required")).unwrap(), b"1\n");
        assert_eq!(mode(&gw_dir(&h, "corp").join("oidc_login_prompt_required")), 0o600);
        assert!(token_json(&h, "corp").is_none());
        assert_eq!(audits(&h, "GatewayLogout").len(), 1);
    }

    #[tokio::test]
    async fn logout_cancels_a_pending_login() {
        let h = harness(false).await;
        let iss = FakeIssuer::start().await;
        iss.set_mode(TokenMode::PerCodeTokens);
        add_oidc_gateway(&h, "corp", &iss.issuer, json!({}));
        let (id, state) = start_login(&h, "corp").await;
        assert_eq!(logout_req(&h, "corp").await.0, StatusCode::OK);
        assert_eq!(flow(&h, &id).await["status"], "cancelled");
        assert_eq!(callback(&h.app, &state, "c1").await, StatusCode::FORBIDDEN);
        assert!(iss.token_requests().is_empty());
        assert!(token_json(&h, "corp").is_none());
        assert!(marker(&h, "corp"));
        let logins = audits(&h, "GatewayLogin");
        assert_eq!(logins.len(), 1);
        assert_eq!(logins[0]["error"], oauth::CANCELLED_TEXT);
        assert_eq!(audits(&h, "GatewayLogout").len(), 1);
        assert_eq!(audits(&h, "GatewayLogout")[0]["result"], "ok");
    }

    #[tokio::test]
    async fn logout_during_token_exchange_wins() {
        let h = harness(false).await;
        let iss = FakeIssuer::start().await;
        iss.set_mode(TokenMode::Slow(Duration::from_millis(500)));
        add_oidc_gateway(&h, "corp", &iss.issuer, json!({}));
        let (id, state) = start_login(&h, "corp").await;
        let app = h.app.clone();
        let cb = tokio::spawn(async move { callback(&app, &state, "c1").await });
        wait_flow(&h, &id, "completing").await;
        assert_eq!(logout_req(&h, "corp").await.0, StatusCode::OK);
        assert_eq!(cb.await.unwrap(), StatusCode::CONFLICT);
        assert_eq!(flow(&h, &id).await["status"], "cancelled");
        assert!(token_json(&h, "corp").is_none());
        assert!(marker(&h, "corp"));
        let logins = audits(&h, "GatewayLogin");
        assert_eq!(logins.len(), 1);
        assert_eq!(logins[0]["error"], oauth::CANCELLED_TEXT);
    }

    /// The narrower window: the exchange is done and `on_tokens` waits for
    /// the registry transaction when the logout lands. The completion sees
    /// the cancellation inside the transaction and does not commit.
    #[tokio::test]
    async fn logout_while_completion_waits_for_the_lock_wins() {
        let h = harness(false).await;
        let iss = FakeIssuer::start().await;
        iss.set_mode(TokenMode::PerCodeTokens);
        add_oidc_gateway(&h, "corp", &iss.issuer, json!({}));
        let (id, state) = start_login(&h, "corp").await;
        let held = h.state.registry_writer.transaction("corp").await;
        let app = h.app.clone();
        let cb = tokio::spawn(async move { callback(&app, &state, "c1").await });
        for _ in 0..300 {
            if !iss.token_requests().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(flow(&h, &id).await["status"], "completing");
        let app = h.app.clone();
        let lo = tokio::spawn(async move { send(&app, post("/api/gateways/corp/logout", json!({}))).await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(held);
        assert_eq!(cb.await.unwrap(), StatusCode::CONFLICT);
        assert_eq!(lo.await.unwrap().0, StatusCode::OK);
        assert_eq!(flow(&h, &id).await["status"], "cancelled");
        assert!(token_json(&h, "corp").is_none());
        assert!(marker(&h, "corp"));
        let logins = audits(&h, "GatewayLogin");
        assert_eq!(logins.len(), 1);
        assert_eq!(logins[0]["error"], oauth::CANCELLED_TEXT);
    }

    #[tokio::test]
    async fn endpoint_change_during_authorization_is_refused() {
        let h = harness(false).await;
        let iss = FakeIssuer::start().await;
        iss.set_mode(TokenMode::PerCodeTokens);
        add_oidc_gateway(&h, "corp", &iss.issuer, json!({}));
        let (id, state) = start_login(&h, "corp").await;
        add_oidc_gateway(&h, "corp", &iss.issuer, json!({"gateway_endpoint": "https://127.0.0.1:2"}));
        assert_eq!(callback(&h.app, &state, "c1").await, StatusCode::BAD_REQUEST);
        let f = flow(&h, &id).await;
        assert_eq!((f["status"].as_str(), f["error"].as_str()), (Some("failed"), Some(login::GATEWAY_CHANGED)));
        assert!(token_json(&h, "corp").is_none());
        assert_eq!(audits(&h, "GatewayLogin")[0]["error"], login::GATEWAY_CHANGED);
    }

    #[tokio::test]
    async fn gateway_deleted_and_recreated_is_refused() {
        let h = harness(false).await;
        let iss = FakeIssuer::start().await;
        iss.set_mode(TokenMode::PerCodeTokens);
        add_oidc_gateway(&h, "corp", &iss.issuer, json!({}));
        let (id, state) = start_login(&h, "corp").await;
        std::fs::remove_dir_all(gw_dir(&h, "corp")).unwrap();
        callback(&h.app, &state, "c1").await;
        let f = flow(&h, &id).await;
        assert_eq!((f["status"].as_str(), f["error"].as_str()), (Some("failed"), Some(login::GATEWAY_GONE)));
        assert!(!gw_dir(&h, "corp").exists());

        add_oidc_gateway(&h, "corp", &iss.issuer, json!({}));
        let (id, state) = start_login(&h, "corp").await;
        std::fs::remove_dir_all(gw_dir(&h, "corp")).unwrap();
        add_oidc_gateway(&h, "corp", &iss.issuer, json!({"oidc_client_id": "someone-else"}));
        callback(&h.app, &state, "c2").await;
        let f = flow(&h, &id).await;
        assert_eq!((f["status"].as_str(), f["error"].as_str()), (Some("failed"), Some(login::GATEWAY_CHANGED)));
        assert!(token_json(&h, "corp").is_none());
    }

    #[tokio::test]
    async fn two_logins_only_the_newest_commits() {
        let h = harness(false).await;
        let iss = FakeIssuer::start().await;
        iss.set_mode(TokenMode::PerCodeTokens);
        add_oidc_gateway(&h, "corp", &iss.issuer, json!({}));
        // (a) The older one is still pending: the newer start cancels it.
        let (id1, s1) = start_login(&h, "corp").await;
        let (_id2, s2) = start_login(&h, "corp").await;
        assert_eq!(flow(&h, &id1).await["status"], "cancelled");
        assert_eq!(audits(&h, "GatewayLogin").len(), 1);
        assert_eq!(callback(&h.app, &s2, "c2").await, StatusCode::OK);
        assert_eq!(callback(&h.app, &s1, "c1").await, StatusCode::FORBIDDEN);
        let reqs = iss.token_requests();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0]["code"], "c2");
        assert_eq!(token_json(&h, "corp").unwrap()["access_token"], tok("c2"));

        // (b) The older one is exchanging: the newer start is refused.
        iss.set_mode(TokenMode::Slow(Duration::from_millis(500)));
        let (id1, s1) = start_login(&h, "corp").await;
        let app = h.app.clone();
        let cb = tokio::spawn(async move { callback(&app, &s1, "c1").await });
        wait_flow(&h, &id1, "completing").await;
        assert_eq!(
            login_req(&h, "corp").await,
            (StatusCode::CONFLICT, json!({"error": "a sign-in for this is already completing; wait for it to finish"}))
        );
        assert_eq!(cb.await.unwrap(), StatusCode::OK);
        // Slow answers with the fixed token set, not per code.
        assert_eq!(token_json(&h, "corp").unwrap()["access_token"], FAKE_ACCESS);

        let mut names: Vec<String> = std::fs::read_dir(gw_dir(&h, "corp"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names, ["metadata.json", "oidc_token.json"]);
        assert_eq!(mode(&gw_dir(&h, "corp").join("oidc_token.json")), 0o600);
    }

    /// Login A waits in discovery while, optionally, a logout runs and login B starts;
    /// then A's discovery answers. A is refused with `refusal` and B, still
    /// pending, completes and stores its token.
    async fn overtaken_start(logout_between: bool, refusal: &str) {
        let h = harness(false).await;
        let iss = FakeIssuer::start().await;
        iss.set_mode(TokenMode::PerCodeTokens);
        add_oidc_gateway(&h, "corp", &iss.issuer, json!({}));
        let mut gate = iss.gate_discovery();
        let app = h.app.clone();
        let a = tokio::spawn(async move { send(&app, post("/api/gateways/corp/login", json!({}))).await });
        gate.arrived().await;
        if logout_between {
            assert_eq!(logout_req(&h, "corp").await.0, StatusCode::OK);
        }
        let (id, state) = start_login(&h, "corp").await;
        gate.release();
        assert_eq!(a.await.unwrap(), (StatusCode::CONFLICT, json!({ "error": refusal })));

        assert_eq!(flow(&h, &id).await["status"], "pending");
        assert!(audits(&h, "GatewayLogin").is_empty());
        assert_eq!(callback(&h.app, &state, "b1").await, StatusCode::OK);
        assert_eq!(flow(&h, &id).await["status"], "succeeded");
        assert_eq!(token_json(&h, "corp").unwrap()["access_token"], tok("b1"));
        assert_eq!(audits(&h, "GatewayLogin").len(), 1);
    }

    #[tokio::test]
    async fn start_overtaken_by_a_logout_does_not_replace_a_newer_login() {
        overtaken_start(true, login::LOGGED_OUT_DURING_SIGN_IN).await;
    }

    #[tokio::test]
    async fn start_overtaken_by_a_newer_start_does_not_replace_it() {
        overtaken_start(false, oauth::CANCELLED_TEXT).await;
    }

    #[tokio::test]
    async fn idp_refresh_and_expiry_variants_are_stored_like_the_cli() {
        let h = harness(false).await;
        let iss = FakeIssuer::start().await;
        add_oidc_gateway(&h, "corp", &iss.issuer, json!({}));
        for (m, check) in [
            (TokenMode::Minimal, "minimal"),
            (TokenMode::MissingRefresh, "missing"),
            (TokenMode::BlankRefresh, "blank"),
        ] {
            iss.set_mode(m);
            let (_, state) = start_login(&h, "corp").await;
            assert_eq!(callback(&h.app, &state, "c1").await, StatusCode::OK, "{check}");
            let t = token_json(&h, "corp").unwrap();
            let mut keys: Vec<_> = t.as_object().unwrap().keys().cloned().collect();
            keys.sort();
            match check {
                "minimal" => assert_eq!(keys, ["access_token", "client_id", "issuer"]),
                "missing" => assert_eq!(keys, ["access_token", "client_id", "expires_at", "issuer"]),
                _ => assert_eq!(t["refresh_token"], ""),
            }
            assert_eq!(summary(&h, "corp").await, "valid", "{check}");
        }
    }

    #[tokio::test]
    async fn issuer_with_trailing_slash_signs_in_and_is_stored_verbatim() {
        let h = harness(false).await;
        let iss = FakeIssuer::start().await;
        let issuer = format!("{}/", iss.issuer);
        add_oidc_gateway(&h, "corp", &issuer, json!({}));
        let (_, state) = start_login(&h, "corp").await;
        assert_eq!(callback(&h.app, &state, "c1").await, StatusCode::OK);
        assert_eq!(token_json(&h, "corp").unwrap()["issuer"], issuer);
    }

    #[tokio::test]
    async fn login_refusals_use_fixed_texts() {
        let h = harness(false).await;
        let iss = FakeIssuer::start().await;
        let err = |m: &str| json!({ "error": m });
        assert_eq!(login_req(&h, "fake").await, (StatusCode::BAD_REQUEST, err(login::NOT_OIDC)));
        add_oidc_gateway(&h, "cf", &iss.issuer, json!({"auth_mode": "cloudflare_jwt"}));
        assert_eq!(login_req(&h, "cf").await, (StatusCode::BAD_REQUEST, err(login::CLOUDFLARE_USE_CLI)));
        add_oidc_gateway(&h, "noiss", &iss.issuer, json!({"oidc_issuer": null}));
        assert_eq!(login_req(&h, "noiss").await, (StatusCode::BAD_REQUEST, err(login::NO_ISSUER)));

        let closed = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            format!("http://{}", l.local_addr().unwrap())
        };
        add_oidc_gateway(&h, "closed", &closed, json!({}));
        assert_eq!(login_req(&h, "closed").await, (StatusCode::BAD_GATEWAY, err(OAuthError::Unreachable.text())));
        add_oidc_gateway(&h, "corp", &iss.issuer, json!({}));
        iss.set_discovery(
            json!({"issuer": "http://other.test", "authorization_endpoint": format!("{}/authorize", iss.issuer),
                                  "token_endpoint": format!("{}/token", iss.issuer)}),
        );
        assert_eq!(login_req(&h, "corp").await, (StatusCode::BAD_GATEWAY, err(OAuthError::IssuerMismatch.text())));
        iss.set_discovery(iss.default_discovery());

        let gws = h.dir.path().join("gateways");
        std::fs::set_permissions(&gws, std::fs::Permissions::from_mode(0o555)).unwrap();
        let probe_ok = std::fs::write(gws.join(".root-probe"), b"").is_ok();
        if !probe_ok {
            assert_eq!(
                login_req(&h, "corp").await,
                (
                    StatusCode::FORBIDDEN,
                    err(openshell_webui::gateway::registry_write::RegistryWriteError::NotWritable.text())
                )
            );
        }
        let _ = std::fs::remove_file(gws.join(".root-probe"));
        std::fs::set_permissions(&gws, std::fs::Permissions::from_mode(0o755)).unwrap();

        // No redirect URI: 503 before any network call (a closed issuer would give 502).
        let off = harness_with_oauth(false, Updates::new(None), None).await;
        add_oidc_gateway(&off, "closed", &closed, json!({}));
        assert_eq!(login_req(&off, "closed").await, (StatusCode::SERVICE_UNAVAILABLE, err(oauth::NO_REDIRECT_TEXT)));
        assert!(iss.token_requests().is_empty());

        assert_eq!(logout_req(&h, "fake").await, (StatusCode::BAD_REQUEST, err(login::NOT_OIDC)));

        let ro = harness(true).await;
        add_oidc_gateway(&ro, "corp", &iss.issuer, json!({}));
        assert_eq!(login_req(&ro, "corp").await.0, StatusCode::FORBIDDEN);
        assert_eq!(logout_req(&ro, "corp").await.0, StatusCode::FORBIDDEN);
        assert!(!marker(&ro, "corp"));
        assert!(ro.audit.tail(10).is_empty());
    }

    #[tokio::test]
    async fn gateway_auth_routes_validate_names() {
        let h = harness(false).await;
        for name in ["a%20b", "a%2Fb", "..%2Fx", "%2E%2E"] {
            for action in ["login", "logout"] {
                let (status, _) = send(&h.app, post(&format!("/api/gateways/{name}/{action}"), json!({}))).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{name} {action}");
            }
        }
        let mut top: Vec<String> = std::fs::read_dir(h.dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        top.sort();
        assert!(top.iter().all(|n| ["gateways", "audit.jsonl", "roots", "outside"].contains(&n.as_str())), "{top:?}");
        assert_eq!(login_req(&h, "nope").await.0, StatusCode::NOT_FOUND);
        assert_eq!(logout_req(&h, "nope").await.0, StatusCode::NOT_FOUND);
        add_oidc_gateway(&h, "team.gw-1_a", "https://idp.test", json!({}));
        assert_eq!(logout_req(&h, "team.gw-1_a").await.0, StatusCode::OK);
        let no_csrf = Request::post("/api/gateways/team.gw-1_a/logout")
            .header("host", HOST)
            .header("origin", format!("http://{HOST}"))
            .body(Body::empty())
            .unwrap();
        assert_eq!(send(&h.app, no_csrf).await.0, StatusCode::FORBIDDEN);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn login_never_leaks_tokens_code_or_verifier() {
        // Global, and recording only on this thread: shared with the other log-capture tests.
        let logs = capture_logs_on_this_thread();

        let h = harness(false).await;
        let iss = FakeIssuer::start().await;
        iss.set_mode(TokenMode::PerCodeTokens);
        add_oidc_gateway(&h, "corp", &iss.issuer, json!({}));
        let mut bodies = Vec::new();
        let (c1, c2) = ("c1-fake-code-not-real", "c2-fake-code-not-real");

        let (s, body) = fetch_text(&h.app, post("/api/gateways/corp/login", json!({}))).await;
        assert_eq!(s, StatusCode::OK);
        let v: Value = serde_json::from_str(&body).unwrap();
        let state = query(v["authorize_url"].as_str().unwrap())["state"].clone();
        bodies.push(body);
        bodies.push(fetch_text(&h.app, get(&format!("/callback?state={state}&code={c1}"))).await.1);
        bodies.push(fetch_text(&h.app, get(&format!("/api/oauth/flows/{}", v["flow_id"].as_str().unwrap()))).await.1);
        bodies.push(fetch_text(&h.app, get("/api/gateways")).await.1);
        bodies.push(fetch_text(&h.app, post("/api/gateways/corp/logout", json!({}))).await.1);

        iss.set_mode(TokenMode::EchoCodeError);
        let (_, body) = fetch_text(&h.app, post("/api/gateways/corp/login", json!({}))).await;
        let v: Value = serde_json::from_str(&body).unwrap();
        let state = query(v["authorize_url"].as_str().unwrap())["state"].clone();
        bodies.push(body);
        bodies.push(fetch_text(&h.app, get(&format!("/callback?state={state}&code={c2}"))).await.1);
        bodies.push(fetch_text(&h.app, get(&format!("/api/oauth/flows/{}", v["flow_id"].as_str().unwrap()))).await.1);

        let mut secrets = vec![tok(c1), rtok(c1), c1.to_owned(), c2.to_owned()];
        for r in iss.token_requests() {
            secrets.push(r["code_verifier"].clone());
        }
        assert_eq!(iss.token_requests().len(), 2);
        let audit = std::fs::read_to_string(h.audit.path()).unwrap();
        assert!(audit.contains("GatewayLogin") && audit.contains("GatewayLogout"));
        let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        assert!(logs.contains("/callback"), "the capture works");
        for secret in &secrets {
            for b in &bodies {
                assert!(!b.contains(secret.as_str()), "{secret} in a response");
            }
            assert!(!audit.contains(secret.as_str()), "{secret} in the audit log");
            assert!(!logs.contains(secret.as_str()), "{secret} in the log");
        }
    }
}
