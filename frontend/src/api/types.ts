// Shapes of the WebUI's own endpoints. Gateway messages come from the
// generated proto types in src/gen (protojson with proto field names).

export interface Session {
  csrf_token: string
  read_only: boolean
  /** Whether the operator allowlisted endpoints for the Providers page's Model column. */
  model_discovery: boolean
  /** The WebUI can write the OpenShell CLI configuration (not a read-only mount). */
  registry_writable: boolean
  /** The OAuth redirect URI; null when browser sign-in is unavailable. */
  oauth_redirect_uri: string | null
}

/** `useSession()` data: the session plus camelCase views of the newer fields. */
export type SessionView = Session & { registryWritable: boolean; oauthRedirectUri: string | null }

/** `GET /api/oauth/flows/{id}`. */
export interface OAuthFlowState {
  status: 'pending' | 'completing' | 'succeeded' | 'failed' | 'expired' | 'cancelled'
  error?: string
}

/** The WebUI's own version, the local OpenShell CLI's, and the latest release. */
export interface About {
  version: string
  repository: string
  /** Absent when the openshell CLI is not on the WebUI's PATH. */
  openshell_cli_version?: string | null
  /** False when started with --no-update-check. */
  update_check: boolean
  latest_release?: { version: string; url: string } | null
  update_available: boolean
}

/** A gateway registered in the OpenShell CLI. */
export interface Gateway {
  name: string
  endpoint: string
  auth_mode: string
  is_remote: boolean
  remote_host?: string
  oidc_issuer?: string
  active: boolean
  local: boolean
  /** OIDC gateways only: the state of the CLI token file (never the token). */
  oidc_token?: 'valid' | 'expired' | 'missing' | 'unreadable'
}

/** The body of `POST /api/gateways` (`openshell gateway add`). */
export type AddGatewayRequest = { endpoint: string; name?: string; set_default: boolean } & (
  | { mode: 'plaintext' }
  | { mode: 'mtls' }
  | { mode: 'oidc'; issuer: string; client_id?: string; audience?: string; scopes?: string }
)

/** The result of an add. An unreachable gateway is still added, with a warning. */
export interface AddGatewayResponse {
  gateway: Gateway
  reachable: boolean
  warning?: string
  /** `OPENSHELL_GATEWAY` when it overrides the CLI default just written. */
  env_override?: string
}

/** The result of `POST /api/gateways/{name}/default`. */
export interface SetDefaultGatewayResponse {
  active: string
  env_override?: string
}

/** An OpenShell-managed container on the local Docker engine. */
export interface Container {
  id: string
  name: string
  image: string
  state: string
  status: string
  sandbox: string
  /** Workspace of the sandbox (label openshell.ai/sandbox-namespace); empty on older backends. */
  workspace?: string
  role: string
  cpu?: string
  mem?: string
  memPerc?: string
  netIO?: string
  pids?: string
}

export interface GatewayLogLine {
  time: string
  level: string
  file: string
  msg: string
}

export interface GatewayLog {
  dir: string
  lines: GatewayLogLine[]
}

/** GET /api/diagnostics: the WebUI's `openshell doctor check`. */
export interface DockerDiagnostics {
  available: boolean
  version?: string
  docker_host?: string
  /** A fixed text; Docker's own stderr is never returned. */
  error?: string
}
export interface TokenDiagnostics {
  state: 'missing' | 'unreadable' | 'no_access_token' | 'expired' | 'valid'
  expires_at?: string
}
export interface GatewayDiagnostics {
  name: string
  auth_mode: string
  health: 'ok' | 'error'
  error?: string
  latency_ms?: number
  /** `null` unless the gateway uses OIDC. */
  oidc_token: TokenDiagnostics | null
  login_prompt_required: boolean
}
export interface Diagnostics {
  docker: DockerDiagnostics
  gateways: GatewayDiagnostics[]
}

/** GET /api/gw/{gw}/sandboxes/{name}/ssh-config: the CLI's `sandbox ssh-config`. */
export interface SshConfig {
  text: string
  /** Whether the WebUI found `openshell` on its PATH (the block names it). */
  cli_found: boolean
  /** The CLI command that prints the block on another machine. */
  cli_command: string
}

export interface AuditEntry {
  time: string
  gateway: string
  workspace?: string
  method: string
  target?: Record<string, string>
  result: string
  error?: string
}

export interface AuditLog {
  path: string
  entries: AuditEntry[]
}

/** Value the server puts in place of a secret field. Never send it back. */
export const REDACTED = '[redacted]'

/** Workspace selector value that lists every workspace the caller can see. */
export const ALL_WORKSPACES = '*'

/** One entry of a sandbox directory listing. */
export interface FileEntry {
  name: string
  type: 'file' | 'dir' | 'symlink' | 'other'
  size: number
  /** Unix seconds. */
  mtime: number
  /** Octal permission bits, e.g. "644". */
  mode: string
  owner: string
  link_target?: string
}

export interface FileListing {
  path: string
  entries: FileEntry[]
}

/** A host folder the WebUI may offer for mounting (`--mount-root`). */
export interface MountRoot {
  path: string
  label: string
}

export interface MountRoots {
  roots: MountRoot[]
}

export interface HostDirEntry {
  name: string
  path: string
  readable: boolean
  symlink: boolean
  hidden: boolean
}

export interface HostDirListing {
  path: string
  parent: string | null
  entries: HostDirEntry[]
  truncated: boolean
}

/** Whether a model is in memory, as reported by its server; `unknown` unless it says so. */
export type ModelStatus = 'loaded' | 'loading' | 'unloaded' | 'unknown'

export interface ModelInfo {
  id: string
  status: ModelStatus
  /** Context window in tokens, when the server reports it. */
  context?: number
}

/** GET /api/gw/{gw}/providers/{name}/models: what the Model column shows. */
export type ProviderModelsResult =
  | { source: 'endpoint'; server: 'llamacpp' | 'ollama' | 'openai-compatible'; models: ModelInfo[] }
  | { source: 'unsupported'; reason: string }
  | { source: 'unreachable'; reason: string }

/** What a port forward reaches inside the sandbox. */
export type ForwardTarget =
  | { kind: 'tcp'; target_host: string; target_port: number }
  /** The sandbox's SSH server: `ssh -p <local port> sandbox@127.0.0.1`. */
  | { kind: 'ssh' }

/** A port forward from 127.0.0.1 on the WebUI's machine into a sandbox. */
export interface ForwardInfo {
  id: string
  gw: string
  workspace: string
  sandbox: string
  target: ForwardTarget
  local_addr: string
  created_at: string
  connections: number
  /** The last error, as a fixed text. */
  last_error?: string
  /** Set when the forward ended on its own; it stays listed until removed. */
  ended_at?: string
}

/** The POST body of a new forward; no local_port means any free port. */
export type StartForwardBody = ForwardTarget & { local_port?: number }
