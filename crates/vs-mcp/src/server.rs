//! High-performance, transport-agnostic MCP `ProtocolEngine` and stdio loop.
//!
//! Runtime invariants:
//! - Zero `tokio` runtime overhead (~1–2 ms cold start, zero un-cancellable stdin thread hang).
//! - Two-lane dispatch: control requests (`initialize`, `server/discover`, `ping`, `tools/list`,
//!   `notifications/*`) execute inline (`< 200 µs`); `tools/call` executes on bounded worker threads
//!   with cooperative cancellation, per-call timeout, global active-worker cap, and atomic response
//!   suppression on cancel.
//! - Dedicated single-writer thread owns `TransportTx` (`stdout` NDJSON) so concurrent responses
//!   never interleave and `BrokenPipe` exits cleanly with status 0.

#![forbid(unsafe_code)]

use std::collections::{HashMap, VecDeque};
use std::io::{self, BufReader, BufWriter};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{json, Value};

use crate::ops::fs::WorkspaceJail;
use crate::protocol::{
    extract_meta_protocol_version, negotiate_protocol_version, parse_rpc_frame, CallToolResult,
    CancelledParams, IncomingFrame, InitializeParams, JsonRpcResponse, LifecycleState, RequestId,
    SessionMode, ERR_INTERNAL, ERR_INVALID_PARAMS, ERR_INVALID_REQUEST, ERR_METHOD_NOT_FOUND,
    ERR_PARSE, ERR_SERVER_BUSY, ERR_UNSUPPORTED_PROTOCOL_VERSION, STATELESS_PROTOCOL_VERSION,
    SUPPORTED_PROTOCOL_VERSIONS,
};
use crate::sanitize::sanitize_untrusted_text;
use crate::tools::{dispatch_tool, is_known_tool, list_tools, ToolContext};
use crate::transport::{
    BoundedLineReader, NdjsonWriter, ReadFrame, TransportRx, TransportTx,
    MAX_CONSECUTIVE_FRAME_ERRORS,
};
use crate::VERSION;

const MAX_IN_FLIGHT_REQUESTS: usize = 32;
const WRITER_QUEUE_DEPTH: usize = 64;
const EOF_DRAIN_CAP_MS: u64 = 10_000;

const SERVER_INSTRUCTIONS: &str = "VibeSlayer MCP provides workspace-confined security inspection, silent-UX/WCAG/.vsweb CSP auditing, VSPK3 vault verification, 3D leak tracing, and ecosystem stack recommendations (vibe-slayer, proxysnare, veilbreak, crushgrid). Never pass raw hex keys, Base64 secrets, JWTs, or PEM blocks in tool arguments; use 0600 key_file paths inside --root (or --allow-env-key). Read-only mode is enabled by default; pass --allow-write to unlock vs_keygen, vs_vault_seal, vs_vault_unseal, and vs_seal_website. For deep browser stealth/integrity triage or API replay/proxy triage, delegate to veilbreak-mcp or proxysnare-mcp when installed. Long-running daemons (serve, serve-3d, proxysnare protect, veilbreak protect) belong in CLI/deploy workflows, not MCP.";

/// Startup configuration for `vibe-slayer mcp`.
#[derive(Debug, Clone)]
pub struct McpConfig {
    pub root: PathBuf,
    pub allow_write: bool,
    pub allow_env_key: bool,
    pub allow_probe: Vec<SocketAddr>,
    pub max_concurrent: usize,
    pub timeout_ms: u64,
}

impl Default for McpConfig {
    fn default() -> Self {
        Self {
            root: PathBuf::from("."),
            allow_write: false,
            allow_env_key: false,
            allow_probe: Vec::new(),
            max_concurrent: 4,
            timeout_ms: 30_000,
        }
    }
}

/// Fair FIFO `#![forbid(unsafe_code)]` counting semaphore using `Mutex` + `Condvar`.
/// Enqueueing a ticket on the dispatch thread before spawning workers prevents
/// mutex/condvar barging so pipelined calls under `--max-concurrent 1` execute in strict
/// arrival order without starvation.
struct SemState {
    avail: usize,
    next_ticket: u64,
    queue: VecDeque<u64>,
}

struct CountingSemaphore {
    state: Mutex<SemState>,
    cvar: Condvar,
}

struct TicketGuard {
    sem: Arc<CountingSemaphore>,
    ticket: Option<u64>,
}

impl Drop for TicketGuard {
    fn drop(&mut self) {
        if let Some(ticket) = self.ticket.take() {
            let mut st = self
                .sem
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(pos) = st.queue.iter().position(|&t| t == ticket) {
                st.queue.remove(pos);
            }
            self.sem.cvar.notify_all();
        }
    }
}

struct SemaphorePermit {
    sem: Arc<CountingSemaphore>,
}

impl Drop for SemaphorePermit {
    fn drop(&mut self) {
        let mut st = self
            .sem
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.avail = st.avail.saturating_add(1);
        self.sem.cvar.notify_all();
    }
}

impl CountingSemaphore {
    fn new(permits: usize) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(SemState {
                avail: permits.max(1),
                next_ticket: 0,
                queue: VecDeque::new(),
            }),
            cvar: Condvar::new(),
        })
    }

    fn enqueue(self: &Arc<Self>) -> TicketGuard {
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let ticket = st.next_ticket;
        st.next_ticket = st.next_ticket.wrapping_add(1);
        st.queue.push_back(ticket);
        TicketGuard {
            sem: Arc::clone(self),
            ticket: Some(ticket),
        }
    }

    fn notify_cancel(&self) {
        // Lock briefly before notifying so waiting threads cannot miss the wakeup.
        let _guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.cvar.notify_all();
    }

    fn acquire_ticket(
        self: &Arc<Self>,
        mut guard: TicketGuard,
        deadline: Instant,
        cancel: &AtomicBool,
    ) -> Option<SemaphorePermit> {
        let ticket = guard.ticket?;
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            if cancel.load(Ordering::Acquire) {
                drop(st);
                return None;
            }
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                drop(st);
                return None;
            };
            if st.avail > 0 && st.queue.front() == Some(&ticket) {
                st.queue.pop_front();
                st.avail -= 1;
                guard.ticket = None;
                if st.avail > 0 && !st.queue.is_empty() {
                    self.cvar.notify_all();
                }
                return Some(SemaphorePermit {
                    sem: Arc::clone(self),
                });
            }
            let wait_slice = rem.min(Duration::from_millis(50));
            let (next_st, _) = self
                .cvar
                .wait_timeout(st, wait_slice)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            st = next_st;
        }
    }
}

/// RAII active-worker counter guard capping total live OS worker threads across cancelled requests.
struct WorkerSlotGuard {
    active: Arc<AtomicUsize>,
}

impl WorkerSlotGuard {
    fn try_acquire(active: &Arc<AtomicUsize>, max: usize) -> Option<Self> {
        let mut cur = active.load(Ordering::Acquire);
        loop {
            if cur >= max {
                return None;
            }
            match active.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    return Some(Self {
                        active: Arc::clone(active),
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }
}

impl Drop for WorkerSlotGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Tracks active in-flight tool requests per session for duplicate-ID rejection and atomic cancel suppression.
struct InFlightTable {
    map: Mutex<HashMap<RequestId, Arc<AtomicBool>>>,
    drained: Condvar,
}

impl InFlightTable {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            map: Mutex::new(HashMap::new()),
            drained: Condvar::new(),
        })
    }

    fn insert(&self, id: RequestId) -> Result<Arc<AtomicBool>, &'static str> {
        let mut guard = self
            .map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.contains_key(&id) {
            return Err("duplicate in-flight request id");
        }
        if guard.len() >= MAX_IN_FLIGHT_REQUESTS {
            return Err("server busy: max in-flight requests reached");
        }
        let flag = Arc::new(AtomicBool::new(false));
        guard.insert(id, Arc::clone(&flag));
        Ok(flag)
    }

    /// Remove and signal cancellation. Returns true if an active request was cancelled.
    fn cancel(&self, id: &RequestId) -> bool {
        let mut guard = self
            .map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(flag) = guard.remove(id) {
            flag.store(true, Ordering::Release);
            if guard.is_empty() {
                self.drained.notify_all();
            }
            true
        } else {
            false
        }
    }

    /// Claim completion slot atomically ONLY if the map still holds this exact invocation's `flag`
    /// (`Arc::ptr_eq`), preventing ABA cancellation/reuse races across identical `RequestId` values.
    fn complete(&self, id: &RequestId, flag: &Arc<AtomicBool>) -> bool {
        let mut guard = self
            .map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let is_same = guard.get(id).is_some_and(|cur| Arc::ptr_eq(cur, flag));
        if is_same {
            guard.remove(id);
            if guard.is_empty() {
                self.drained.notify_all();
            }
            true
        } else {
            false
        }
    }

    fn cancel_all(&self) {
        let mut guard = self
            .map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for flag in guard.values() {
            flag.store(true, Ordering::Release);
        }
        guard.clear();
        self.drained.notify_all();
    }

    fn wait_drained(&self, max_wait: Duration) {
        let deadline = Instant::now() + max_wait;
        let mut guard = self
            .map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while !guard.is_empty() {
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            let (next, _) = self
                .drained
                .wait_timeout(guard, rem)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard = next;
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ToolCallParams {
    name: String,
    #[serde(default)]
    arguments: Option<Value>,
    #[serde(rename = "_meta", default)]
    _meta: Option<Value>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ToolsListParams {
    #[serde(default)]
    cursor: Option<String>,
    #[serde(rename = "_meta", default)]
    _meta: Option<Value>,
}

/// Dispatch decision returned by `ProtocolEngine::dispatch_frame`.
/// Decoupled from concrete I/O so future loopback Streamable HTTP can reuse the exact engine.
pub enum DispatchAction {
    Reply(Box<JsonRpcResponse>),
    NoReply,
    RunTool {
        id: RequestId,
        tool_name: String,
        arguments: Value,
    },
}

/// Transport-agnostic MCP protocol state machine & dispatcher.
pub struct ProtocolEngine {
    ctx: Arc<ToolContext>,
    semaphore: Arc<CountingSemaphore>,
    active_workers: Arc<AtomicUsize>,
    active_supervisors: Arc<AtomicUsize>,
    timeout_ms: u64,
}

impl ProtocolEngine {
    pub fn new(config: McpConfig) -> Result<Self, String> {
        for addr in &config.allow_probe {
            if !addr.ip().is_loopback()
                || addr.port() == 0
                || matches!(addr, SocketAddr::V6(v6) if v6.scope_id() != 0)
            {
                return Err(format!(
                    "--allow-probe only permits non-zero loopback addresses without IPv6 scope IDs; refusing {addr}"
                ));
            }
        }
        let jail = WorkspaceJail::new(&config.root)?;
        let max_concurrent = config.max_concurrent.clamp(1, 8);
        let timeout_ms = config.timeout_ms.clamp(1_000, 300_000);
        Ok(Self {
            ctx: Arc::new(ToolContext {
                jail,
                allow_write: config.allow_write,
                allow_env_key: config.allow_env_key,
                allow_probe: config.allow_probe,
            }),
            semaphore: CountingSemaphore::new(max_concurrent),
            active_workers: Arc::new(AtomicUsize::new(0)),
            active_supervisors: Arc::new(AtomicUsize::new(0)),
            timeout_ms,
        })
    }

    pub fn context(&self) -> &ToolContext {
        &self.ctx
    }

    /// Process one raw inbound protocol frame against `mode` (stateless or standalone caller).
    pub fn dispatch_frame(&self, mode: &mut SessionMode, frame: IncomingFrame) -> DispatchAction {
        self.dispatch_frame_with_table(mode, frame, None)
    }

    fn dispatch_frame_with_table(
        &self,
        mode: &mut SessionMode,
        frame: IncomingFrame,
        session_in_flight: Option<&InFlightTable>,
    ) -> DispatchAction {
        let msg = match parse_rpc_frame(&frame.raw) {
            Ok(m) => m,
            Err(resp) => return DispatchAction::Reply(resp),
        };

        // Enforce transport routing header parity when provided (e.g. future Streamable HTTP).
        if let Some(ref hint) = frame.meta.method_hint {
            if hint != &msg.method {
                return DispatchAction::Reply(Box::new(JsonRpcResponse::err(
                    msg.id.as_ref(),
                    ERR_INVALID_REQUEST,
                    "Mcp-Method header does not match JSON-RPC method",
                )));
            }
        }
        if frame.meta.name_hint.is_some() && msg.method != "tools/call" {
            return DispatchAction::Reply(Box::new(JsonRpcResponse::err(
                msg.id.as_ref(),
                ERR_INVALID_REQUEST,
                "Mcp-Name header is only valid for tools/call requests",
            )));
        }

        // Notifications have no `id` and never produce a response.
        let Some(id) = msg.id else {
            self.handle_notification(mode, &msg.method, msg.params, session_in_flight);
            return DispatchAction::NoReply;
        };

        // Always-allowed control methods (valid pre-initialize and stateless).
        match msg.method.as_str() {
            "ping" => {
                return DispatchAction::Reply(Box::new(JsonRpcResponse::ok(&id, json!({}))));
            }
            "server/discover" => {
                let advertised_versions: &[&str] = if matches!(mode, SessionMode::Stateless) {
                    &[STATELESS_PROTOCOL_VERSION]
                } else {
                    SUPPORTED_PROTOCOL_VERSIONS
                };
                return DispatchAction::Reply(Box::new(JsonRpcResponse::ok(
                    &id,
                    json!({
                        "resultType": "complete",
                        "supportedVersions": advertised_versions,
                        "capabilities": {
                            "tools": { "listChanged": false }
                        },
                        "_meta": {
                            "io.modelcontextprotocol/serverInfo": {
                                "name": "vibe-slayer",
                                "version": VERSION
                            }
                        },
                        "instructions": SERVER_INSTRUCTIONS,
                        "ttlMs": 300_000,
                        "cacheScope": "public"
                    }),
                )));
            }
            "initialize" => {
                if matches!(mode, SessionMode::Stateless) {
                    return DispatchAction::Reply(Box::new(JsonRpcResponse::err(
                        Some(&id),
                        ERR_INVALID_REQUEST,
                        "initialize is not used in stateless mode; use server/discover or _meta",
                    )));
                }
                if !matches!(mode, SessionMode::Stateful(LifecycleState::Uninitialized)) {
                    return DispatchAction::Reply(Box::new(JsonRpcResponse::err(
                        Some(&id),
                        ERR_INVALID_REQUEST,
                        "server already initialized",
                    )));
                }
                let init_params: InitializeParams = match msg.params {
                    Some(v) => match serde_json::from_value(v) {
                        Ok(p) => p,
                        Err(_) => {
                            return DispatchAction::Reply(Box::new(JsonRpcResponse::err(
                                Some(&id),
                                ERR_INVALID_PARAMS,
                                "invalid initialize params",
                            )));
                        }
                    },
                    None => InitializeParams {
                        protocol_version: None,
                    },
                };
                let negotiated =
                    negotiate_protocol_version(init_params.protocol_version.as_deref());
                *mode = SessionMode::Stateful(LifecycleState::Initializing);
                return DispatchAction::Reply(Box::new(JsonRpcResponse::ok(
                    &id,
                    json!({
                        "protocolVersion": negotiated,
                        "capabilities": {
                            "tools": { "listChanged": false }
                        },
                        "serverInfo": {
                            "name": "vibe-slayer",
                            "version": VERSION
                        },
                        "instructions": SERVER_INSTRUCTIONS
                    }),
                )));
            }
            _ => {}
        }

        // Check stateless 2026-07-28 `_meta` / header version compatibility.
        let meta_ver = match extract_meta_protocol_version(msg.params.as_ref()) {
            Ok(v) => v,
            Err(e) => {
                return DispatchAction::Reply(Box::new(JsonRpcResponse::err(
                    Some(&id),
                    ERR_INVALID_PARAMS,
                    e,
                )));
            }
        };
        if let (Some(hdr_ver), Some(m_ver)) = (frame.meta.protocol_version.as_deref(), meta_ver) {
            if hdr_ver != m_ver {
                return DispatchAction::Reply(Box::new(JsonRpcResponse::err(
                    Some(&id),
                    ERR_INVALID_REQUEST,
                    "Mcp-Protocol-Version header does not match _meta protocolVersion",
                )));
            }
        }
        let effective_ver = meta_ver.or(frame.meta.protocol_version.as_deref());
        let supported_for_mode: &[&str] = if matches!(mode, SessionMode::Stateless) {
            &[STATELESS_PROTOCOL_VERSION]
        } else {
            SUPPORTED_PROTOCOL_VERSIONS
        };
        if let Some(v) = effective_ver {
            if !supported_for_mode.contains(&v) {
                return DispatchAction::Reply(Box::new(JsonRpcResponse::err_with_data(
                    Some(&id),
                    ERR_UNSUPPORTED_PROTOCOL_VERSION,
                    "unsupported MCP protocolVersion",
                    json!({
                        "supported": supported_for_mode,
                        "requested": sanitize_untrusted_text(v, 64),
                    }),
                )));
            }
        }

        let ready = match *mode {
            SessionMode::Stateless => {
                if effective_ver != Some(STATELESS_PROTOCOL_VERSION) {
                    return DispatchAction::Reply(Box::new(JsonRpcResponse::err_with_data(
                        Some(&id),
                        ERR_UNSUPPORTED_PROTOCOL_VERSION,
                        "stateless mode requires protocolVersion 2026-07-28 in _meta or header",
                        json!({
                            "supported": [STATELESS_PROTOCOL_VERSION],
                            "requested": effective_ver.map(|v| sanitize_untrusted_text(v, 64)),
                        }),
                    )));
                }
                true
            }
            SessionMode::Stateful(LifecycleState::Ready) => true,
            SessionMode::Stateful(_) => effective_ver == Some(STATELESS_PROTOCOL_VERSION),
        };
        if !ready {
            return DispatchAction::Reply(Box::new(JsonRpcResponse::err(
                Some(&id),
                ERR_INVALID_REQUEST,
                "Server not initialized (send initialize and notifications/initialized, or use 2026-07-28 _meta)",
            )));
        }

        match msg.method.as_str() {
            "tools/list" => {
                if let Some(p) = msg.params {
                    let parsed: ToolsListParams = match serde_json::from_value(p) {
                        Ok(v) => v,
                        Err(_) => {
                            return DispatchAction::Reply(Box::new(JsonRpcResponse::err(
                                Some(&id),
                                ERR_INVALID_PARAMS,
                                "invalid tools/list params",
                            )));
                        }
                    };
                    if parsed.cursor.is_some() {
                        return DispatchAction::Reply(Box::new(JsonRpcResponse::err(
                            Some(&id),
                            ERR_INVALID_PARAMS,
                            "unknown pagination cursor",
                        )));
                    }
                }
                let tools = list_tools(self.ctx.allow_write);
                DispatchAction::Reply(Box::new(JsonRpcResponse::ok(
                    &id,
                    json!({ "tools": tools }),
                )))
            }
            "tools/call" => {
                let Some(p) = msg.params else {
                    return DispatchAction::Reply(Box::new(JsonRpcResponse::err(
                        Some(&id),
                        ERR_INVALID_PARAMS,
                        "tools/call requires params object with 'name'",
                    )));
                };
                let parsed: ToolCallParams = match serde_json::from_value(p) {
                    Ok(v) => v,
                    Err(_) => {
                        return DispatchAction::Reply(Box::new(JsonRpcResponse::err(
                            Some(&id),
                            ERR_INVALID_PARAMS,
                            "invalid tools/call params (expected {name, arguments?})",
                        )));
                    }
                };
                if let Some(ref name_hint) = frame.meta.name_hint {
                    if name_hint != &parsed.name {
                        return DispatchAction::Reply(Box::new(JsonRpcResponse::err(
                            Some(&id),
                            ERR_INVALID_REQUEST,
                            "Mcp-Name header does not match tools/call name",
                        )));
                    }
                }
                if !is_known_tool(&parsed.name) {
                    return DispatchAction::Reply(Box::new(JsonRpcResponse::err(
                        Some(&id),
                        ERR_INVALID_PARAMS,
                        "unknown tool name",
                    )));
                }
                let args = match parsed.arguments {
                    None | Some(Value::Null) => Value::Object(serde_json::Map::new()),
                    Some(v @ Value::Object(_)) => v,
                    Some(_) => {
                        return DispatchAction::Reply(Box::new(JsonRpcResponse::err(
                            Some(&id),
                            ERR_INVALID_PARAMS,
                            "tools/call arguments must be a JSON object",
                        )));
                    }
                };
                DispatchAction::RunTool {
                    id,
                    tool_name: parsed.name,
                    arguments: args,
                }
            }
            _ => DispatchAction::Reply(Box::new(JsonRpcResponse::err(
                Some(&id),
                ERR_METHOD_NOT_FOUND,
                format!(
                    "method '{}' not found",
                    sanitize_untrusted_text(&msg.method, 64)
                ),
            ))),
        }
    }

    fn handle_notification(
        &self,
        mode: &mut SessionMode,
        method: &str,
        params: Option<Value>,
        session_in_flight: Option<&InFlightTable>,
    ) {
        match method {
            "notifications/initialized" => {
                if matches!(mode, SessionMode::Stateful(LifecycleState::Initializing)) {
                    *mode = SessionMode::Stateful(LifecycleState::Ready);
                }
            }
            "notifications/cancelled" => {
                if let (Some(table), Some(p)) = (session_in_flight, params) {
                    if let Ok(cp) = serde_json::from_value::<CancelledParams>(p) {
                        if let Ok(req_id) = RequestId::from_json_value(&cp.request_id) {
                            let cancelled = table.cancel(&req_id);
                            if cancelled {
                                self.semaphore.notify_cancel();
                            }
                            tracing::debug!(
                                request_id = ?req_id,
                                cancelled,
                                "processed notifications/cancelled"
                            );
                        }
                    }
                }
            }
            _ => {
                // Unknown notifications are silently ignored per JSON-RPC 2.0 / MCP spec.
            }
        }
    }

    /// Run a single process-lifetime stateful session over a `TransportRx` + `TransportTx` pair
    /// (such as `serve_stdio`). Note: a blocking `TransportRx` (e.g. `io::Stdin`) runs on a
    /// dedicated reader thread so stdout `BrokenPipe` exits cleanly without deadlocking;
    /// multi-session embedded callers should invoke [`Self::dispatch_frame`] directly.
    pub fn serve_transport<Rx, Tx>(&self, mut rx: Rx, mut tx: Tx) -> io::Result<()>
    where
        Rx: TransportRx + Send + 'static,
        Tx: TransportTx + Send + 'static,
    {
        let (writer_tx, writer_rx) = mpsc::sync_channel::<JsonRpcResponse>(WRITER_QUEUE_DEPTH);
        let pipe_broken = Arc::new(AtomicBool::new(false));
        let pipe_broken_w = Arc::clone(&pipe_broken);
        let pipe_broken_r = Arc::clone(&pipe_broken);
        let session_in_flight = InFlightTable::new();

        let writer_handle = thread::Builder::new().name("vs-mcp-writer".into()).spawn(
            move || -> io::Result<()> {
                for resp in writer_rx {
                    match tx.send_response(&resp) {
                        Ok(()) => {}
                        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => {
                            pipe_broken_w.store(true, Ordering::Release);
                            return Ok(());
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "mcp writer error");
                            pipe_broken_w.store(true, Ordering::Release);
                            return Err(e);
                        }
                    }
                }
                Ok(())
            },
        )?;

        let (reader_tx, reader_rx) = mpsc::sync_channel::<io::Result<ReadFrame>>(8);
        let _reader_handle =
            thread::Builder::new()
                .name("vs-mcp-reader".into())
                .spawn(move || loop {
                    if pipe_broken_r.load(Ordering::Acquire) {
                        break;
                    }
                    let res = rx.recv_frame();
                    let is_done = matches!(res, Ok(ReadFrame::Eof) | Err(_));
                    if reader_tx.send(res).is_err() || is_done {
                        break;
                    }
                })?;

        let mut mode = SessionMode::Stateful(LifecycleState::Uninitialized);
        let mut consecutive_frame_errors = 0usize;
        let mut read_err: Option<io::Error> = None;

        loop {
            if pipe_broken.load(Ordering::Acquire) {
                break;
            }
            let frame_res = match reader_rx.recv_timeout(Duration::from_millis(50)) {
                Ok(Ok(f)) => f,
                Ok(Err(e)) => {
                    read_err = Some(e);
                    break;
                }
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => break,
            };
            if pipe_broken.load(Ordering::Acquire) {
                break;
            }
            match frame_res {
                ReadFrame::Eof => break,
                ReadFrame::Oversized { limit } => {
                    consecutive_frame_errors += 1;
                    if !send_resp(
                        &writer_tx,
                        JsonRpcResponse::err(
                            None,
                            ERR_INVALID_REQUEST,
                            format!("JSON-RPC frame exceeds {limit} byte limit"),
                        ),
                    ) {
                        break;
                    }
                    if consecutive_frame_errors >= MAX_CONSECUTIVE_FRAME_ERRORS {
                        break;
                    }
                }
                ReadFrame::InvalidUtf8 => {
                    consecutive_frame_errors += 1;
                    if !send_resp(
                        &writer_tx,
                        JsonRpcResponse::err(None, ERR_PARSE, "invalid UTF-8 in JSON-RPC frame"),
                    ) {
                        break;
                    }
                    if consecutive_frame_errors >= MAX_CONSECUTIVE_FRAME_ERRORS {
                        break;
                    }
                }
                ReadFrame::Frame(frame) => {
                    consecutive_frame_errors = 0;
                    match self.dispatch_frame_with_table(&mut mode, frame, Some(&session_in_flight))
                    {
                        DispatchAction::NoReply => {}
                        DispatchAction::Reply(resp) => {
                            if !send_resp(&writer_tx, *resp) {
                                break;
                            }
                        }
                        DispatchAction::RunTool {
                            id,
                            tool_name,
                            arguments,
                        } => {
                            self.spawn_tool_worker(
                                &session_in_flight,
                                id,
                                tool_name,
                                arguments,
                                &writer_tx,
                            );
                        }
                    }
                }
            }
        }

        // Graceful EOF drain: wait for active workers up to min(timeout_ms, 10s), then cancel stragglers.
        if pipe_broken.load(Ordering::Acquire) || read_err.is_some() {
            session_in_flight.cancel_all();
            self.semaphore.notify_cancel();
        } else {
            let drain_ms = self.timeout_ms.min(EOF_DRAIN_CAP_MS);
            session_in_flight.wait_drained(Duration::from_millis(drain_ms));
            session_in_flight.cancel_all();
            self.semaphore.notify_cancel();
        }

        drop(writer_tx);
        let writer_res = writer_handle
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("mcp writer thread panicked")));

        if let Some(e) = read_err {
            return Err(e);
        }
        writer_res
    }

    fn spawn_tool_worker(
        &self,
        session_in_flight: &Arc<InFlightTable>,
        id: RequestId,
        tool_name: String,
        arguments: Value,
        writer_tx: &SyncSender<JsonRpcResponse>,
    ) {
        let Some(worker_slot) =
            WorkerSlotGuard::try_acquire(&self.active_workers, MAX_IN_FLIGHT_REQUESTS)
        else {
            let _ = send_resp(
                writer_tx,
                JsonRpcResponse::err(
                    Some(&id),
                    ERR_SERVER_BUSY,
                    "server busy: active worker limit reached",
                ),
            );
            return;
        };

        let Some(sup_slot) =
            WorkerSlotGuard::try_acquire(&self.active_supervisors, MAX_IN_FLIGHT_REQUESTS)
        else {
            drop(worker_slot);
            let _ = send_resp(
                writer_tx,
                JsonRpcResponse::err(
                    Some(&id),
                    ERR_SERVER_BUSY,
                    "server busy: active response supervisor limit reached",
                ),
            );
            return;
        };

        let cancel_flag = match session_in_flight.insert(id.clone()) {
            Ok(flag) => flag,
            Err(reason) => {
                drop(sup_slot);
                drop(worker_slot);
                let code = if reason.contains("busy") {
                    ERR_SERVER_BUSY
                } else {
                    ERR_INVALID_REQUEST
                };
                let _ = send_resp(writer_tx, JsonRpcResponse::err(Some(&id), code, reason));
                return;
            }
        };

        let ctx = Arc::clone(&self.ctx);
        let in_flight = Arc::clone(session_in_flight);
        let sem = Arc::clone(&self.semaphore);
        let tx = writer_tx.clone();
        let timeout = Duration::from_millis(self.timeout_ms);
        let started = Instant::now();

        let (done_tx, done_rx) = mpsc::channel::<Result<CallToolResult, (i64, String)>>();
        let work_cancel = Arc::clone(&cancel_flag);
        let work_name = tool_name.clone();
        let deadline = started + timeout;
        let ticket_guard = self.semaphore.enqueue();

        // Spawn worker executing bounded tool call; ticket + permit + worker_slot stay RAII-bound.
        let spawn_res = thread::Builder::new()
            .name("vs-mcp-tool".into())
            .spawn(move || {
                let _slot = worker_slot;
                let Some(_permit) = sem.acquire_ticket(ticket_guard, deadline, &work_cancel) else {
                    return;
                };
                if work_cancel.load(Ordering::Acquire) {
                    return;
                }
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    dispatch_tool(&ctx, &work_name, arguments, &work_cancel)
                }));
                let res = match outcome {
                    Ok(r) => r,
                    Err(_) => Err((ERR_INTERNAL, "internal tool fault".into())),
                };
                let _ = done_tx.send(res);
            });

        if spawn_res.is_err() {
            cancel_flag.store(true, Ordering::Release);
            self.semaphore.notify_cancel();
            if in_flight.complete(&id, &cancel_flag) {
                let _ = send_resp(
                    &tx,
                    JsonRpcResponse::err(Some(&id), ERR_INTERNAL, "failed to spawn tool worker"),
                );
            }
            return;
        }

        // Lightweight supervisor waits for completion, timeout, or cooperative cancel.
        let sup_in_flight = Arc::clone(session_in_flight);
        let sup_id = id.clone();
        let sup_tx = writer_tx.clone();
        let sup_cancel = Arc::clone(&cancel_flag);
        let sup_sem = Arc::clone(&self.semaphore);

        let sup_spawn = thread::Builder::new()
            .name("vs-mcp-wait".into())
            .spawn(move || {
                let _sup_slot = sup_slot;
                let emit_timeout = || {
                    sup_cancel.store(true, Ordering::Release);
                    sup_sem.notify_cancel();
                    if sup_in_flight.complete(&sup_id, &sup_cancel) {
                        let res = CallToolResult::tool_error(
                            "TIMEOUT",
                            format!("Tool '{tool_name}' exceeded execution timeout."),
                            Some("Narrow target scope or increase --timeout-ms."),
                        );
                        if let Ok(val) = serde_json::to_value(res) {
                            let _ = send_resp(&sup_tx, JsonRpcResponse::ok(&sup_id, val));
                        }
                    }
                    tracing::warn!(
                        request_id = ?sup_id,
                        tool = %tool_name,
                        duration_ms = started.elapsed().as_millis() as u64,
                        outcome = "timeout",
                        "mcp tool timed out"
                    );
                };

                loop {
                    if sup_cancel.load(Ordering::Acquire) {
                        return;
                    }
                    let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                        emit_timeout();
                        return;
                    };

                    match done_rx.recv_timeout(rem.min(Duration::from_millis(50))) {
                        Ok(outcome) => {
                            if !sup_in_flight.complete(&sup_id, &sup_cancel) {
                                // Cancelled atomically before completion — suppress response!
                                return;
                            }
                            let outcome_label = match &outcome {
                                Ok(call_res) if call_res.is_error == Some(true) => "tool_error",
                                Ok(_) => "ok",
                                Err(_) => "rpc_error",
                            };
                            let resp = match outcome {
                                Ok(call_res) => match serde_json::to_value(&call_res) {
                                    Ok(v) => JsonRpcResponse::ok(&sup_id, v),
                                    Err(_) => JsonRpcResponse::err(
                                        Some(&sup_id),
                                        ERR_INTERNAL,
                                        "failed to encode tool result",
                                    ),
                                },
                                Err((code, msg)) => JsonRpcResponse::err(Some(&sup_id), code, msg),
                            };
                            let _ = send_resp(&sup_tx, resp);
                            tracing::info!(
                                request_id = ?sup_id,
                                tool = %tool_name,
                                duration_ms = started.elapsed().as_millis() as u64,
                                outcome = outcome_label,
                                "mcp tool completed"
                            );
                            return;
                        }
                        Err(RecvTimeoutError::Timeout) => continue,
                        Err(RecvTimeoutError::Disconnected) => {
                            if sup_cancel.load(Ordering::Acquire) {
                                return;
                            }
                            if Instant::now() >= deadline {
                                emit_timeout();
                                return;
                            }
                            if sup_in_flight.complete(&sup_id, &sup_cancel) {
                                let _ = send_resp(
                                    &sup_tx,
                                    JsonRpcResponse::err(
                                        Some(&sup_id),
                                        ERR_INTERNAL,
                                        "tool worker terminated unexpectedly",
                                    ),
                                );
                            }
                            return;
                        }
                    }
                }
            });

        if sup_spawn.is_err() {
            cancel_flag.store(true, Ordering::Release);
            self.semaphore.notify_cancel();
            if session_in_flight.complete(&id, &cancel_flag) {
                let _ = send_resp(
                    writer_tx,
                    JsonRpcResponse::err(
                        Some(&id),
                        ERR_INTERNAL,
                        "failed to spawn tool supervisor",
                    ),
                );
            }
        }
    }
}

fn send_resp(tx: &SyncSender<JsonRpcResponse>, resp: JsonRpcResponse) -> bool {
    tx.send(resp).is_ok()
}

/// Serve MCP over process `stdin` / `stdout` using `BoundedLineReader` + `NdjsonWriter`.
pub fn serve_stdio(config: McpConfig) -> Result<(), String> {
    let engine = ProtocolEngine::new(config)?;
    let stdin = io::stdin();
    let stdout = io::stdout();
    let rx = BoundedLineReader::new(BufReader::with_capacity(16 * 1024, stdin));
    let tx = NdjsonWriter::new(BufWriter::with_capacity(64 * 1024, stdout));
    engine
        .serve_transport(rx, tx)
        .map_err(|e| format!("mcp stdio transport failed: {e}"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn counting_semaphore_enforces_strict_fifo_and_cancel_cleanup() {
        let sem = CountingSemaphore::new(1);
        let cancel_none = Arc::new(AtomicBool::new(false));
        let cancel_mid = Arc::new(AtomicBool::new(false));
        let deadline = Instant::now() + Duration::from_secs(5);

        let t0 = sem.enqueue();
        let t1 = sem.enqueue();
        let t2 = sem.enqueue();
        let t3 = sem.enqueue();

        let p0 = sem
            .acquire_ticket(t0, deadline, &cancel_none)
            .expect("head ticket acquires immediately");

        let order = Arc::new(Mutex::new(Vec::<usize>::new()));

        // Spawn out-of-order (t3 first, then t2, then t1) to stress-test anti-barging FIFO.
        let sem3 = Arc::clone(&sem);
        let ord3 = Arc::clone(&order);
        let c3 = Arc::clone(&cancel_none);
        let h3 = thread::spawn(move || {
            let _p = sem3.acquire_ticket(t3, deadline, &c3).expect("t3 acquires");
            ord3.lock().unwrap().push(3);
        });

        let sem2 = Arc::clone(&sem);
        let ord2 = Arc::clone(&order);
        let c2 = Arc::clone(&cancel_none);
        let h2 = thread::spawn(move || {
            let _p = sem2.acquire_ticket(t2, deadline, &c2).expect("t2 acquires");
            ord2.lock().unwrap().push(2);
        });

        let sem1 = Arc::clone(&sem);
        let c1 = Arc::clone(&cancel_mid);
        let h1 = thread::spawn(move || {
            assert!(sem1.acquire_ticket(t1, deadline, &c1).is_none());
        });

        thread::sleep(Duration::from_millis(20));
        cancel_mid.store(true, Ordering::Release);
        sem.notify_cancel();
        drop(p0);

        h1.join().unwrap();
        h2.join().unwrap();
        h3.join().unwrap();

        assert_eq!(*order.lock().unwrap(), vec![2, 3]);
    }
}
