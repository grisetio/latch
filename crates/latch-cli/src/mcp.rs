//! Stdio JSON-RPC 2.0 MCP server (`latch mcp`) exposing value-free `latch_catalog`,
//! `latch_status`, and `latch_request` tools (returning MCP `-32042`
//! `URLElicitationRequiredError` when human secret onboarding is needed).

use crate::client::send_agent_request;
use latch_protocol::{AgentRequest, AgentResponsePayload, CapId, CapVerb, DecisionCode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::io::{BufRead as _, Write};
use std::path::Path;

pub const MCP_URL_ELICITATION_REQUIRED_CODE: i64 = -32042;
const JSONRPC_METHOD_NOT_FOUND: i64 = -32601;
const JSONRPC_INVALID_PARAMS: i64 = -32602;
const JSONRPC_INTERNAL_ERROR: i64 = -32603;

#[derive(Deserialize)]
struct JsonRpcRequest {
    #[expect(dead_code, reason = "validated as part of JSON-RPC 2.0 wire envelope")]
    jsonrpc: String,
    #[serde(default)]
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Serialize)]
struct JsonRpcResponse {
    jsonrpc: &'static str,
    id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<JsonRpcError>,
}

#[derive(Serialize)]
struct JsonRpcError {
    code: i64,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<Value>,
}

pub fn serve_mcp_stdio(agent_socket: &Path, session_id: &str) -> Result<(), std::io::Error> {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();

    for line_res in stdin.lock().lines() {
        let line = line_res?;
        if line.trim().is_empty() {
            continue;
        }
        let req: JsonRpcRequest = match serde_json::from_str(&line) {
            Ok(r) => r,
            Err(e) => {
                let err_resp = JsonRpcResponse {
                    jsonrpc: "2.0",
                    id: Value::Null,
                    result: None,
                    error: Some(JsonRpcError {
                        code: -32700,
                        message: format!("parse error: {e}"),
                        data: None,
                    }),
                };
                write_json_line(&mut stdout, &err_resp)?;
                continue;
            }
        };

        let Some(id) = req.id else {
            // JSON-RPC notification (e.g. `notifications/initialized`): no reply.
            continue;
        };

        let resp = handle_mcp_request(id, &req.method, &req.params, agent_socket, session_id);
        write_json_line(&mut stdout, &resp)?;
    }
    Ok(())
}

fn write_json_line(out: &mut impl Write, resp: &JsonRpcResponse) -> Result<(), std::io::Error> {
    if let Ok(text) = serde_json::to_string(resp) {
        writeln!(out, "{text}")?;
        out.flush()?;
    }
    Ok(())
}

fn handle_mcp_request(
    id: Value,
    method: &str,
    params: &Value,
    agent_socket: &Path,
    session_id: &str,
) -> JsonRpcResponse {
    match method {
        "initialize" => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(json!({
                "protocolVersion": "2025-03-26",
                "capabilities": {
                    "tools": {}
                },
                "serverInfo": {
                    "name": "latch",
                    "version": env!("CARGO_PKG_VERSION")
                }
            })),
            error: None,
        },
        "tools/list" => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(json!({
                "tools": [
                    {
                        "name": "latch_catalog",
                        "description": "List available value-free secret capabilities from latchd",
                        "inputSchema": {
                            "type": "object",
                            "properties": {},
                            "additionalProperties": false
                        }
                    },
                    {
                        "name": "latch_status",
                        "description": "Inspect latchd lock state, active capability leases, and proxy endpoints (value-free)",
                        "inputSchema": {
                            "type": "object",
                            "properties": {},
                            "additionalProperties": false
                        }
                    },
                    {
                        "name": "latch_request",
                        "description": "Request an attenuated capability lease from latchd",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "cap_id": { "type": "string" },
                                "verb": { "type": "string" },
                                "why": { "type": "string" },
                                "host": { "type": "string" },
                                "methods": { "type": "array", "items": { "type": "string" } },
                                "ttl_secs": { "type": "integer" },
                                "max_uses": { "type": "integer" }
                            },
                            "required": ["cap_id", "why"]
                        }
                    }
                ]
            })),
            error: None,
        },
        "tools/call" => handle_tool_call(id, params, agent_socket, session_id),
        other => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError {
                code: JSONRPC_METHOD_NOT_FOUND,
                message: format!("unknown method `{other}`"),
                data: None,
            }),
        },
    }
}

fn handle_tool_call(
    id: Value,
    params: &Value,
    agent_socket: &Path,
    session_id: &str,
) -> JsonRpcResponse {
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError {
                code: JSONRPC_INVALID_PARAMS,
                message: "missing tool `name`".to_owned(),
                data: None,
            }),
        };
    };
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));

    match name {
        "latch_catalog" => {
            match send_agent_request(agent_socket, session_id, AgentRequest::Catalog) {
                Ok(resp) => tool_json_result(id, &resp),
                Err(e) => internal_err(id, e.to_string()),
            }
        }
        "latch_status" => {
            match send_agent_request(agent_socket, session_id, AgentRequest::Status) {
                Ok(resp) => tool_json_result(id, &resp),
                Err(e) => internal_err(id, e.to_string()),
            }
        }
        "latch_request" => {
            let Some(cap_str) = args.get("cap_id").and_then(Value::as_str) else {
                return JsonRpcResponse {
                    jsonrpc: "2.0",
                    id,
                    result: None,
                    error: Some(JsonRpcError {
                        code: JSONRPC_INVALID_PARAMS,
                        message: "missing `cap_id`".to_owned(),
                        data: None,
                    }),
                };
            };
            let Ok(cap_id) = CapId::new(cap_str.to_owned()) else {
                return JsonRpcResponse {
                    jsonrpc: "2.0",
                    id,
                    result: None,
                    error: Some(JsonRpcError {
                        code: JSONRPC_INVALID_PARAMS,
                        message: format!("invalid cap_id `{cap_str}`"),
                        data: None,
                    }),
                };
            };
            let purpose = args
                .get("why")
                .and_then(Value::as_str)
                .unwrap_or("mcp request")
                .to_owned();
            let verb = match args.get("verb").and_then(Value::as_str) {
                Some(v) => match serde_json::from_value::<CapVerb>(Value::String(v.to_owned())) {
                    Ok(parsed) => parsed,
                    Err(_) => {
                        return JsonRpcResponse {
                            jsonrpc: "2.0",
                            id,
                            result: None,
                            error: Some(JsonRpcError {
                                code: JSONRPC_INVALID_PARAMS,
                                message: format!("unknown verb `{v}`"),
                                data: None,
                            }),
                        };
                    }
                },
                None => resolve_verb_from_catalog(agent_socket, session_id, &cap_id)
                    .unwrap_or(CapVerb::HttpProxy),
            };
            let host = args.get("host").and_then(Value::as_str).map(str::to_owned);
            let methods = args.get("methods").and_then(Value::as_array).map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            });
            let ttl_secs = args.get("ttl_secs").and_then(Value::as_u64);
            let max_uses = args
                .get("max_uses")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok());

            match send_agent_request(
                agent_socket,
                session_id,
                AgentRequest::RequestApproval {
                    cap_id: cap_id.clone(),
                    verb,
                    purpose,
                    host,
                    methods,
                    ttl_secs,
                    max_uses,
                },
            ) {
                Ok(resp) => {
                    // Return MCP -32042 URLElicitationRequiredError when human secret onboarding is needed!
                    let is_pending_onboarding = resp.code == DecisionCode::NoCapability
                        && resp
                            .message
                            .as_deref()
                            .is_some_and(|m| m.contains("pending_onboarding"));
                    if is_pending_onboarding {
                        return JsonRpcResponse {
                            jsonrpc: "2.0",
                            id,
                            result: None,
                            error: Some(JsonRpcError {
                                code: MCP_URL_ELICITATION_REQUIRED_CODE,
                                message: format!(
                                    "URLElicitationRequiredError: capability `{cap_id}` requires human secret onboarding"
                                ),
                                data: Some(json!({
                                    "elicitations": [{
                                        "mode": "url",
                                        "elicitationId": format!("onboard-{cap_id}"),
                                        "url": format!("latch://onboard/{cap_id}"),
                                        "message": format!("Human onboarding required to bind secret for capability `{cap_id}`")
                                    }]
                                })),
                            }),
                        };
                    }
                    tool_json_result(id, &resp)
                }
                Err(e) => internal_err(id, e.to_string()),
            }
        }
        other => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError {
                code: JSONRPC_METHOD_NOT_FOUND,
                message: format!("unknown tool `{other}`"),
                data: None,
            }),
        },
    }
}

fn resolve_verb_from_catalog(
    agent_socket: &Path,
    session_id: &str,
    cap_id: &CapId,
) -> Option<CapVerb> {
    let resp = send_agent_request(agent_socket, session_id, AgentRequest::Catalog).ok()?;
    let Some(AgentResponsePayload::Catalog { entries }) = resp.payload else {
        return None;
    };
    entries
        .into_iter()
        .find(|e| e.id == *cap_id)
        .map(|e| e.verb)
}

fn tool_json_result<T: Serialize>(id: Value, value: &T) -> JsonRpcResponse {
    let text = serde_json::to_string(value).unwrap_or_else(|_| "{}".to_owned());
    JsonRpcResponse {
        jsonrpc: "2.0",
        id,
        result: Some(json!({
            "content": [{
                "type": "text",
                "text": text
            }]
        })),
        error: None,
    }
}

fn internal_err(id: Value, message: String) -> JsonRpcResponse {
    JsonRpcResponse {
        jsonrpc: "2.0",
        id,
        result: None,
        error: Some(JsonRpcError {
            code: JSONRPC_INTERNAL_ERROR,
            message,
            data: None,
        }),
    }
}
