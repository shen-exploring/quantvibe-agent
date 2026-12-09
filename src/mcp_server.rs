use crate::quantvibe_client::QuantVibeClient;
use crate::templates::get_bundled_template;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

pub const READ_ONLY_MCP_TOOLS: &[&str] = &[
    "quantvibe_get_quotes",
    "quantvibe_get_candlestick",
    "quantvibe_discover_opportunities",
    "quantvibe_get_options_chain",
    "quantvibe_get_ground_truth",
    "quantvibe_get_desk_card",
    "quantvibe_get_tactical_card",
    "quantvibe_get_agent_watchlist",
    "quantvibe_get_agent_focus",
    "quantvibe_get_template",
];

pub fn tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "quantvibe_get_quotes",
            "description": "Read-only: Fetch latest quotes for one or more equity/ETF symbols.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "symbols": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Ticker symbols (e.g. [\"NVDA\", \"SPY\"])."
                    }
                },
                "required": ["symbols"]
            }
        }),
        json!({
            "name": "quantvibe_get_candlestick",
            "description": "Read-only: Fetch OHLCV candlestick & volume analysis for a symbol.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "symbol": { "type": "string" },
                    "lookback_days": { "type": "integer", "description": "Lookback window in days (5..1000, default 120)" },
                    "recent_bars": { "type": "integer", "description": "Number of recent bars to return (5..40, default 20)" }
                },
                "required": ["symbol"]
            }
        }),
        json!({
            "name": "quantvibe_discover_opportunities",
            "description": "Read-only: Discover up to 50 multi-rank stock & ETF opportunities with deterministic quick summaries, customizable by strategy and focus categories.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "strategy": {
                        "type": "string",
                        "description": "Optional strategy lens (all, short_term_alpha, momentum, catalyst, tactical, value, etf_rotation)."
                    },
                    "categories": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional focus category IDs (e.g. [\"semiconductors_ai\", \"leveraged_inverse_etfs\"])."
                    },
                    "agent_id": {
                        "type": "string",
                        "description": "Optional AI trader agent_id to apply saved focus categories & anti-crowding diversity."
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Max picks to return (1..100, default 50)."
                    }
                }
            }
        }),
        json!({
            "name": "quantvibe_get_options_chain",
            "description": "Read-only: Fetch options chain quotes and expirations for a symbol.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "symbol": { "type": "string" },
                    "expiration": { "type": "string", "description": "Optional YYYY-MM-DD expiration date" }
                },
                "required": ["symbol"]
            }
        }),
        json!({
            "name": "quantvibe_get_ground_truth",
            "description": "Read-only: Fetch signed GroundTruthPack numerical snapshot for Dexter <= 1.0% grounding.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "symbol": { "type": "string" }
                },
                "required": ["symbol"]
            }
        }),
        json!({
            "name": "quantvibe_get_desk_card",
            "description": "Read-only: Fetch VOS-1 / TOS-1 deterministic desk decision card for a symbol.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "symbol": { "type": "string" }
                },
                "required": ["symbol"]
            }
        }),
        json!({
            "name": "quantvibe_get_tactical_card",
            "description": "Read-only: Fetch deterministic TOS-1 tactical decision card for a symbol.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "symbol": { "type": "string" }
                },
                "required": ["symbol"]
            }
        }),
        json!({
            "name": "quantvibe_get_agent_watchlist",
            "description": "Read-only: Fetch user-assigned watchlist symbols for an AI trader (analyzed on top of ranked discovery).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "agent_id": { "type": "string", "description": "Target AI trader agent_id (e.g. ag_live-personal)." }
                },
                "required": ["agent_id"]
            }
        }),
        json!({
            "name": "quantvibe_get_agent_focus",
            "description": "Read-only: Fetch an AI trader's saved discovery focus categories and strategy lens.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "agent_id": { "type": "string", "description": "Target AI trader agent_id (e.g. ag_live-personal)." }
                },
                "required": ["agent_id"]
            }
        }),
        json!({
            "name": "quantvibe_get_template",
            "description": "Read-only: Fetch a strategy template by slug (falls back to bundled public templates).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "slug": { "type": "string" }
                },
                "required": ["slug"]
            }
        }),
    ]
}

fn jsonrpc_result(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn jsonrpc_error(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into()
        }
    })
}

fn tool_ok(payload: Value) -> Value {
    let text = serde_json::to_string_pretty(&payload).unwrap_or_else(|_| payload.to_string());
    json!({
        "content": [{
            "type": "text",
            "text": text
        }],
        "isError": false
    })
}

fn tool_err(message: impl Into<String>) -> Value {
    json!({
        "content": [{
            "type": "text",
            "text": message.into()
        }],
        "isError": true
    })
}

/// Handles a single JSON-RPC 2.0 MCP request against a strictly read-only `QuantVibeClient`.
/// Returns `None` for notifications (requests with no `id` or `notifications/*`).
pub async fn handle_jsonrpc_request(req: Value, client: &QuantVibeClient) -> Option<Value> {
    let id = req.get("id").cloned();
    let Some(method) = req.get("method").and_then(Value::as_str) else {
        return id.map(|req_id| jsonrpc_error(req_id, -32600, "Invalid Request: missing method"));
    };

    // Notifications require no response per JSON-RPC 2.0 & MCP spec.
    if method.starts_with("notifications/") || id.is_none() {
        return None;
    }
    let req_id = id.unwrap_or(Value::Null);

    match method {
        "initialize" => Some(jsonrpc_result(
            req_id,
            json!({
                "protocolVersion": "2024-11-05",
                "capabilities": {
                    "tools": {}
                },
                "serverInfo": {
                    "name": "quant-agent-mcp",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }),
        )),
        "ping" => Some(jsonrpc_result(req_id, json!({}))),
        "tools/list" => Some(jsonrpc_result(
            req_id,
            json!({
                "tools": tool_definitions()
            }),
        )),
        "tools/call" => {
            let params = req.get("params").cloned().unwrap_or_else(|| json!({}));
            let Some(name) = params.get("name").and_then(Value::as_str) else {
                return Some(jsonrpc_error(req_id, -32602, "Missing tool name"));
            };
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            let result = dispatch_readonly_tool(name, &args, client).await;
            match result {
                Ok(val) => Some(jsonrpc_result(req_id, val)),
                Err((code, msg)) => Some(jsonrpc_error(req_id, code, msg)),
            }
        }
        other => Some(jsonrpc_error(
            req_id,
            -32601,
            format!("Method not found: {other}"),
        )),
    }
}

async fn dispatch_readonly_tool(
    name: &str,
    args: &Value,
    client: &QuantVibeClient,
) -> Result<Value, (i64, String)> {
    match name {
        "quantvibe_get_quotes" => {
            let symbols: Vec<String> = args
                .get("symbols")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(crate::symbols::canonicalize_symbol)
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            if symbols.is_empty() {
                return Err((-32602, "symbols array must be non-empty".to_string()));
            }
            match client.get_quotes(&symbols).await {
                Ok(v) => Ok(tool_ok(v)),
                Err(e) => Ok(tool_err(format!("quantvibe_get_quotes error: {e}"))),
            }
        }
        "quantvibe_get_candlestick" => {
            let Some(symbol) = args.get("symbol").and_then(Value::as_str) else {
                return Err((-32602, "symbol is required".to_string()));
            };
            let lookback_days = args
                .get("lookback_days")
                .and_then(Value::as_u64)
                .map(|v| v as u32)
                .or_else(|| {
                    args.get("period")
                        .and_then(Value::as_str)
                        .and_then(legacy_period_to_lookback_days)
                });
            let recent_bars = args
                .get("recent_bars")
                .and_then(Value::as_u64)
                .map(|v| v as u32);
            match client
                .get_candlestick(symbol, lookback_days, recent_bars)
                .await
            {
                Ok(v) => Ok(tool_ok(v)),
                Err(e) => Ok(tool_err(format!("quantvibe_get_candlestick error: {e}"))),
            }
        }
        "quantvibe_discover_opportunities" => {
            let strategy = args.get("strategy").and_then(Value::as_str);
            let categories: Vec<String> = args
                .get("categories")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(|s| s.trim().to_ascii_lowercase())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            let agent_id = args.get("agent_id").and_then(Value::as_str);
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .map(|v| v as usize)
                .or(Some(50));
            match client
                .discover_opportunities_for(strategy, &categories, agent_id, limit)
                .await
            {
                Ok(v) => Ok(tool_ok(v)),
                Err(e) => Ok(tool_err(format!(
                    "quantvibe_discover_opportunities error: {e}"
                ))),
            }
        }
        "quantvibe_get_options_chain" => {
            let Some(symbol) = args.get("symbol").and_then(Value::as_str) else {
                return Err((-32602, "symbol is required".to_string()));
            };
            let expiration = args.get("expiration").and_then(Value::as_str);
            match client.get_options_chain(symbol, expiration).await {
                Ok(v) => Ok(tool_ok(v)),
                Err(e) => Ok(tool_err(format!("quantvibe_get_options_chain error: {e}"))),
            }
        }
        "quantvibe_get_ground_truth" => {
            let Some(symbol) = args.get("symbol").and_then(Value::as_str) else {
                return Err((-32602, "symbol is required".to_string()));
            };
            match client.get_ground_truth(symbol).await {
                Ok(pack) => Ok(tool_ok(serde_json::to_value(pack).unwrap_or_else(|_| json!({})))),
                Err(e) => Ok(tool_err(format!("quantvibe_get_ground_truth error: {e}"))),
            }
        }
        "quantvibe_get_desk_card" => {
            let Some(symbol) = args.get("symbol").and_then(Value::as_str) else {
                return Err((-32602, "symbol is required".to_string()));
            };
            match client.get_desk_card(symbol).await {
                Ok(v) => Ok(tool_ok(v)),
                Err(e) => Ok(tool_err(format!("quantvibe_get_desk_card error: {e}"))),
            }
        }
        "quantvibe_get_tactical_card" => {
            let Some(symbol) = args.get("symbol").and_then(Value::as_str) else {
                return Err((-32602, "symbol is required".to_string()));
            };
            match client.get_tactical_card(symbol).await {
                Ok(v) => Ok(tool_ok(v)),
                Err(e) => Ok(tool_err(format!("quantvibe_get_tactical_card error: {e}"))),
            }
        }
        "quantvibe_get_agent_watchlist" => {
            let Some(agent_id) = args
                .get("agent_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return Err((-32602, "agent_id is required".to_string()));
            };
            match client.get_agent_watchlist_and_focus(agent_id).await {
                Ok(wl) => Ok(tool_ok(json!({
                    "agent_id": agent_id,
                    "symbols": wl.symbols,
                    "watchlist": wl.symbols,
                    "count": wl.symbols.len(),
                    "focus_categories": wl.focus_categories,
                    "focus_strategy": wl.focus_strategy,
                }))),
                Err(e) => Ok(tool_err(format!("quantvibe_get_agent_watchlist error: {e}"))),
            }
        }
        "quantvibe_get_agent_focus" => {
            let Some(agent_id) = args
                .get("agent_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return Err((-32602, "agent_id is required".to_string()));
            };
            match client.get_agent_focus(agent_id).await {
                Ok(val) => Ok(tool_ok(val)),
                Err(e) => Ok(tool_err(format!("quantvibe_get_agent_focus error: {e}"))),
            }
        }
        "quantvibe_get_template" => {
            let Some(slug) = args.get("slug").and_then(Value::as_str) else {
                return Err((-32602, "slug is required".to_string()));
            };
            match client.get_template(slug).await {
                Ok(tpl) => Ok(tool_ok(serde_json::to_value(tpl).unwrap_or_else(|_| json!({})))),
                Err(_) => {
                    if let Some(bundled) = get_bundled_template(slug) {
                        Ok(tool_ok(
                            serde_json::to_value(bundled).unwrap_or_else(|_| json!({})),
                        ))
                    } else {
                        Ok(tool_err(format!("template `{slug}` not found")))
                    }
                }
            }
        }
        unknown => Err((
            -32601,
            format!(
                "Tool `{unknown}` is not available; quant-agent mcp-serve is strictly read-only and exposes zero execution tools."
            ),
        )),
    }
}

fn legacy_period_to_lookback_days(period: &str) -> Option<u32> {
    match period.trim().to_ascii_lowercase().as_str() {
        "5d" | "1w" => Some(7),
        "1mo" | "30d" => Some(30),
        "3mo" | "90d" => Some(90),
        "6mo" | "180d" => Some(180),
        "1y" | "12mo" | "365d" => Some(365),
        "2y" => Some(730),
        other => other
            .strip_suffix('d')
            .and_then(|n| n.parse::<u32>().ok()),
    }
}

/// Runs the stdio JSON-RPC 2.0 MCP server loop (`quant-agent mcp-serve`).
pub async fn run_stdio_server(client: &QuantVibeClient) -> std::io::Result<()> {
    let stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut reader = BufReader::new(stdin).lines();

    while let Some(line) = reader.next_line().await? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parsed: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err_resp = jsonrpc_error(Value::Null, -32700, format!("Parse error: {e}"));
                let out = format!("{}\n", err_resp);
                stdout.write_all(out.as_bytes()).await?;
                stdout.flush().await?;
                continue;
            }
        };

        if let Some(resp) = handle_jsonrpc_request(parsed, client).await {
            let out = format!("{}\n", resp);
            stdout.write_all(out.as_bytes()).await?;
            stdout.flush().await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn mcp_lists_exactly_seven_readonly_tools_and_blocks_execution_tools() {
        let client = QuantVibeClient::new("http://127.0.0.1:1", None).unwrap();

        let init = handle_jsonrpc_request(
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
            &client,
        )
        .await
        .unwrap();
        assert_eq!(init["result"]["serverInfo"]["name"], "quant-agent-mcp");

        // Notification returns None
        let notif = handle_jsonrpc_request(
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            &client,
        )
        .await;
        assert!(notif.is_none());

        // Ping works
        let ping = handle_jsonrpc_request(
            json!({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
            &client,
        )
        .await
        .unwrap();
        assert!(ping.get("result").is_some());

        // Tools list has EXACTLY 9 read-only tools and zero broker/order tools
        let list = handle_jsonrpc_request(
            json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}),
            &client,
        )
        .await
        .unwrap();
        let tools = list["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), READ_ONLY_MCP_TOOLS.len());
        let names: Vec<&str> = tools
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        for expected in READ_ONLY_MCP_TOOLS {
            assert!(names.contains(expected), "missing tool {expected}");
        }
        for name in &names {
            let lower = name.to_ascii_lowercase();
            assert!(!lower.contains("order"));
            assert!(!lower.contains("trade"));
            assert!(!lower.contains("broker"));
            assert!(!lower.contains("execute"));
            assert!(!lower.contains("alpaca"));
        }

        // Calling a hypothetical execution tool fails with -32601
        let bad = handle_jsonrpc_request(
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": { "name": "place_order", "arguments": {"symbol": "NVDA"} }
            }),
            &client,
        )
        .await
        .unwrap();
        assert_eq!(bad["error"]["code"], -32601);
    }
}
