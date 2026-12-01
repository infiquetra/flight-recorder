use crate::{
    confinement::Roots,
    tools::{self, ToolError},
};
use serde_json::{Value, json};
use std::io::{self, BufRead, Read as _, Write};

const PROTOCOL_LATEST: &str = "2025-11-25";
const PROTOCOL_STRUCTURED: &str = "2025-06-18";
const MAX_REQUEST_BYTES: usize = 1024 * 1024;

pub(crate) fn serve(
    roots: &Roots,
    mut input: impl BufRead,
    mut output: impl Write,
) -> io::Result<()> {
    let mut protocol = Protocol { structured: true };
    let mut line = Vec::new();
    loop {
        line.clear();
        let read = (&mut input)
            .take(MAX_REQUEST_BYTES as u64 + 1)
            .read_until(b'\n', &mut line)?;
        if read == 0 {
            return Ok(());
        }
        let reply = if line.len() > MAX_REQUEST_BYTES && !line.ends_with(b"\n") {
            input.skip_until(b'\n')?;
            Some(error(Value::Null, -32700, "request exceeds the byte limit"))
        } else {
            match serde_json::from_slice(&line) {
                Ok(request) => protocol.handle(roots, request),
                Err(_) => Some(error(Value::Null, -32700, "parse error")),
            }
        };
        if let Some(reply) = reply {
            serde_json::to_writer(&mut output, &reply).map_err(io::Error::other)?;
            output.write_all(b"\n")?;
            output.flush()?;
        }
    }
}

struct Protocol {
    structured: bool,
}

impl Protocol {
    fn handle(&mut self, roots: &Roots, request: Value) -> Option<Value> {
        let id = request.get("id");
        let valid_id = id.is_none_or(|id| id.is_string() || id.is_i64() || id.is_u64());
        let method = request.get("method").and_then(Value::as_str);
        let Some(method) =
            method.filter(|method| valid_id && !method.is_empty() && request["jsonrpc"] == "2.0")
        else {
            return Some(error(Value::Null, -32600, "invalid request"));
        };
        // This server does not need to respond to client notifications.
        let id = id?.clone();
        let params = match request.get("params") {
            Some(params) if !params.is_object() => {
                return Some(error(id, -32602, "params must be an object"));
            }
            Some(params) => params.clone(),
            None => json!({}),
        };
        let result = match method {
            "initialize" => self.initialize(&params),
            "ping" => Ok(json!({})),
            "tools/list" => Ok(tools::definitions()),
            "tools/call" => self.call(roots, params),
            _ => return Some(error(id, -32601, "method not found")),
        };
        Some(match result {
            Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
            Err(message) => error(id, -32602, message),
        })
    }

    fn initialize(&mut self, params: &Value) -> Result<Value, &'static str> {
        let requested = params["protocolVersion"]
            .as_str()
            .ok_or("protocolVersion is required")?;
        if !params["capabilities"].is_object()
            || !params["clientInfo"]["name"].is_string()
            || !params["clientInfo"]["version"].is_string()
        {
            return Err("clientInfo and capabilities are required");
        }
        let negotiated = match requested {
            "2024-11-05" | "2025-03-26" | PROTOCOL_STRUCTURED | PROTOCOL_LATEST => requested,
            _ => PROTOCOL_LATEST,
        };
        self.structured = matches!(negotiated, PROTOCOL_STRUCTURED | PROTOCOL_LATEST);
        Ok(json!({
            "protocolVersion": negotiated,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "flight-mcp", "version": env!("CARGO_PKG_VERSION")},
        }))
    }

    fn call(&self, roots: &Roots, mut params: Value) -> Result<Value, &'static str> {
        let arguments = params
            .as_object_mut()
            .and_then(|object| object.remove("arguments"))
            .unwrap_or_else(|| json!({}));
        if !arguments.is_object() {
            return Err("arguments must be an object");
        }
        let name = params["name"].as_str().ok_or("tool name is required")?;
        match tools::call(roots, name, arguments) {
            Ok(value) => {
                let mut payload = json!({
                    "content": [{"type": "text", "text": value.to_string()}],
                    "isError": false,
                });
                if self.structured && value.is_object() {
                    payload["structuredContent"] = value;
                }
                Ok(payload)
            }
            Err(ToolError::Arguments(message)) => Err(message),
            Err(error) => Ok(json!({
                "content": [{"type": "text", "text": error.to_string()}],
                "isError": true,
            })),
        }
    }
}

fn error(id: Value, code: i32, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}
