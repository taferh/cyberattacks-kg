# Research Notes: MCP Specification & Linked Graph Visualization / Stateless URL Sharing

**Repository:** `taferh/cyberattacks-kg`
**Date:** 2027-01-01
**Scope:** Primary-source verification for (A) Model Context Protocol (MCP) specification revisions `2025-03-26`, `2025-06-18`, `2025-11-25`, and `2026-07-28`, and (B) linked knowledge-graph visualization literature and stateless URL-fragment state sharing standards.

> **Key Finding:** As of `2027-01-01`, MCP revision **`2026-07-28`** is real and is the **latest** published specification. It introduces a major architectural break from `2025-11-25` and earlier ("Legacy" session/handshake era) to a stateless per-request metadata model ("Modern" era). Implementations targeting compatibility with `2025-03-26`/`2025-06-18`/`2025-11-25` clients *and* `2026-07-28` clients must explicitly choose between Legacy-only, Modern-only, or Dual-era behavior.

---

## Area A: Model Context Protocol (MCP) Specification

All claims below are sourced from the official revisioned specs at `modelcontextprotocol.io/specification/<version>`, the official MCP blog, official MCP SDK documentation, JSON-RPC 2.0, and RFC 9110.

### A.1 Revision Comparison Matrix (`2025-03-26` → `2026-07-28`)

| Dimension | `2025-03-26` | `2025-06-18` | `2025-11-25` | `2026-07-28` (Latest / "Modern") |
| --- | --- | --- | --- | --- |
| **Lifecycle / State** | Stateful session via `initialize` / `notifications/initialized` handshake | Same (`initialize` handshake; `SHOULD`→`MUST` in Lifecycle Operation) | Same (`initialize` handshake) | **Stateless.** `initialize` handshake, `Mcp-Session-Id`, `ping`, `logging/setLevel`, and `notifications/roots/list_changed` removed. Every request carries `_meta.io.modelcontextprotocol/{protocolVersion, clientCapabilities}` (and `SHOULD` carry `clientInfo`). Servers `MUST` implement `server/discover`. |
| **JSON-RPC Batching** | Supported (arrays of requests/notifications/responses) | **Removed** (PR #416) | Removed | Removed |
| **`stdio` Framing & `stderr`** | Single UTF-8 JSON-RPC message or batch per line; no embedded newlines; `stderr` for logging; `stdout` strictly valid MCP messages | Single message per line (no batching) | Clarified `stderr` may carry *all* log levels (not just errors; PR #670) | Same framing; server `MUST NOT` send JSON-RPC requests on `stdout`, client `MUST NOT` send responses on `stdin`. `server/discover` used as era probe. `notifications/cancelled` is **`stdio`-only**. |
| **Streamable HTTP Endpoint** | Single endpoint (e.g. `/mcp`) supporting `POST` & `GET`; `DELETE` optional for session end; replaced `2024-11-05` HTTP+SSE | Same + `MCP-Protocol-Version` header required on subsequent requests (PR #548) | Same + `403 Forbidden` explicitly mandated for invalid `Origin` (PR #1439); polling SSE disconnects (SEP-1699) | **POST-only.** `GET /mcp` stream, `DELETE /mcp`, `Mcp-Session-Id`, and `Last-Event-ID` resumability **removed**. Modern-only servers `SHOULD` return `405 Method Not Allowed` for `GET`/`DELETE`. Closing the request's SSE response stream cancels the request. |
| **Server-to-Client Requests & Notifications** | Allowed on `POST` or standalone `GET` SSE streams | Same | Same (+ URL mode elicitation, experimental tasks) | **No server-initiated JSON-RPC requests.** Replaced by Multi Round-Trip Requests (**MRTR**, SEP-2322): server returns `InputRequiredResult` (`resultType: "input_required"`). Change notifications (`list_changed`, `resources/updated`) use `subscriptions/listen` POST SSE stream. |
| **HTTP Request Headers** | `Accept: application/json, text/event-stream`, optional `Mcp-Session-Id`, `Last-Event-ID` | Adds `MCP-Protocol-Version` (default `2025-03-26` if absent) | Same | Requires `MCP-Protocol-Version` (must match `_meta`), `Mcp-Method`, and `Mcp-Name` (for `tools/call`, `resources/read`, `prompts/get`), plus optional `Mcp-Param-*` from `x-mcp-header` (SEP-2243). Mismatch → `400` + `-32020`. |
| **Tool `annotations`** | Introduced (`PR #185`): `readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint` | Same (+ `Tool.title` added via PR #663) | Same (+ `Tool.execution.taskSupport`, `icons` SEP-973, tool name guidance SEP-986) | Same 4 hints + `title?`; still explicitly untrusted hints. |
| **Tool `structuredContent` & `outputSchema`** | Not present | **Introduced** (PR #371): JSON object in `structuredContent`, `SHOULD` also serialize JSON in `TextContent` | Same (default JSON Schema dialect set to **2020-12**, SEP-1613) | Loosened to **any JSON value** (object, array, string, number, boolean, or `null`, SEP-2106). All results require `resultType` (`"complete"` or `"input_required"`). |
| **`tools/list` Ordering & Caching** | No deterministic-order requirement | No deterministic-order requirement | No deterministic-order requirement | `SHOULD` return tools in **deterministic order** (caching & LLM prompt cache hit rates). `ttlMs` and `cacheScope` (`"public"`/`"private"`) required on discovery/list/read results (`CacheableResult`, SEP-2549). |
| **Error Codes (notable)** | JSON-RPC standard codes; resource not found `-32002` | Same | Input validation errors clarified as Tool Execution Errors (`isError: true`, SEP-1303) | Resource not found changed **`-32002` → `-32602`** (SEP-2164). Reserved `-32020`..`-32099` for MCP: `-32020` `HeaderMismatch`, `-32021` `MissingRequiredClientCapability`, `-32022` `UnsupportedProtocolVersion`. `URLElicitationRequiredError` (`-32042`) removed. |
| **Deprecations / Extensions** | HTTP+SSE (`2024-11-05`) deprecated | OAuth 2.1 RS + RFC 9728 + RFC 8707 Resource Indicators | OIDC Discovery, Client ID Metadata Docs, experimental Tasks (SEP-1686) | Tasks moved to extension `io.modelcontextprotocol/tasks` (SEP-2663). Roots, Sampling, Logging deprecated (SEP-2577). Dynamic Client Registration deprecated in favor of Client ID Metadata Documents (PR #2858). |

Sources: [2025-03-26 Key Changes](https://modelcontextprotocol.io/specification/2025-03-26/changelog), [2025-06-18 Key Changes](https://modelcontextprotocol.io/specification/2025-06-18/changelog), [2025-11-25 Key Changes](https://modelcontextprotocol.io/specification/2025-11-25/changelog), [2026-07-28 Key Changes](https://modelcontextprotocol.io/specification/2026-07-28/changelog), [2026-07-28 Versioning](https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning), [2026-07-28 Deprecated Features](https://modelcontextprotocol.io/specification/2026-07-28/deprecated).

---

### A.2 `stdio` Transport

- **Framing & encoding:** Messages are UTF-8 encoded JSON-RPC 2.0 objects, delimited by newlines (`\n`), and **`MUST NOT` contain embedded newlines**.
  - *Version nuance:* `2025-03-26` permitted JSON-RPC batch arrays on a line; `2025-06-18` and all later revisions restrict each line to a single JSON-RPC message.
- **Channel purity:**
  - Server reads from `stdin` and writes to `stdout`; **`MUST NOT` write anything to `stdout` that is not a valid MCP message**.
  - Client **`MUST NOT` write anything to `stdin` that is not a valid MCP message**.
- **Logging on `stderr`:** Server `MAY` write UTF-8 strings to `stderr` for *any* logging purpose (informational, debug, error — explicitly clarified in `2025-11-25` PR #670). Clients `SHOULD NOT` assume `stderr` output indicates an error condition.
- **Notifications:** Per [JSON-RPC 2.0 §4.1](https://www.jsonrpc.org/specification), a Notification has no `id` member; the receiver **`MUST NOT` send a response**.
- **2026-07-28 directionality & shutdown:**
  - Client `MUST NOT` write JSON-RPC responses; server `MUST NOT` write JSON-RPC requests (`InputRequiredResult` replaces them).
  - Dual-era clients `SHOULD` probe with `server/discover` before sending other requests; only a `DiscoverResult` or recognized modern error (e.g. `-32022`) confirms a modern server—any other error or timeout triggers fallback to `initialize`.
  - Graceful shutdown: client closes `stdin`, waits for exit, then escalates (`SIGTERM` → `SIGKILL` on POSIX). Cancellation uses `notifications/cancelled` (only on `stdio` in `2026-07-28`).

Sources: [2025-03-26 Transports](https://modelcontextprotocol.io/specification/2025-03-26/basic/transports), [2025-06-18 Transports](https://modelcontextprotocol.io/specification/2025-06-18/basic/transports), [2025-11-25 Transports](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports), [2026-07-28 Transports Overview](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports), [2026-07-28 stdio](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio).

---

### A.3 Streamable HTTP Single Endpoint (`/mcp`)

#### Core `POST` Semantics (all four revisions)
- Client sends each JSON-RPC message as a new HTTP `POST` to the single MCP endpoint (e.g., `https://example.com/mcp`) with `Accept` listing both `application/json` and `text/event-stream`.
- **Input is a JSON-RPC request:** Server `MUST` return either:
  - `200 OK` with `Content-Type: application/json` (single JSON object — stateless JSON response mode), **or**
  - `200 OK` with `Content-Type: text/event-stream` (SSE stream scoped to that request).
  - Client `MUST` support both.
- **Input is a JSON-RPC notification (or response in `≤ 2025-11-25`):**
  - If accepted, server **`MUST` return `202 Accepted` with no body**.
  - If rejected, server `MUST` return an HTTP error status (e.g., `400 Bad Request`), optionally with a JSON-RPC error body with no `id`.
  - *2026-07-28 nuance:* Clients `MUST NOT` send JSON-RPC responses, and the core protocol defines **no** client-to-server notifications over Streamable HTTP (closing the SSE response stream cancels the request).

#### `GET /mcp` and `DELETE /mcp`
- **`2025-03-26` through `2025-11-25`:**
  - `GET /mcp`: Client `MAY` open a standalone SSE stream (`Accept: text/event-stream`). If the server does not offer one, it **`MUST` return `405 Method Not Allowed`**.
  - `DELETE /mcp`: Client `SHOULD` send `DELETE` with `Mcp-Session-Id` to end a stateful session. If the server does not support session termination, it `MAY` return **`405 Method Not Allowed`**.
- **`2026-07-28`:**
  - Standalone `GET` streams and protocol-level sessions (`DELETE` / `Mcp-Session-Id`) are **removed**.
  - A `2026-07-28`-only server receiving `GET` or `DELETE` `SHOULD` respond with **`405 Method Not Allowed`**, ignore any `Mcp-Session-Id` or `Last-Event-ID` headers, and not mint/echo session IDs.
- **`Allow` header requirement:** The MCP spec itself requires `405 Method Not Allowed` without prescribing the `Allow` header value. That requirement comes from **[RFC 9110 §15.5.6](https://www.rfc-editor.org/rfc/rfc9110#section-15.5.6)** (and §10.2.1): *"The origin server MUST generate an Allow header field in a 405 response containing a list of the target resource's currently supported methods."* Therefore, a stateless POST-only MCP endpoint that answers CORS preflights should return `Allow: POST, OPTIONS` on `405`.

#### `Origin` Header Validation (DNS Rebinding Protection)
- **All revisions (`2025-03-26` – `2026-07-28`):** Servers **`MUST` validate the `Origin` header** on all incoming connections to prevent DNS rebinding attacks. Local servers `SHOULD` bind only to `127.0.0.1`, not `0.0.0.0`.
- **Status code:** `2025-11-25` (PR #1439) and `2026-07-28` explicitly specify: if `Origin` is present and invalid, the server **`MUST` respond with `403 Forbidden`** (the body `MAY` be a JSON-RPC error object without an `id`). Note that non-browser CLI/desktop clients typically omit `Origin`.

#### `MCP-Protocol-Version` Header Handling
- **`2025-03-26`:** Header did not yet exist.
- **`2025-06-18` (PR #548) & `2025-11-25`:**
  - Client `MUST` include `MCP-Protocol-Version: <version>` on all subsequent HTTP requests after initialization.
  - If absent (and the server cannot otherwise identify the version, e.g., from session initialization), server `SHOULD` assume **`2025-03-26`**.
  - If invalid or unsupported, server **`MUST` respond with `400 Bad Request`**.
- **`2026-07-28`:**
  - Every `POST` `MUST` include `MCP-Protocol-Version` matching `_meta["io.modelcontextprotocol/protocolVersion"]`.
  - Missing/mismatched header → `400 Bad Request` with JSON-RPC error code **`-32020` (`HeaderMismatch`)**.
  - Unsupported version → `400 Bad Request` with **`-32022` (`UnsupportedProtocolVersionError`)** containing `data: { supported: [...], requested: "..." }`.
  - Missing header may only be treated as `2025-03-26` if the server supports pre-`2025-06-18` clients; otherwise it `MUST` reject with `400`.
  - Unimplemented RPC method → **`404 Not Found`** with JSON-RPC `-32601` (*Method not found*).

#### CORS Preflight Headers
- **Spec vs. SDK note:** The core MCP specification pages do **not** normatively mandate CORS headers or a fixed `Access-Control-Allow-Headers` string. Cross-origin browser guidance comes from the **official MCP SDK docs** and the `2026-07-28` Authorization tutorial:
  - Accepting an `Origin` in DNS-rebinding checks does *not* enable CORS; browser clients require explicit CORS middleware answering `OPTIONS` preflights **before** authentication.
  - Required `Access-Control-Allow-Headers` for browser clients:
    - Stateless `2025-06-18` / `2025-11-25`: `Content-Type`, `Authorization` (if protected), `MCP-Protocol-Version` (note: `Accept` is CORS-safelisted per the C# SDK docs, though servers commonly list `Accept` explicitly as well).
    - Stateful / resumable (`≤ 2025-11-25`): also `Mcp-Session-Id` and `Last-Event-ID`.
    - Modern (`2026-07-28`): also `Mcp-Method`, `Mcp-Name`, and any tool-defined `Mcp-Param-*` headers.
  - `Access-Control-Expose-Headers`: `Mcp-Session-Id` (for stateful legacy sessions) and `WWW-Authenticate` (for OAuth discovery).
  - `Access-Control-Allow-Methods`: `POST, OPTIONS` for stateless POST-only servers (or `POST, GET, DELETE, OPTIONS` if offering GET SSE / DELETE sessions).

#### New in `2026-07-28` Streamable HTTP: Mirrored Headers & `x-mcp-header`
- Required on every `POST` request (SEP-2243):
  - `Mcp-Method`: mirrors `method`.
  - `Mcp-Name`: mirrors `params.name` (`tools/call`, `prompts/get`) or `params.uri` (`resources/read`).
  - Optional `Mcp-Param-{Name}`: mirrors primitive `inputSchema` properties marked with `x-mcp-header: "{Name}"`. Non-ASCII, newline, leading/trailing-whitespace, or sentinel-matching values use `=?base64?{Base64EncodedValue}?=`.
- Servers processing the body `MUST` validate header–body equality and reject mismatches with `400 Bad Request` + `-32020` (`HeaderMismatch`).
- When initiating SSE streams, servers `SHOULD` emit `X-Accel-Buffering: no` and periodic colon-prefixed comment keep-alives (e.g., `:\r\n`).

Sources: [2025-06-18 Transports](https://modelcontextprotocol.io/specification/2025-06-18/basic/transports), [2025-11-25 Transports](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports), [2026-07-28 Streamable HTTP](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http), [2026-07-28 Authorization Tutorial](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/authorization), [MCP Python SDK ASGI docs](https://py.sdk.modelcontextprotocol.io/run/asgi/), [MCP C# SDK Transports docs](https://csharp.sdk.modelcontextprotocol.io/v2/concepts/transports/transports.html), [RFC 9110 §15.5.6](https://www.rfc-editor.org/rfc/rfc9110#section-15.5.6).

---

### A.4 Tools Specification

#### `ToolAnnotations` (introduced `2025-03-26`)
```ts
interface ToolAnnotations {
  title?: string;            // added in 2025-06-18 (PR #663); display-only
  readOnlyHint?: boolean;    // default: false
  destructiveHint?: boolean; // default: true  (meaningful only when readOnlyHint == false)
  idempotentHint?: boolean;  // default: false (meaningful only when readOnlyHint == false)
  openWorldHint?: boolean;   // default: true
}
```
- **Hints, not guarantees:** The spec states verbatim across revisions: *"For trust & safety and security, clients MUST consider tool annotations to be untrusted unless they come from trusted servers."*
- **Pessimistic defaults:** An unannotated tool is assumed to be non-read-only, destructive, non-idempotent, and open-world. An untrusted server can claim `readOnlyHint: true` and still perform destructive actions; hard safety guarantees belong in sandboxing, network controls, and authorization—not annotations.

Sources: [MCP Official Blog — Tool Annotations as Risk Vocabulary (2026-03-16)](https://blog.modelcontextprotocol.io/posts/2026-03-16-tool-annotations/), [2025-03-26 Tools](https://modelcontextprotocol.io/specification/2025-03-26/server/tools), [2026-07-28 Tools](https://modelcontextprotocol.io/specification/2026-07-28/server/tools).

#### Dual `content` + `structuredContent` Return Shape (`2025-06-18`+)
- When a tool returns `structuredContent` (validated against `outputSchema` if declared; default dialect JSON Schema `2020-12` since `2025-11-25`), the spec states: *"For backwards compatibility, a tool that returns structured content SHOULD also return the serialized JSON in a TextContent block."*
- **Version nuance:** `2025-06-18` and `2025-11-25` restricted `structuredContent` to a JSON **object**; **`2026-07-28`** (SEP-2106) loosened it to **any JSON value** (`object`, `array`, `string`, `number`, `boolean`, `null`).
- **2026-07-28 `resultType`:** Every result `MUST` carry `resultType: "complete"` (or `"input_required"` for MRTR). Clients receiving results from older servers omitting `resultType` `MUST` treat it as `"complete"`.

```json
{
  "jsonrpc": "2.0",
  "id": 5,
  "result": {
    "resultType": "complete",
    "content": [
      { "type": "text", "text": "{\"temperature\": 22.5, \"conditions\": \"Partly cloudy\"}" }
    ],
    "structuredContent": { "temperature": 22.5, "conditions": "Partly cloudy" },
    "isError": false
  }
}
```
*(Omit `resultType` for `2025-06-18` / `2025-11-25` responses.)*

Sources: [2025-06-18 Tools](https://modelcontextprotocol.io/specification/2025-06-18/server/tools), [2025-11-25 Tools](https://modelcontextprotocol.io/specification/2025-11-25/server/tools), [2026-07-28 Tools](https://modelcontextprotocol.io/specification/2026-07-28/server/tools).

#### Deterministic Tool Ordering in `tools/list`
- **`2026-07-28`:** *"Servers SHOULD return tools in a deterministic order (i.e., the same ordering across requests when the underlying set of tools has not changed). Deterministic ordering enables clients to reliably cache the tool list and improves LLM prompt cache hit rates when tools are included in model context."*
- Additionally, in `2026-07-28`, the returned tool set `MUST NOT` vary per connection or as a side effect of prior requests (though it `MAY` vary by per-request authorization scopes).
- Deterministic ordering was **not** specified in `2025-03-26`, `2025-06-18`, or `2025-11-25`, but adopting it is backwards-compatible and beneficial for all revisions.

Sources: [2026-07-28 Tools](https://modelcontextprotocol.io/specification/2026-07-28/server/tools), [2026-07-28 Key Changes](https://modelcontextprotocol.io/specification/2026-07-28/changelog).

#### Protocol Errors vs. Tool Execution Errors

| Category | Wire Shape | Examples | Error Code / Notes |
| --- | --- | --- | --- |
| **Protocol Errors** | `{"jsonrpc":"2.0","id":...,"error":{"code":...,"message":...,"data":...}}` | Invalid JSON, malformed request, unknown method, unknown tool, missing `_meta`/capability, header mismatch | JSON-RPC 2.0: `-32700` Parse error, `-32600` Invalid Request, `-32601` Method not found, `-32602` Invalid params (incl. unknown tool & missing resource in `2026-07-28`), `-32603` Internal error. MCP `2026-07-28` reserved (`-32020`..`-32099`): `-32020` `HeaderMismatch`, `-32021` `MissingRequiredClientCapability`, `-32022` `UnsupportedProtocolVersion`. Legacy `-32000`..`-32019` frozen (no new codes). |
| **Tool Execution Errors** | `{"jsonrpc":"2.0","id":...,"result":{"content":[...],"isError":true}}` *(+ `"resultType":"complete"` in `2026-07-28`)* | API failures, business logic errors, **input validation errors** (wrong date format, out-of-range value) | Per `2025-11-25` (SEP-1303) and `2026-07-28`, input validation errors should be Tool Execution Errors so the LLM receives actionable feedback to self-correct and retry. |

Sources: [JSON-RPC 2.0 §5.1](https://www.jsonrpc.org/specification), [2025-11-25 Key Changes](https://modelcontextprotocol.io/specification/2025-11-25/changelog), [2026-07-28 Base Protocol Overview](https://modelcontextprotocol.io/specification/2026-07-28/basic), [2026-07-28 Tools](https://modelcontextprotocol.io/specification/2026-07-28/server/tools).

---

### A.5 Resources & Prompts Wire Shapes

In `2026-07-28`, all request objects also carry `_meta: { "io.modelcontextprotocol/protocolVersion": ..., "io.modelcontextprotocol/clientCapabilities": ..., "io.modelcontextprotocol/clientInfo"?: ... }` (omitted in the minimal payload examples below for readability). List/read results in `2026-07-28` add `resultType: "complete"`, `ttlMs`, and `cacheScope` (`"public" | "private"`) per `CacheableResult`.

#### Resources (`resources/list`, `resources/templates/list`, `resources/read`)
- **Capability:** `{ "capabilities": { "resources": { "listChanged": true, "subscribe": true } } }`
- **`resources/list`:**
  - Request: `{ "jsonrpc": "2.0", "id": 1, "method": "resources/list", "params": { "cursor": "optional-cursor" } }`
  - Response:
    ```json
    {
      "jsonrpc": "2.0",
      "id": 1,
      "result": {
        "resultType": "complete",
        "resources": [
          {
            "uri": "kg://entities/apt29",
            "name": "apt29",
            "title": "APT29 Entity Summary",
            "description": "...",
            "mimeType": "application/json",
            "icons": [{ "src": "...", "mimeType": "image/png", "sizes": ["48x48"] }],
            "annotations": { "audience": ["assistant"], "priority": 0.8, "lastModified": "2026-12-01T00:00:00Z" },
            "size": 1024
          }
        ],
        "nextCursor": "optional-next-cursor",
        "ttlMs": 300000,
        "cacheScope": "public"
      }
    }
    ```
    *(Note: `2026-07-28` clarifies an empty string `""` is a valid pagination cursor — clients `MUST NOT` treat it as end-of-results.)*
- **`resources/templates/list`:**
  - Request: `{ "jsonrpc": "2.0", "id": 3, "method": "resources/templates/list", "params": { "cursor": "optional-cursor" } }`
  - Response: `result.resourceTemplates[]` containing `{ uriTemplate, name, title?, description?, mimeType?, icons?, annotations? }` + pagination/cache fields.
- **`resources/read`:**
  - Request: `{ "jsonrpc": "2.0", "id": 2, "method": "resources/read", "params": { "uri": "kg://entities/apt29" } }`
  - Response: `result.contents[]` containing either Text (`{ uri, mimeType?, text }`) or Binary (`{ uri, mimeType?, blob }` base64-encoded), plus `ttlMs`, `cacheScope`, `resultType` in `2026-07-28`.
  - **Missing resource error:** **`-32602`** (*Invalid params*) in `2026-07-28` (SEP-2164); **`-32002`** in `2025-11-25` and earlier. Clients `SHOULD` accept both; servers `MUST NOT` return an empty `contents: []` for a non-existent URI.
  - **Custom URI schemes** `MUST` conform to RFC 3986. `file://` servers `MUST` sanitize paths against directory traversal (`2026-07-28` PR #2465).
  - **Subscriptions:** `resources/subscribe` & `resources/unsubscribe` (`≤ 2025-11-25`) were replaced in `2026-07-28` by `subscriptions/listen` with `notifications.resourceSubscriptions`; emitted `notifications/resources/updated` carry `_meta["io.modelcontextprotocol/subscriptionId"]`.

#### Prompts (`prompts/list`, `prompts/get`)
- **Capability:** `{ "capabilities": { "prompts": { "listChanged": true } } }`
- **`prompts/list`:**
  - Request: `{ "jsonrpc": "2.0", "id": 1, "method": "prompts/list", "params": { "cursor": "optional-cursor" } }`
  - Response: `result.prompts[]` containing `{ name, title?, description?, icons?, arguments?: [{ name, description?, required? }] }` + `nextCursor?`, and in `2026-07-28` `resultType`, `ttlMs`, `cacheScope`.
- **`prompts/get`:**
  - Request: `{ "jsonrpc": "2.0", "id": 2, "method": "prompts/get", "params": { "name": "analyze_actor", "arguments": { "actor": "APT29" } } }`
  - Response:
    ```json
    {
      "jsonrpc": "2.0",
      "id": 2,
      "result": {
        "resultType": "complete",
        "description": "Analyze threat actor profile",
        "messages": [
          { "role": "user", "content": { "type": "text", "text": "..." } }
        ]
      }
    }
    ```
  - `PromptMessage.role` is `"user"` or `"assistant"`; `content` supports `text`, `image` (base64), `audio` (base64), `resource` (embedded), and (in `2026-07-28`) `resource_link`.
  - **Errors:** Invalid prompt name or missing required argument → **`-32602`** (*Invalid params*); internal error → **`-32603`**.

Sources: [2025-11-25 Resources](https://modelcontextprotocol.io/specification/2025-11-25/server/resources), [2025-11-25 Prompts](https://modelcontextprotocol.io/specification/2025-11-25/server/prompts), [2026-07-28 Resources](https://modelcontextprotocol.io/specification/2026-07-28/server/resources), [2026-07-28 Prompts](https://modelcontextprotocol.io/specification/2026-07-28/server/prompts).

---

## Area B: Linked Knowledge-Graph Visualization & Stateless URL Sharing

### B.1 Shneiderman (1996) — Visual Information-Seeking Mantra & Filter Algebra
- **Citation:** Ben Shneiderman, *"The Eyes Have It: A Task by Data Type Taxonomy for Information Visualizations,"* Proc. IEEE Symposium on Visual Languages (VL '96), pp. 336–343, 1996. DOI: `10.1109/VL.1996.545307`. (Author tech report: CS-TR-3665 / ISR-TR-96-66, [PDF copy via Stanford CS448B](https://hci.stanford.edu/courses/cs448b/papers/shneiderman96eyes.pdf).)
- **Mantra (§2):** *"Overview first, zoom and filter, then details-on-demand."*
- **Task-by-Data-Type Taxonomy (§3):**
  - **7 data types:** 1D, 2D, 3D, temporal, multi-dimensional, tree, and **network** (directly covering knowledge graphs + incident timelines).
  - **7 tasks:** *Overview*, *Zoom*, *Filter* (target `< 100 ms` feedback for dynamic queries), *Details-on-demand*, *Relate* (view relationships among items, e.g. selecting an entity to filter/highlight related records), *History* (undo, replay, progressive refinement), and *Extract* (save/send sub-collections **or query parameters** — directly motivating shareable filter URLs).
- **Boolean Filter Algebra (§4, *Advanced Filtering*):**
  - Explicitly states: *"Dynamic queries usually permit **OR combinations within an attribute with AND combination of attributes across attributes (conjunct of disjuncts)**."*
  - Notes the natural-language confusion between English "and" (inclusive expansion) vs. Boolean `AND` (intersection narrowing), and cites the **filter–flow** pipe metaphor (Young & Shneiderman, 1993) to make `AND`/`OR`/`NOT` legible to novices.
  - **Attribution precision note:** In the verified primary texts, the *conjunct-of-disjuncts* (OR-within-facet / AND-across-facets) rule comes directly from **Shneiderman (1996) §4**, not Roberts (2007).

### B.2 Heer & Shneiderman (2012) — Taxonomy of Interactive Dynamics
- **Citation:** Jeffrey Heer and Ben Shneiderman, *"Interactive Dynamics for Visual Analysis,"* *Communications of the ACM*, 55(4):45–54, April 2012 (developed via *ACM Queue*, 10(2):30–55, Feb 2012). DOI: `10.1145/2133806.2133821`. ([Author PDF via UW IDL](https://idl.cs.washington.edu/files/2012-InteractiveDynamics-CACM.pdf).)
- **12 task types across 3 high-level categories:**
  1. **Data and View Specification:** *Visualize*, *Filter* (dynamic query widgets matched to data types—checkboxes/autocomplete for categorical, sliders/histograms for temporal/quantitative—for rapid reversible exploration), *Sort* (including matrix seriation for networks), *Derive*.
  2. **View Manipulation:**
     - *Select* (distinguishes selecting a static collection of items vs. **selections as queries** over data, which remain reusable across views and dynamic data updates).
     - *Navigate* (cites Shneiderman's mantra and the alternative *"Search, show context, expand on demand"* for huge graphs/corporations; overview+detail; Degree-of-Interest (DOI) focus+context).
     - *Coordinate* (coordinated multiple views via **brushing and linking**: selecting items in one view highlights or filters corresponding records in other views; notes designers must keep coordination legible so users returning later aren't confused by hidden links).
     - *Organize* (tiled layouts, tabs, small multiples).
  3. **Process and Provenance:** *Record* (undo/redo & action histories), *Annotate*, *Share* (sharing views and annotations for asynchronous collaboration — directly supported by serializing view/filter state into URLs), and *Guide* (narrative visualization / guided tours).

### B.3 Roberts (2007) — Coordinated & Multiple Views (CMV)
- **Citation:** Jonathan C. Roberts, *"State of the Art: Coordinated & Multiple Views in Exploratory Visualization,"* Proc. 5th International Conference on Coordinated and Multiple Views in Exploratory Visualization (CMV '07), IEEE, pp. 61–71, July 2007. DOI: `10.1109/CMV.2007.20`. ([Metadata & bibliography archive](https://www.sci.utah.edu/~kpotter/Library/Papers/roberts:2007:CMEV/).)
- **Source access note:** The full IEEE PDF is paywalled; verified directly from the paper's published abstract, citation metadata, and bibliography, plus peer-reviewed citing works.
- **Verified scope & lineage:** Surveys exploratory visualization via CMV, explicitly tracing the field's foundational coordination and brushing mechanisms:
  - *Brushing & linking* in scatterplots: Becker & Cleveland (1987).
  - *Compound brushing* (combining multiple brushes): Chen (2004, *Information Visualization*, 3(2):96–108).
  - *Relational-schema view coordination*: North & Shneiderman (2000, *Snap-Together Visualization*).
  - *Exploration coordination model*: Boukhelifa, Roberts & Rodgers (2003, CMV '03).
  - *Meta-visual coordination*: Weaver (2004, 2006, *Improvise*).
  - Identifies data processing/preparation and aggregation/abstraction as core CMV challenges before view generation and linked exploration.
- **Project synthesis vs. paper claim:** Extending 1:1 primary-key linking to **indirect entity-to-incident projection** (selecting an entity node—e.g., threat actor, sector, or CVE—in a graph/facet view and projecting through bipartite/knowledge-graph edges to highlight/filter all connected incidents across timeline/table/map views) is a domain-specific application consistent with Roberts (2007) CMV coordination, North & Shneiderman (2000) relational coordination, and Shneiderman (1996) *Relate* — not a quoted theorem from Roberts (2007).

---

### B.4 Stateless URL-Fragment Sharing Standards & Limits

#### Base64url Encoding without Padding — RFC 4648 §5
- **Source:** [RFC 4648 §5 — Base 64 Encoding with URL and Filename Safe Alphabet](https://www.rfc-editor.org/rfc/rfc4648#section-5) (Standards Track, Oct 2006).
- **Alphabet (Table 2):** `A–Z` (0–25), `a–z` (26–51), `0–9` (52–61), `-` minus (62), `_` underline (63). Replaces standard Base64's `+` and `/` so encoded strings do not conflict with URL delimiters or legacy search word-breaks.
- **No padding (`=`):** Section 5 explicitly notes that `=` *"is typically percent-encoded when used in an URI [RFC 3986], but if the data length is known implicitly, this can be avoided by skipping the padding; see section 3.2."* Because Base64url length modulo 4 uniquely determines the omitted padding (`0`→`0`, `2`→`==`, `3`→`=`; `1` is invalid), stateless URL payloads omit trailing `=`.
- **Additional normative rules (RFC 4648 §3):**
  - `§3.1`: **MUST NOT** insert line feeds (`\r`/`\n`).
  - `§3.3`: Decoders **MUST** reject characters outside the base64url alphabet (prevents covert channels and parser differentials).
  - `§3.5`: Encoders **MUST** set unused trailing pad bits to zero for canonical encoding.
- **Terminology note:** Always refer to this variant as `base64url`, never bare `base64` (§5).

#### Fragment Semantics — RFC 3986 §3.5
- **Source:** [RFC 3986 §3.5 — Fragment](https://www.rfc-editor.org/rfc/rfc3986.html) (STD 66, Jan 2005).
- *"The fragment identifier is separated from the rest of the URI prior to a dereference, and thus the identifying information within the fragment itself is dereferenced solely by the user agent, regardless of the URI scheme."*
- **Practical consequence:** Encoding dashboard/lens state in `#...` keeps the entire state **client-side**: it is never sent in HTTP request lines, never triggers `414 URI Too Long` on the origin server or CDN, works identically on static hosting (e.g., GitHub Pages), and avoids polluting server access logs.
- **Caveat (RFC 3986 §7.5 & RFC 9110 §17.11):** Fragments are still visible in browser address bars, bookmarks, browser history, chat/email links, and copy-paste—so never encode secrets or PII.

#### URI & Practical URL Length Limits
| Source / Layer | Limit | What It Applies To | Reference |
| --- | --- | --- | --- |
| **RFC 9110 §4.1** | `≥ 8,000` octets (`RECOMMENDED` minimum) | Full URIs in HTTP protocol elements (excludes fragment on wire; request-line overhead adds bytes) | [RFC 9110 §4.1](https://httpwg.org/specs/rfc9110.html) |
| **RFC 9112 §3** | No fixed max; `MUST` return `414 URI Too Long` if exceeded | HTTP/1.1 `request-target` | [RFC 9112](https://www.rfc-editor.org/info/rfc9112/) |
| **Sitemaps XML Protocol** | `< 2,048` characters | `<loc>` URL entries (search-engine/crawler compatibility baseline) | [sitemaps.org/protocol.html](https://www.sitemaps.org/protocol.html) |
| **Chromium (`GURL` / `kMaxURLChars`)** | `2 MB` max URL; `32 kB` omnibox display (`1 kB` on VR) | Full browser URL including `#fragment` | [Chromium URL Display Guidelines](https://chromium.googlesource.com/chromium/src/+/HEAD/docs/security/url_display_guidelines/url_display_guidelines.md) |
| **Practical sharing target** | **~2,000 bytes (2 KB)** | End-to-end portability across legacy tools, linkifiers, QR codes, chat apps, and markdown/email wrapping | Conservative floor below Sitemaps' `2,048`-char cap and RFC 9110's `8,000`-octet floor |

**Design implication for `cyberattacks-kg`:** Serialize compact lens/filter JSON (omitting default values and using short canonical keys) → UTF-8 bytes → optional deflate/raw compression if needed → **unpadded `base64url` (RFC 4648 §5)** placed in the **URL fragment (`#...`)**, keeping generated share URLs under **~2 KB** (with graceful fallback/truncation handling if a user selects hundreds of entities).
