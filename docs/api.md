# ToolFence API and SDK

## Base URL

The gateway base URL is deployment-configured. The server defaults to:

```text
http://127.0.0.1:8000
```

The SDK rejects non-loopback HTTP URLs and requires HTTPS for remote hosts.

## Authentication

Evaluation requests require:

```http
X-ToolFence-API-Key: <32-to-512-character-api-key>
```

The key is mapped by administrator configuration to a trusted agent identity. No agent ID field is accepted in evaluation payloads.

Missing or invalid credentials return HTTP 401:

```json
{
  "detail": "Invalid or missing API credentials."
}
```

The response includes `WWW-Authenticate: ApiKey`.

## Health endpoint

### `GET /health`

No authentication is required.

Response:

```json
{
  "status": "healthy",
  "service": "ToolFence"
}
```

Status: `200 OK`.

## Information endpoint

### `GET /api/v1/info`

No authentication is required.

Response fields:

```json
{
  "name": "ToolFence",
  "environment": "development",
  "policy_version": "1.0"
}
```

Status: `200 OK`.

`environment` is `development`, `testing`, or `production`. `policy_version` comes from `TOOLFENCE_POLICY_VERSION`.

## Evaluation endpoint

### `POST /api/v1/evaluate`

Authenticates the agent and evaluates a proposed action. It never executes the tool.

### Request headers

```http
Content-Type: application/json
X-ToolFence-API-Key: <api-key>
Accept: application/json
```

### `GatewayRequest` schema

| Field | Type | Constraints |
|---|---|---|
| `tool_name` | string | 1–128 characters |
| `action` | string | 1–256 characters |
| `parameters` | JSON object | defaults to `{}` |

Extra fields are forbidden. Parameter values may be represented by the Pydantic/JSON types supported by the request.

Example:

```json
{
  "tool_name": "demo",
  "action": "status",
  "parameters": {}
}
```

Filesystem example:

```json
{
  "tool_name": "file",
  "action": "read",
  "parameters": {
    "path": "README.md"
  }
}
```

The exact filesystem authorization also depends on gateway policy configuration.

### Response: `GatewayDecision`

```json
{
  "request_id": "3a7ea9df-c02d-4c0d-83bd-e7e38221dc94",
  "decision": "ALLOW",
  "risk_score": 0,
  "requires_approval": false,
  "reasons": [
    "No recognized security threats were detected."
  ],
  "signals": [],
  "policy_version": "1.0",
  "evaluated_at": "<UTC evaluation timestamp>"
}
```

The response fields are:

| Field | Type | Meaning |
|---|---|---|
| `request_id` | UUID | Unique evaluation request identifier |
| `decision` | `ALLOW`, `REVIEW`, or `BLOCK` | Final security decision |
| `risk_score` | integer, 0–100 | Deterministic aggregate risk plus non-ML signals |
| `requires_approval` | boolean | `true` only for `REVIEW` |
| `reasons` | string array | Distinct human-readable signal reasons |
| `signals` | signal array | Policy, detector, behavioral, or ML findings |
| `policy_version` | string | Configured policy version |
| `evaluated_at` | datetime | Evaluation timestamp |

Each `GatewayRiskSignal` contains:

| Field | Type |
|---|---|
| `source` | `policy`, `threat_detector`, `prompt_injection`, `secret_detector`, `behavioral`, or `machine_learning` |
| `severity` | `INFO`, `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL` |
| `score` | integer, 0–100 |
| `description` | string |

## Status codes and errors

| Status | Meaning |
|---|---|
| `200` | Evaluation completed and a valid decision was returned |
| `400` | Invalid or duplicate `Content-Length` header |
| `401` | Missing or invalid API key |
| `413` | Declared or streamed request body exceeds the size limit |
| `422` | FastAPI/Pydantic request validation failure |
| `503` | Policy/evaluator failure or fail-closed evaluation unavailable |

Examples:

Request validation:

```json
{
  "detail": [
    {
      "type": "string_too_short",
      "loc": ["body", "tool_name"],
      "msg": "String should have at least 1 character",
      "input": ""
    }
  ]
}
```

Evaluation unavailable:

```json
{
  "detail": "Security evaluation unavailable. Action not authorized."
}
```

Invalid request data that reaches the route can also produce:

```json
{
  "detail": "Security evaluation failed. Action not authorized."
}
```

The fail-closed behavior is a policy: evaluation and critical component failures produce no execution authorization.

## Request-size behavior

The default maximum body size is `1,048,576` bytes. It can be set with `TOOLFENCE_MAX_REQUEST_SIZE`.

The SDK additionally enforces:

- Maximum parameter JSON size: 65,536 bytes
- Maximum parameter depth: 20
- Maximum parameter nodes: 1,000
- Exact built-in JSON types
- No circular references
- No non-finite floats

## SDK usage

Install the package:

```bash
python -m pip install -e .
```

Evaluate an action:

```python
from toolfence.sdk import (
    AuthenticationError,
    RequestRejectedError,
    ServiceUnavailableError,
    ToolFenceClient,
    TransportError,
)

with ToolFenceClient(
    base_url="http://127.0.0.1:8000",
    api_key="replace-with-a-random-key-of-at-least-32-chars",
    timeout=10.0,
) as client:
    try:
        decision = client.evaluate(
            tool_name="demo",
            action="status",
            parameters={},
        )
    except AuthenticationError:
        print("Authentication failed")
    except RequestRejectedError:
        print("The gateway rejected the request")
    except ServiceUnavailableError:
        print("The gateway is unavailable")
    except TransportError:
        print("The HTTP transport failed")

print(decision.decision)
```

SDK-specific exceptions:

- `ToolFenceError`
- `ConfigurationError`
- `AuthenticationError`
- `RequestRejectedError`
- `ServiceUnavailableError`
- `TransportError`
- `ProtocolError`
- `ClientClosedError`

The SDK never constructs or includes an agent identity, never executes tools, and does not call approval or execution endpoints.

## Evaluation, approval, and execution operations

| Operation | Available interface |
|---|---|
| Evaluate | Gateway `POST /api/v1/evaluate` and SDK `ToolFenceClient.evaluate()` |
| Approve/reject | `ApprovalManager.approve()` / `reject()` in trusted application code |
| Consume approval | `ApprovalManager.consume()` or internally by `SafeExecutor.execute()` |
| Execute | `SafeExecutor.execute()` in trusted application code |

There are no HTTP approval or execution routes in the implemented gateway. Do not assume that a returned `ALLOW` grants remote execution.

## Gateway environment variables

### Required gateway configuration

| Variable | Meaning |
|---|---|
| `TOOLFENCE_AGENT_CREDENTIALS` | Non-empty JSON object mapping API keys to agent IDs |
| `TOOLFENCE_AGENT_POLICIES` | Non-empty JSON object mapping agent IDs to permission objects |
| `TOOLFENCE_WORKSPACE_ROOT` | Existing workspace directory |

Policy entries use this shape:

```json
{
  "demo-agent": {
    "tool_permissions": {
      "demo": ["status", "add"]
    },
    "allowed_paths": []
  }
}
```

The inner policy object must not include `agent_id`; it is injected from the outer key.

Credential example:

```json
{
  "replace-with-a-random-key-of-at-least-32-chars": "demo-agent"
}
```

### Optional application configuration

| Variable | Default | Meaning |
|---|---|---|
| `TOOLFENCE_ENV` | `development` | `development`, `testing`, or `production` |
| `TOOLFENCE_DEBUG` | `false` | FastAPI debug mode; must be false in production |
| `TOOLFENCE_APP_NAME` | `ToolFence` | Application title |
| `TOOLFENCE_DATABASE_URL` | `sqlite:///./toolfence.db` | SQLAlchemy database URL |
| `TOOLFENCE_POLICY_VERSION` | `1.0` | Decision policy version |
| `TOOLFENCE_MAX_REQUEST_SIZE` | `1048576` | HTTP body size limit in bytes |
| `TOOLFENCE_REVIEW_THRESHOLD` | `40` | Deterministic review threshold |
| `TOOLFENCE_BLOCK_THRESHOLD` | `80` | Deterministic block threshold |
| `TOOLFENCE_PROTECTED_PATHS` | none | Optional JSON list of protected absolute or relative paths |

### Server configuration

| Variable | Default | Bounds |
|---|---|---|
| `TOOLFENCE_HOST` | `127.0.0.1` | Non-empty host string |
| `TOOLFENCE_PORT` | `8000` | 1–65535 |
| `TOOLFENCE_LIMIT_CONCURRENCY` | `100` | 1–10,000 |
| `TOOLFENCE_TIMEOUT_KEEP_ALIVE` | `5` | 1–300 seconds |
| `TOOLFENCE_TIMEOUT_GRACEFUL_SHUTDOWN` | `15` | 1–300 seconds |
| `TOOLFENCE_BACKLOG` | `128` | 1–65,535 |

### SDK environment variables

These are used by `examples/sdk_evaluation.py`, not by the gateway server:

| Variable | Meaning |
|---|---|
| `TOOLFENCE_BASE_URL` | SDK gateway base URL |
| `TOOLFENCE_API_KEY` | SDK API key |
