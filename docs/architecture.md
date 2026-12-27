# ToolFence Architecture

## Scope

This document describes the implementation in this repository. It does not describe proposed remote approval or execution services that are not present.

## High-level architecture

```mermaid
flowchart TB
    Agent[AI agent] --> SDK[Python SDK]
    SDK --> Gateway[FastAPI gateway]

    subgraph GatewayBoundary[Evaluation gateway]
        Auth[AgentAuthenticator]
        Router[Evaluation route]
        Request[Strict Pydantic schemas]
        Auth --> Router
        Request --> Router
    end

    Router --> Evaluator[SecurityEvaluator]
    Evaluator --> Policy[PolicyEngine]
    Evaluator --> Threat[ThreatDetector]
    Evaluator --> Injection[PromptInjectionDetector]
    Evaluator --> Secrets[SecretDetector]
    Threat --> Correlation[ThreatCorrelator]
    Injection --> Correlation
    Secrets --> Correlation
    Policy --> Decision[Risk decision]
    Correlation --> Risk[RiskAggregator]
    Risk --> Decision
    MLRisk[Optional MLRiskDetector] --> Decision

    subgraph Runtime[Trusted local runtime]
        Approval[ApprovalManager]
        Executor[SafeExecutor]
        Handlers[Registered in-process handlers]
        Audit[ExecutionAuditLogger]
        DB[(SQLite or SQLAlchemy database)]
        Approval --> DB
        Audit --> DB
        Executor --> Approval
        Executor --> Audit
        Executor --> Handlers
    end

    Dashboard[Streamlit dashboard] -->|read-only| DB
```

## Component responsibilities

| Component | Responsibility |
|---|---|
| `core.models` | Strict action request, risk signal, and security decision models |
| `core.enums` | `ALLOW`, `REVIEW`, `BLOCK`, severity, environment, and signal source values |
| `PolicyEngine` | Authorizes agent, tool, action, workspace path, and protected paths |
| `SecurityEvaluator` | Coordinates policy, detectors, correlation, aggregation, and optional ML |
| `RiskAggregator` | Aggregates only deterministic signals; ML is excluded |
| Detectors | Apply bounded, pattern-based checks to tool, action, and parameter text |
| Gateway | Authenticates credentials and exposes evaluation-only HTTP routes |
| `ApprovalManager` | Creates, approves, rejects, expires, and atomically consumes exact-action approvals |
| `SafeExecutor` | Re-evaluates, consumes approval, audits, and invokes registered Python handlers |
| Database | Persists approvals and execution audit events |
| Dashboard | Reads persisted SQLite data through a read-only URI |
| SDK | Sends bounded evaluation requests and validates returned decisions |

## Evaluation lifecycle

```mermaid
sequenceDiagram
    participant Agent
    participant SDK
    participant Gateway
    participant Evaluator

    Agent->>SDK: Proposed tool action
    SDK->>Gateway: POST /api/v1/evaluate
    Gateway->>Gateway: Validate API key and payload
    Gateway->>Evaluator: ActionRequest with trusted agent_id
    Evaluator->>Evaluator: Evaluate policy
    alt Policy denied
        Evaluator-->>Gateway: BLOCK risk 100
    else Policy allowed
        Evaluator->>Evaluator: Run detectors
        Evaluator->>Evaluator: Correlate findings
        Evaluator->>Evaluator: Aggregate deterministic risk
        Evaluator->>Evaluator: Apply thresholds
        Evaluator->>Evaluator: Optionally evaluate ML
        Evaluator-->>Gateway: ALLOW, REVIEW, or BLOCK
    end
    Gateway-->>SDK: Validated security decision
    Gateway-->>Agent: Decision only
```

The gateway constructs `ActionRequest` with the agent identity derived from authentication. The submitted request schema has no agent identity field.

### Policy and threat evaluation

The policy engine checks:

- Known agent
- Allowed tool
- Allowed action
- Forbidden command-tool names
- Filesystem tool paths against workspace, protected paths, and allowed paths

The independent detectors return explainable risk signals. Prompt and secret detector inspection is bounded by text length, nesting, scanned nodes, and scanned-string limits. Incomplete scans are treated as critical findings and fail closed.

### Risk aggregation

`RiskAggregator` uses the highest deterministic signal score and adds a 5-point bonus for each additional independent deterministic source, capped at 15 points. The default review threshold is 40 and block threshold is 80.

ML signals are excluded from risk aggregation. They cannot reduce the deterministic score or independently block. If a request is already `ALLOW` and an ML signal is present, the evaluator changes the decision to `REVIEW`.

Critical deterministic findings, including critical policy failures and detector failures, block. ML component failure also produces a fail-closed `BLOCK`.

## Approval lifecycle

```mermaid
stateDiagram-v2
    [*] --> PENDING: REVIEW creates approval
    PENDING --> APPROVED: Authorized reviewer approves
    PENDING --> REJECTED: Authorized reviewer rejects
    PENDING --> EXPIRED: TTL elapsed
    APPROVED --> CONSUMED: Exact action consumed once
    APPROVED --> EXPIRED: TTL elapsed
```

The approval record stores:

- SHA-256 digest of a random bearer token
- Request ID
- Agent ID
- Tool name
- Action
- SHA-256 digest of canonical parameters
- Status, timestamps, reviewer ID, and version

Raw approval tokens and raw parameters are not persisted. Approval transitions and consumption use conditional database updates. Consumption binds the token to the exact request ID and all action fields.

Approvals are not exposed through gateway HTTP routes. They are created and managed through `ApprovalManager` in trusted application code.

## Controlled execution lifecycle

```mermaid
sequenceDiagram
    participant App
    participant Executor
    participant Evaluator
    participant Approval
    participant Audit
    participant Handler

    App->>Executor: Execute request and original decision
    Executor->>Executor: Validate binding and decision
    Executor->>Executor: Validate bounded JSON parameters
    Executor->>Evaluator: Fresh evaluation
    Evaluator-->>Executor: Fresh decision
    alt BLOCK or mismatch
        Executor->>Audit: Record EXECUTION_DENIED
    else Authorized
        opt REVIEW
            Executor->>Approval: Consume exact-action token
            Approval-->>Executor: Reviewer and consumption
        end
        Executor->>Audit: Record EXECUTION_ATTEMPT
        alt Audit failed
            Executor-->>App: Blocked with AUDIT_FAILURE
        else Audit succeeded
            Executor->>Handler: Invoke registered Python callable
            Handler-->>Executor: JSON-compatible result
            Executor->>Audit: Record success/failure digest
        end
    end
```

Execution does not accept agent-supplied handlers. Handlers are registered by trusted application code under `(tool_name, action)` keys.

The built-in demo handlers are:

- `demo/add`: adds bounded integer operands
- `demo/status`: returns a static status

Audit failure prevents protected execution before handler invocation. Handler failure or invalid handler output is recorded and returned with bounded error codes.

`SafeExecutor` is not an OS process sandbox, container isolation layer, or filesystem sandbox.

## Database and audit architecture

The database models include:

- `ApprovalRecord`
- `ApprovalEvent`
- `ExecutionAuditEvent`

SQLAlchemy uses SQLite foreign-key enforcement and a five-second busy timeout when the database is SQLite. The session scope commits or rolls back each transaction.

Both audit event tables have SQLite `BEFORE UPDATE` and `BEFORE DELETE` triggers that abort mutations. This is a database-level append-only control, not a complete tamper-proofing guarantee for an administrator with database-file or OS-level access.

Approval events store lifecycle details. Execution audit events store bounded identifiers, decision values, parameter/result hashes, reviewer ID, error code, and timestamp. Raw parameters, raw approval tokens, raw tool results, and exception messages are not persisted.

## Dashboard and SDK communication

The SDK is a synchronous HTTP client. It sends no agent identity field; the gateway derives identity from `X-ToolFence-API-Key`.

The SDK validates base URLs, timeout, parameters, JSON size, depth, node count, and response decisions. It supports loopback HTTP for development and requires HTTPS for non-loopback hosts.

The dashboard is independent of the gateway and uses `TOOLFENCE_DATABASE_URL`. It opens SQLite in read-only URI mode and never calls the executor or approval manager. Deployment authentication and authorization are required around the dashboard.

## Trust boundaries

1. **Administrator configuration to gateway:** credentials and policies are trusted.
2. **Agent to gateway:** HTTP payload and API key are untrusted.
3. **Gateway to evaluator:** the agent identity is derived by the gateway.
4. **Trusted application to runtime:** approval authorizers and handler registrations must be trusted.
5. **Runtime to database:** database integrity and access are operational dependencies.
6. **Runtime to handlers:** handlers execute in the application process and must be treated as trusted code.
7. **Dashboard to database:** dashboard access is read-only but database confidentiality and deployment access remain important.

## Failure handling

- Invalid gateway configuration prevents startup.
- Missing or invalid API credentials return HTTP 401.
- Invalid evaluation payloads return HTTP 422.
- Request size and stream limits return HTTP 400 or 413.
- Policy, detector, correlation, aggregation, or ML failure blocks the action.
- Gateway evaluator exceptions return HTTP 503.
- SDK transport and protocol failures are surfaced as typed SDK exceptions.
- Protected execution denies on binding, decision, parameter, fresh-evaluation, approval, handler, or audit failures.

## Implemented limitations

- No remote approval HTTP routes
- No remote execution HTTP routes
- No OS sandbox
- No dedicated gateway threat-event persistence
- No automatic TLS termination in application code
- No built-in reviewer authentication implementation
- SQLite read-only dashboard support only
- ML is disabled in the default evaluator unless explicitly injected
