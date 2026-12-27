# ToolFence Threat Model

## Method

This threat model uses assets, actors, assumptions, trust boundaries, entry points, attack surfaces, existing controls, residual risks, and out-of-scope threats. It is implementation-grounded and does not claim complete prevention.

## Assets

- Agent and tool authorization decisions
- Administrator API-key mappings and permission policies
- Workspace and protected filesystem paths
- Sensitive action parameters and credentials
- Human approval tokens and reviewer identities
- Approval and execution lifecycle records
- Tool execution results and audit integrity
- ML model and training artifacts
- Database confidentiality and availability

## Actors

| Actor | Trust level |
|---|---|
| Administrator | Trusted to configure credentials, policies, paths, reviewer authorization, and handlers |
| Authenticated agent | Partially trusted; may submit only evaluation requests |
| Unauthenticated or forged agent | Untrusted |
| Human reviewer | Trusted only after deployment authentication and injected authorization checks |
| Dashboard reader | Trusted by deployment policy to see monitoring metadata |
| Tool handler author | Highly trusted application code |
| Local database and host administrator | Highly trusted infrastructure actor |
| External attacker | Untrusted network and payload actor |

## Assumptions

- Administrator configuration is authentic and protected.
- API keys and reviewer credentials are kept secret.
- The application process and trusted handlers are not already compromised.
- SQLAlchemy/SQLite and the host are maintained and not exposed unnecessarily.
- TLS is provided and enforced in production where traffic crosses a network.
- ML model and dataset artifacts come from trusted sources.

## Trust boundaries

1. External agent HTTP traffic enters the FastAPI gateway.
2. API-key configuration establishes a trusted agent identity.
3. Gateway evaluation data crosses into the security evaluator.
4. Trusted application code crosses into approval and execution managers.
5. Approval records cross into a SQLAlchemy database.
6. Execution parameters cross into allowlisted Python handlers.
7. Dashboard connections reach monitoring data from the database.
8. Joblib artifacts cross into Python deserialization.

## Entry points

- `POST /api/v1/evaluate`
- `GET /health`
- `GET /api/v1/info`
- Python SDK `evaluate()`
- `ActionRequest` passed to `SafeExecutor`
- `ApprovalManager` create/approve/reject/consume methods
- Trusted handler registry
- Training pipeline and model loading
- Streamlit dashboard
- Environment configuration

## Significant threats

### Prompt injection

**Threat:** An attacker embeds instructions intended to override agent instructions or security controls in tool names, actions, or parameters.

**Impact:** Manipulated agent behavior, disclosure attempts, policy bypass, or unauthorized action selection.

**Existing mitigation:** Bounded pattern matching detects instruction override, extraction, role impersonation, unrestricted-role manipulation, and security bypass language. Findings are critical/high severity and can block or contribute to review/block decisions.

**Residual risk:** Regexes are incomplete; obfuscation, multilingual prompts, and semantic attacks may evade detection. Prompt detection is not a substitute for policy enforcement.

### Unauthorized tool use and privilege escalation

**Threat:** An agent requests a tool or action that it is not permitted to use.

**Impact:** Privilege escalation or unauthorized access to protected operations.

**Existing mitigation:** Agent credentials map to immutable policy snapshots; `PolicyEngine` denies unknown tools and unapproved actions. Command tools are explicitly forbidden. Policy denial creates a critical risk signal and `BLOCK`.

**Residual risk:** Misconfigured policies can over-authorize actions. Policy covers implemented tool/action categories; it cannot infer every possible application-specific capability.

### Destructive actions

**Threat:** Parameters contain disk formatting, deletion, shutdown, direct disk write, or other destructive operations.

**Existing mitigation:** Threat rules detect common dangerous patterns, and critical findings block. Arbitrary shell tools are denied. Demo handlers cannot perform destructive operations.

**Residual risk:** Obfuscated commands, unknown destructive APIs, or malicious trusted handlers can evade or exceed detection.

### Secret and credential exposure

**Threat:** API keys, private keys, bearer tokens, database credentials, or passwords are submitted or logged.

**Impact:** Credential theft and unauthorized access to external systems.

**Existing mitigation:** Pattern-based secret detection adds critical/high findings and blocks or increases risk. Signal descriptions withhold matched values. Execution audits store parameter hashes rather than raw parameters.

**Residual risk:** Unknown formats can evade detection. Hashes can still reveal whether repeated parameter sets were used in low-entropy contexts. `ActionRequest` and gateway exceptions must remain outside application logging; deployment log capture can still leak payloads if proxy or application logging is misconfigured.

### Malicious parameters and path traversal

**Threat:** Oversized, deeply nested, circular, non-JSON, or crafted filesystem parameters are submitted.

**Impact:** Resource exhaustion, traversal, protected-file access, or application crash.

**Existing mitigation:** SDK and gateway schemas, middleware limits, and detector bounds validate or bound parameters. Filesystem policy rejects `..`, escapes the workspace, protected paths, and unauthorized allowed paths. Execution validates canonical JSON size, depth, and node count.

**Residual risk:** TOCTOU filesystem changes can occur outside the evaluator. Non-filesystem handlers must validate their own domain parameters.

### Gateway authentication attacks

**Threat:** Missing, replayed, brute-forced, or stolen API keys, plus credential ambiguity.

**Impact:** Unauthorized evaluation identity or denial of service.

**Existing mitigation:** API keys must be 32–512 characters in trusted configuration. Raw keys are not retained by `AgentAuthenticator`; it stores SHA-256 digests and uses constant-time comparison. Credential and policy agent sets must match. Request-size and concurrency controls bound resource use.

**Residual risk:** There is no built-in key rotation, revocation API, rate limiting, per-agent throttling, or audit of authentication failures. TLS and network controls are external. API keys with insufficient entropy can be brute-forced if exposed.

### Approval misuse, replay, and token abuse

**Threat:** Approval token theft, replay, mismatched parameters, state races, expiry bypass, or unauthorized reviewer approval.

**Impact:** Unauthorized one-time execution or approval of an action other than the reviewed action.

**Existing mitigation:** Random bearer tokens are hashed at rest. Tokens expire and are approved/rejected/consumed atomically. Consumption binds request ID, agent, tool, action, and canonical parameter digest. Reviewer ID is checked through a trusted injected authorizer. Conditional updates require exact state and expected fields.

**Residual risk:** No remote reviewer interface or built-in identity provider exists. A compromised application process or database can abuse or forge records. The approval review UI and secure token delivery are deployment responsibilities.

### Audit tampering

**Threat:** An actor modifies or deletes approval or execution audit records.

**Impact:** Loss of accountability and false operational history.

**Existing mitigation:** SQLite triggers prevent update/delete of approval and execution audit events. Execution audit is required before handler invocation and success/failure states are persisted. Raw parameters and results are withheld.

**Residual risk:** Database administrators and OS administrators can modify files or database engines. Other database backends do not receive the SQLite trigger protection. No signed or external audit sink is implemented.

### Resource exhaustion

**Threat:** Large requests, deep structures, excessive fields, high concurrency, expensive ML, or repeated database operations exhaust memory or CPU.

**Impact:** Denial of service and accidental fail-open behavior.

**Existing mitigation:** Middleware content-length and streamed-body limits default to 1 MiB. SDK parameter limits are 65 KiB, depth 20, and 1,000 nodes. Detectors have independent text, depth, string, and node limits. Uvicorn concurrency, timeout, and backlog settings are bounded.

**Residual risk:** No per-key rate limiting or gateway authentication throttling exists. ML CPU cost is not isolated. SQLite and process capacity remain deployment constraints.

### ML misclassification and model artifact risk

**Threat:** Benign input is misclassified or suspicious input evades ML; a malicious Joblib artifact is loaded.

**Impact:** A false review or, in an unsafe deployment, operational disruption. Joblib loading can execute arbitrary Python code.

**Existing mitigation:** ML is experimental and disabled by default. It cannot lower deterministic risk or independently block. It can only escalate `ALLOW` to `REVIEW`. Artifacts are loaded only with a trusted-type check and a clear trusted-artifact warning.

**Residual risk:** Training data is only 40 examples and is not representative of production. The 25% holdout run is preliminary. Model and training artifacts require integrity, provenance, signing, and secure storage.

### Execution-handler abuse

**Threat:** A trusted handler is misimplemented or registered too broadly; parameters cause destructive behavior; a result is malformed.

**Impact:** Arbitrary code or unintended operations in the application process.

**Existing mitigation:** Only explicit `(tool_name, action)` handlers are callable. Arbitrary shell and dynamic import execution are not implemented. Parameters are bounded and converted to immutable structures. Results are bounded JSON and hashed. Fresh evaluation and audit attempt occur before invocation.

**Residual risk:** `SafeExecutor` provides no OS isolation. Handler code can access files, networks, credentials, and process memory. Handler-specific authorization and side-effect controls remain the handler author's responsibility.

## Residual risk summary

The strongest existing controls are deterministic policy, exact-action approvals, bounded fresh re-evaluation, allowlisted handler invocation, and audit-failure prevention. Residual risk remains from misconfiguration, trusted-code compromise, host compromise, detector incompleteness, ML limitations, and absent production authentication around dashboard/reviewer workflows.

## Out-of-scope threats

- OS kernel or container escape
- Formal sandbox guarantees
- A distributed service mesh or external secret store
- Arbitrary remote tool execution
- General-purpose malware detection
- Prompt-injection detection with guaranteed completeness
- Protection against a malicious administrator or root database operator
- Remote reviewer identity federation
- External SIEM, signed audit logs, or tamper-evident audit storage
- Cross-host approval coordination
- A malicious or vulnerable Python dependency supply chain
