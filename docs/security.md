# ToolFence Security Controls

This document separates protections implemented in the repository from deployment recommendations. It does not characterize an unreviewed deployment as secure.

## Architectural truths

- Deterministic security policies are authoritative.
- ML supplies supplementary risk signals only.
- ML cannot reduce deterministic risk or independently override a deterministic decision.
- Critical failures fail closed.
- Gateway evaluation never executes tools.
- Remote `ALLOW` is not execution authorization.
- `SafeExecutor` uses allowlisted in-process Python handlers, not an OS process sandbox.
- `REVIEW` requires appropriate human authorization.
- Approval must be bound to the exact action and parameters.
- Audit failure prevents protected execution where implemented.

## Authentication and trusted identity

### Implemented

- The gateway accepts `X-ToolFence-API-Key`.
- API keys must be strings of 32–512 characters.
- Credential mappings are a non-empty JSON object.
- `AgentAuthenticator` hashes raw keys with SHA-256 and stores only digests.
- Authentication uses `hmac.compare_digest`.
- Agent identity is excluded from evaluation payloads and derived from the credential mapping.
- Credential agent IDs must exactly match configured policy agent IDs.

### Recommendations

- Generate high-entropy keys in a secret manager.
- Use HTTPS between agents and the gateway except loopback development.
- Rotate keys and remove unused credentials.
- Limit network reachability and apply reverse-proxy authentication if needed.
- Add rate limiting and authentication-failure monitoring; these are not built into the gateway.

## Permissions and authorization

### Implemented

- `AgentPermissions` is validated for agent ID, tool/action mappings, and allowed paths.
- Policy snapshots are immutable copies.
- Unknown agents, tools, and actions are denied.
- Arbitrary command tools are denied.
- Filesystem tools require a valid path, deny `..`, stay within the workspace, avoid protected paths, and remain within an agent allowed path.

### Recommendations

- Grant least-privilege tool/action sets.
- Define narrow `allowed_paths`.
- Keep protected paths explicit.
- Review policies independently of application code.
- Treat policy configuration changes as security-sensitive releases.

## Deterministic policy enforcement

### Implemented

- Policy evaluation occurs before detectors and can immediately produce `BLOCK` risk 100.
- A policy failure blocks with a critical policy signal.
- Critical deterministic findings block.
- Deterministic block/threshold decisions cannot be overridden by ML or approval.
- `RiskAggregator` excludes ML.
- Default thresholds: review 40 and block 80.

### Recommendations

- Tune thresholds only with test evidence and change review.
- Preserve deterministic precedence in custom integrations.
- Do not implement ML logic that lowers or bypasses risk.

## Threat and secret detection

### Implemented

Detectors cover:

- Destructive filesystem operations
- Disk formatting/writing
- Shutdown/reboot
- Privilege escalation
- Download-and-execute patterns
- Prompt override and extraction patterns
- Privileged role impersonation
- Security-control bypass language
- Private keys and common token/key formats
- Database credential URLs
- Password and API-key assignments

Secret descriptions withhold matched values. Detector inspections are bounded to reduce resource exhaustion.

### Recommendations

- Use detectors as defense-in-depth, not guaranteed data-loss or prompt-injection prevention.
- Add organization-specific secret patterns and data-loss controls.
- Apply a separate secret-management system for real credentials.
- Do not place secrets in action parameters.

## Input validation and request-size limits

### Implemented

- Gateway payload extra fields are forbidden.
- Tool name/action lengths are bounded.
- Parameters are JSON object fields.
- Middleware checks duplicate `Content-Length`, malformed lengths, declared size, and actual streamed size.
- Default maximum request size is 1 MiB.
- SDK parameters are limited to 65 KiB, 20 nesting levels, and 1,000 nodes.
- Exact built-in JSON types are enforced by the SDK and executor.

### Recommendations

- Put a proxy or API gateway in front for network limits and TLS.
- Set resource limits appropriate to your deployment.
- Add per-agent rate limiting and payload quotas.
- Reject unknown parameters in handlers.

## Approval security

### Implemented

- `ApprovalManager` creates approvals only for matching `REVIEW` decisions.
- Default TTL is 5 minutes; maximum is 1 hour.
- Raw token length is 32–128 characters, and the stored ID is its SHA-256 digest.
- Approval records bind request ID, agent, tool, action, and canonical parameter SHA-256 digest.
- Reviewer authorization is delegated to an injected trusted authorizer.
- Approve/reject transitions require `PENDING`.
- Consume transitions require `APPROVED` and exact action binding.
- Expired records are moved to `EXPIRED`.
- Consumed records cannot be consumed again.

### Recommendations

- Authenticate reviewers before calling `approve()` or `reject()`.
- Deliver bearer tokens through a protected channel.
- Revalidate the exact request and parameters in the reviewer UI.
- Use short TTLs and alert on approval failures.
- Implement remote approval APIs only behind strong authentication and authorization.

## Execution restrictions

### Implemented

- `SafeExecutor` executes only explicitly registered Python callables.
- Arbitrary shell commands and dynamic imports are not implemented.
- Handler keys must be `(tool_name, action)` strings.
- The original and fresh decisions must match; `BLOCK` is never overridden.
- An old `ALLOW` cannot become a newly required `REVIEW`.
- Approval is accepted only for `REVIEW`.
- Parameters are canonicalized and bounded.
- Handlers receive immutable/mapping-style parameter structures.
- Demo handlers are harmless and validate exact parameter shapes.

### Recommendations

- Treat every handler as trusted application code.
- Implement handler-specific authorization and resource limits.
- Use process isolation, containers, or OS sandboxing around untrusted handlers.
- Never place shell command execution directly behind `SafeExecutor`; use a separately designed service with strict OS controls.

## Audit and database security

### Implemented

- Approval and execution audit events are persisted in SQLAlchemy.
- Execution audit stores hashes and bounded metadata, not raw parameters/results/tokens.
- SQLite foreign keys and a five-second busy timeout are enabled.
- `approval_events` and `execution_audit_events` cannot be updated or deleted through SQLite triggers.
- The executor writes an execution attempt before invoking a handler.
- Audit failure prevents handler invocation.

### Recommendations

- Restrict database files and backups to trusted administrators.
- Keep audit database separate from application write identities if possible.
- Add external/SIEM or signed audit replication for tamper-evident monitoring.
- Retain and monitor approval and execution lifecycle events.
- Encrypt backups and restrict dashboard access.

## ML and model artifact security

### Implemented

- TF-IDF and logistic regression implement benign/suspicious classification.
- A held-out evaluation reports standard metrics.
- ML is not injected into the default evaluator unless explicitly configured.
- MLRiskDetector requires an `ActionClassifier` and an 0.5–1.0 threshold.
- Loading validates that the deserialized object is the expected classifier type.

### Limitations

- Joblib loading can execute arbitrary Python code.
- The current dataset contains 40 examples and is preliminary.
- A model can miss attacks or produce false reviews.
- ML signals do not control authorization and are excluded from deterministic risk.

### Recommendations

- Load only artifacts produced by the trusted training pipeline.
- Verify artifact provenance and integrity.
- Store models read-only with restricted permissions.
- Retrain and validate on representative, protected datasets.
- Monitor false positives and false negatives.
- Keep ML disabled or supplemental unless production validation exists.

## Dashboard security

### Implemented

- Streamlit dashboard is read-only.
- SQLite connections use URI `mode=ro`.
- Missing database files are not created by the dashboard.
- Raw approval tokens and action parameters are not displayed.
- No tool execution or approval action is implemented in the dashboard.

### Recommendations

- Place the dashboard behind authenticated reverse-proxy or identity controls.
- Restrict deployment network access.
- Use database read-only credentials or filesystem restrictions.
- Disable public exposure.
- Do not expose model or database internals accidentally.

## Deployment recommendations

1. Run Python and dependencies as a non-root service account.
2. Terminate TLS in a trusted reverse proxy or load balancer.
3. Store environment secrets in a secret manager.
4. Bind the gateway to only required network interfaces.
5. Configure proxy limits, rate limits, and request logging that excludes sensitive payloads.
6. Separate evaluation, approval, and execution duties.
7. Initialize and back up the database with constrained permissions.
8. Restrict dashboard access and database read privileges.
9. Patch dependencies and monitor health.
10. Monitor BLOCK, REVIEW, audit failure, evaluation failure, and approval expiration metrics.

## Secrets

Secrets must never be committed to Git, examples, logs, screenshots, or tests. Real API keys, database credentials, bearer tokens, private keys, and reviewer credentials belong in secret management or deployment-specific environment injection.

## Responsible disclosure

Report suspected ToolFence vulnerabilities privately to the repository maintainers. Until maintainers publish a dedicated disclosure process or security contact, do not publish exploitable details before coordination. Include affected component, reproducible steps, impact, and environment; omit secret values and active credentials from reports.
