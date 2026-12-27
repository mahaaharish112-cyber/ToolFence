# ToolFence

**Advanced AI-agent security evaluation and controlled execution**

ToolFence is a Python security layer that evaluates proposed AI-agent tool actions before they reach protected resources. It combines administrator-defined permissions, deterministic threat and secret detectors, risk aggregation, and an experimental machine-learning classifier.

The gateway and SDK provide evaluation. The library runtime separately provides persistent human approval, allowlisted in-process execution, and append-only audit events.

## Security decisions

| Decision | Meaning |
|---|---|
| `ALLOW` | Deterministic evaluation passed. It is not remote execution authorization. |
| `REVIEW` | A human approval is required before protected execution. |
| `BLOCK` | A policy violation, critical finding, configured risk threshold, or critical component failure blocked the action. |

Deterministic policy and security controls are authoritative. ML predictions are supplementary: they can escalate `ALLOW` to `REVIEW`, but cannot independently block or lower a deterministic decision.

## Architecture

```mermaid
flowchart LR
    Agent[AI agent] --> SDK[Python SDK]
    SDK --> Gateway[FastAPI gateway]
    Gateway --> Auth[API-key identity]
    Auth --> Evaluator[Security evaluator]
    Evaluator --> Policy[Deterministic policy]
    Evaluator --> Detectors[Threat, prompt, secret detectors]
    Detectors --> Correlation[Threat correlation]
    Policy --> Aggregate[Deterministic risk aggregation]
    Correlation --> Aggregate
    Aggregate --> Decision[ALLOW / REVIEW / BLOCK]
    Decision --> Gateway
    Decision -->|REVIEW| Approval[Persistent approval]
    Decision -->|ALLOW or approved REVIEW| Executor[SafeExecutor]
    Executor --> Handlers[Registered in-process handlers]
    Executor --> Audit[SQLAlchemy audit]
```

`SafeExecutor` is a controlled, allowlisted execution adapter. It is not an OS sandbox.

## Evaluation versus execution

### Evaluation workflow

1. The SDK sends `tool_name`, `action`, and bounded JSON `parameters`.
2. The gateway maps the API key to a trusted agent identity.
3. The policy engine authorizes the agent, tool, action, and applicable paths.
4. Independent detectors inspect threat patterns, prompt injection, and secrets.
5. Deterministic findings are correlated and risk is aggregated.
6. Optional ML produces only a supplementary signal.
7. The gateway returns `ALLOW`, `REVIEW`, or `BLOCK`.

Gateway evaluation never executes tools.

### Controlled execution workflow

1. A trusted application creates an `ActionRequest` and obtains a fresh evaluation.
2. `BLOCK` is never overridden.
3. `REVIEW` requires a persistent, exact-action approval consumed once.
4. `ALLOW` is not an override of policy; execution performs a fresh evaluation.
5. The executor verifies an allowlisted handler, writes a pre-execution audit attempt, invokes the in-process handler, and records success or failure.
6. Audit failure prevents execution or is reported as a failed/blocked audit state.

## Implemented security capabilities

- API-key authentication with SHA-256 digests and constant-time digest comparison
- Strict Pydantic request and gateway models
- Per-agent tool/action permissions
- Forbidden command tools and workspace/path traversal protection
- Protected filesystem path restrictions
- Deterministic threat, prompt-injection, secret, and behavioral correlation detectors
- Bounded JSON and request-size validation
- Fail-closed component and evaluation failures
- Persistent approval records with exact request, agent, tool, action, and parameter binding
- Reviewer authorization, expiry, and atomic consume transitions
- Allowlisted synchronous in-process handlers
- Fresh re-evaluation immediately before execution
- Append-only approval and execution audit tables with SQLite immutability triggers
- Read-only SQLite Streamlit dashboard
- Synchronous Python SDK with typed failures

## Technology stack

- Python 3.12
- FastAPI and Uvicorn
- Pydantic
- SQLAlchemy and SQLite
- scikit-learn and Joblib
- Streamlit
- pytest and Ruff

## Repository structure

```text
src/toolfence/
  core/       models, enums, evaluator, risk aggregation
  security/   permissions, policy, threat and secret detectors
  gateway/    FastAPI app, authentication, middleware, configuration
  approval/   persistent exact-action human approval lifecycle
  execution/  SafeExecutor and harmless demo handlers
  audit/      append-only execution audit logger
  database/   SQLAlchemy connection and models
  ml/         preprocessing, training, classifier and evaluation
  sdk/        synchronous HTTP evaluation client
dashboard/    read-only Streamlit monitor
tests/        unit and integration coverage
examples/     SDK evaluation example
scripts/      dashboard demo
datasets/     labelled preliminary ML dataset
models/       generated ML model artifacts (not committed)
docs/         architecture and security documentation
```

## Requirements

- Ubuntu/Linux or another environment with Python 3.12
- Python 3.12
- Existing `.venv` optional; virtual environment strongly recommended

Install the package and development dependencies:

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

## Quick start

### 1. Configure a gateway

The gateway requires these environment variables:

- `TOOLFENCE_AGENT_CREDENTIALS`: JSON object mapping API keys to agent IDs
- `TOOLFENCE_AGENT_POLICIES`: JSON object of agent permissions
- `TOOLFENCE_WORKSPACE_ROOT`: existing workspace directory

API keys must be 32–512 characters. Credential and policy agent IDs must match exactly.

Example:

```bash
export TOOLFENCE_AGENT_CREDENTIALS='{"replace-with-a-random-key-of-at-least-32-chars":"demo-agent"}'
export TOOLFENCE_AGENT_POLICIES='{"demo-agent":{"tool_permissions":{"demo":["status","add"]},"allowed_paths":[]}}'
export TOOLFENCE_WORKSPACE_ROOT="$PWD"
export TOOLFENCE_PROTECTED_PATHS='[]'
export TOOLFENCE_DATABASE_URL='sqlite:///./toolfence.db'
export TOOLFENCE_HOST='127.0.0.1'
export TOOLFENCE_PORT='8000'

python -m toolfence.gateway.server
```

Do not commit real API keys. Use secrets management in deployment.

### 2. Verify the gateway

```bash
curl http://127.0.0.1:8000/health
curl http://127.0.0.1:8000/api/v1/info

curl -X POST http://127.0.0.1:8000/api/v1/evaluate \
  -H 'Content-Type: application/json' \
  -H 'X-ToolFence-API-Key: replace-with-a-random-key-of-at-least-32-chars' \
  -d '{"tool_name":"demo","action":"status","parameters":{}}'
```

The real routes are `/health`, `/api/v1/info`, and `/api/v1/evaluate`.

### 3. Use the Python SDK

```bash
export TOOLFENCE_BASE_URL='http://127.0.0.1:8000'
export TOOLFENCE_API_KEY='replace-with-a-random-key-of-at-least-32-chars'
python examples/sdk_evaluation.py
```

SDK example:

```python
from toolfence.sdk import ToolFenceClient

with ToolFenceClient(
    "http://127.0.0.1:8000",
    "replace-with-a-random-key-of-at-least-32-chars",
) as client:
    decision = client.evaluate(
        tool_name="demo",
        action="status",
        parameters={},
    )

print(decision.decision, decision.risk_score)
```

The SDK and gateway perform evaluation only. A remote `ALLOW` does not execute the action.

## Dashboard

The dashboard is read-only and uses `TOOLFENCE_DATABASE_URL`, defaulting to `sqlite:///./toolfence.db`.

The dashboard requires an existing SQLite database. Starting the evaluation gateway alone does not initialize the runtime database.

Run the demo before starting Streamlit. The demo initializes the full runtime, performs a harmless `demo/add` execution, and persists approval or execution audit records:

```bash
python scripts/demo_dashboard.py
```

Then start the read-only dashboard:

```bash
source .venv/bin/activate
streamlit run dashboard/app.py
```

The dashboard displays persisted records only. It does not provide approval actions or tool execution.

## ML training and evaluation

The training pipeline uses `datasets/raw/agent_actions.csv` and writes `models/action_classifier.joblib` by default:

```bash
python -m toolfence.ml.train
```

The current dataset is 40 labelled examples: 15 benign and 25 suspicious. A reproducible 25% holdout run (`test_size=0.25`, `random_state=42`) produced:

| Metric | Result |
|---|---:|
| Accuracy | 0.9000 |
| Precision | 1.0000 |
| Recall | 0.8333 |
| F1 | 0.9091 |
| Confusion matrix | `[[4, 0], [1, 5]]` |

These are preliminary demonstration results, not production-grade evidence.

Joblib deserialization can execute code. Load model artifacts only from a trusted local training process.

## Testing

```bash
pytest -q
ruff format --check src tests dashboard
ruff check src tests dashboard
python -m compileall -q src dashboard scripts tests
git diff --check
```

## Security limitations

- This project does not include an OS or container sandbox.
- `SafeExecutor` invokes only registered Python callables in-process.
- There is no remote approval or execution endpoint in the gateway; approval and execution are library/runtime interfaces.
- The initial dashboard has SQLite-only read support and deployment-level access control is required.
- No remote approval UI or distributed reviewer authentication is provided.
- Pattern-based detectors and ML can produce false positives or false negatives.
- `ThreatCorrelator` and ML signals do not replace deterministic policy.
- The SQLite database and audit tables require appropriate filesystem permissions and backup protection.
- Production TLS, secret management, reviewer authentication, monitoring, and network controls are deployment responsibilities.

## Documentation

- [Architecture](docs/architecture.md)
- [Threat model](docs/threat-model.md)
- [Security controls](docs/security.md)
- [API reference](docs/api.md)

## Development status

ToolFence is an implementation-and-demonstration project under active development. Core evaluation, policy, detectors, approval, execution, audit, SDK, dashboard, and ML code are implemented and covered by tests. Gateway execution APIs, remote approval APIs, and OS sandboxing are not implemented.

## License

ToolFence is released under the [MIT License](LICENSE).