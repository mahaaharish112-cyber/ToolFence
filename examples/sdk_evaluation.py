"""Example: evaluate an agent action through the ToolFence SDK.

This example performs security evaluation only. It never executes tools,
even when the gateway returns ALLOW.
"""

from __future__ import annotations

import os
import sys

from toolfence.core.enums import Decision
from toolfence.sdk import (
    AuthenticationError,
    ConfigurationError,
    ProtocolError,
    RequestRejectedError,
    ServiceUnavailableError,
    ToolFenceClient,
    ToolFenceError,
    TransportError,
)


def main() -> int:
    """Evaluate a harmless calculator action through ToolFence."""

    base_url = os.getenv("TOOLFENCE_BASE_URL")
    api_key = os.getenv("TOOLFENCE_API_KEY")

    if not base_url or not api_key:
        print(
            "Configuration missing.\n"
            "Set TOOLFENCE_BASE_URL and TOOLFENCE_API_KEY first.",
            file=sys.stderr,
        )
        return 1

    try:
        with ToolFenceClient(
            base_url=base_url,
            api_key=api_key,
            timeout=10.0,
        ) as client:
            decision = client.evaluate(
                tool_name="demo",
                action="add",
                parameters={
                    "left": 20,
                    "right": 22,
                },
            )

    except AuthenticationError:
        print("Authentication failed. Check your API key.", file=sys.stderr)
        return 1
    except RequestRejectedError:
        print("The gateway rejected the evaluation request.", file=sys.stderr)
        return 1
    except ServiceUnavailableError:
        print("The ToolFence gateway is unavailable.", file=sys.stderr)
        return 1
    except TransportError:
        print("Could not communicate with the ToolFence gateway.", file=sys.stderr)
        return 1
    except (ConfigurationError, ProtocolError, ValueError, ToolFenceError) as exc:
        print(f"ToolFence error: {exc}", file=sys.stderr)
        return 1

    print("\n========== TOOLFENCE EVALUATION ==========")
    print(f"Request ID:       {decision.request_id}")
    print(f"Decision:         {decision.decision.value}")
    print(f"Risk score:       {decision.risk_score}")
    print(f"Requires approval: {decision.requires_approval}")

    print("\nReasons:")
    for reason in decision.reasons:
        print(f"  - {reason}")

    print("\n==========================================")

    if decision.decision == Decision.ALLOW:
        print("The action passed this security evaluation.")
    elif decision.decision == Decision.REVIEW:
        print("The action requires human approval.")
    else:
        print("The action was blocked by ToolFence.")

    print("\nIMPORTANT: This example only evaluates the action. No tool was executed.")
    print("An ALLOW decision from the remote gateway is not execution authorization.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
