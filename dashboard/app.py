import sys
from datetime import UTC, datetime
from pathlib import Path

import streamlit as st
from sqlalchemy import URL, func, inspect, select
from sqlalchemy.engine import make_url

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SOURCE_ROOT = PROJECT_ROOT / "src"

if str(SOURCE_ROOT) not in sys.path:
    sys.path.insert(0, str(SOURCE_ROOT))

from toolfence.core.config import AppConfig  # noqa: E402
from toolfence.database.connection import Database  # noqa: E402
from toolfence.database.models import (  # noqa: E402
    ApprovalEvent,
    ApprovalRecord,
    ExecutionAuditEvent,
)

st.set_page_config(
    page_title="ToolFence Security Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)


# ---------------------------------------------------------------------
# DATABASE
# ---------------------------------------------------------------------


def build_read_only_database_url(database_url: str) -> str:
    """Build a read-only SQLite URL.

    Relative SQLite paths are resolved from the repository root.
    Missing database files are rejected instead of being created.
    """

    url = make_url(database_url)

    if not url.drivername.startswith("sqlite"):
        raise ValueError(
            "The initial dashboard implementation supports SQLite databases only."
        )

    if url.database in (None, "", ":memory:"):
        raise ValueError(
            "The dashboard requires an existing persistent SQLite database."
        )

    database_path = Path(url.database).expanduser()

    if not database_path.is_absolute():
        database_path = PROJECT_ROOT / database_path

    database_path = database_path.resolve()

    if not database_path.is_file():
        raise FileNotFoundError(
            "ToolFence database was not found. "
            "Start the gateway or initialize the database first."
        )

    # SQLite URI mode=ro prevents modifications through this connection.
    readonly_url = URL.create(
        drivername="sqlite+pysqlite",
        database=f"file:{database_path.as_posix()}",
        query={
            "mode": "ro",
            "uri": "true",
        },
    )

    return str(readonly_url)


@st.cache_resource
def get_database(database_url: str) -> Database:
    """Create a reusable read-only database connection."""

    readonly_url = build_read_only_database_url(database_url)
    return Database(readonly_url)


def get_available_tables(database: Database) -> set[str]:
    """Return tables available in the configured database."""

    return set(inspect(database.engine).get_table_names())


# ---------------------------------------------------------------------
# DATA ACCESS
# ---------------------------------------------------------------------


def load_dashboard_data(database: Database) -> dict[str, object]:
    """Load persisted dashboard data without modifying the database."""

    tables = get_available_tables(database)

    result: dict[str, object] = {
        "tables": tables,
        "execution_total": 0,
        "execution_events": [],
        "decision_counts": {},
        "approval_total": 0,
        "approval_counts": {},
        "approval_events": [],
        "latest_approvals": [],
    }

    # A session is used only for SELECT queries.
    with database.session_factory() as session:
        if "execution_audit_events" in tables:
            result["execution_total"] = (
                session.scalar(select(func.count()).select_from(ExecutionAuditEvent))
                or 0
            )

            decision_rows = session.execute(
                select(
                    ExecutionAuditEvent.final_decision,
                    func.count(func.distinct(ExecutionAuditEvent.request_id)),
                ).group_by(ExecutionAuditEvent.final_decision)
            ).all()

            result["decision_counts"] = {
                decision: count for decision, count in decision_rows
            }

            execution_rows = session.scalars(
                select(ExecutionAuditEvent)
                .order_by(ExecutionAuditEvent.occurred_at.desc())
                .limit(100)
            ).all()

            result["execution_events"] = [
                {
                    "time": row.occurred_at,
                    "request_id": row.request_id,
                    "agent": row.agent_id,
                    "tool": row.tool_name,
                    "action": row.action,
                    "event": row.event_type,
                    "original_decision": row.original_decision,
                    "final_decision": row.final_decision,
                    "reviewer": row.reviewer_id or "—",
                    "error": row.error_code or "—",
                }
                for row in execution_rows
            ]

        if "approvals" in tables:
            result["approval_total"] = (
                session.scalar(select(func.count()).select_from(ApprovalRecord)) or 0
            )

            approval_rows = session.execute(
                select(
                    ApprovalRecord.status,
                    func.count(),
                ).group_by(ApprovalRecord.status)
            ).all()

            result["approval_counts"] = {
                status: count for status, count in approval_rows
            }

            latest_approvals = session.scalars(
                select(ApprovalRecord)
                .order_by(ApprovalRecord.created_at.desc())
                .limit(100)
            ).all()

            result["latest_approvals"] = [
                {
                    "request_id": row.request_id,
                    "agent": row.agent_id,
                    "tool": row.tool_name,
                    "action": row.action,
                    "status": row.status,
                    "created": row.created_at,
                    "expires": row.expires_at,
                    "reviewed_by": row.reviewed_by or "—",
                }
                for row in latest_approvals
            ]

        if "approval_events" in tables:
            approval_event_rows = session.scalars(
                select(ApprovalEvent)
                .order_by(ApprovalEvent.occurred_at.desc())
                .limit(100)
            ).all()

            result["approval_events"] = [
                {
                    "time": row.occurred_at,
                    "event": row.event_type,
                    "actor": row.actor_id or "—",
                    "detail": row.detail or "—",
                }
                for row in approval_event_rows
            ]

    return result


# ---------------------------------------------------------------------
# PRESENTATION
# ---------------------------------------------------------------------


def format_timestamp(value: datetime | None) -> str:
    """Format database timestamps consistently."""

    if value is None:
        return "—"

    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)

    return value.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")


def render_status() -> dict[str, object] | None:
    """Connect to the configured database and load dashboard data."""

    try:
        config = AppConfig.from_env()
        database = get_database(config.database_url)

        return load_dashboard_data(database)

    except FileNotFoundError as exc:
        st.error(str(exc))
    except (ValueError, OSError) as exc:
        st.error(f"Dashboard configuration error: {exc}")
    except Exception:
        st.error(
            "The dashboard could not read the configured database. "
            "Check database availability and configuration."
        )

    return None


def render_sidebar() -> None:
    """Render dashboard navigation and refresh controls."""

    with st.sidebar:
        st.title("🛡️ ToolFence")
        st.caption("Advanced AI Agent Security Firewall")

        st.divider()

        st.subheader("Navigation")
        st.markdown(
            """
            - Security Overview
            - Execution Activity
            - Human Approvals
            - Approval History
            - System Status
            """
        )

        st.divider()

        if st.button("🔄 Refresh dashboard", width="stretch"):
            get_database.clear()
            st.rerun()

        st.caption("Read-only monitoring interface")
        st.caption("Dashboard data comes from persisted records.")


def render_overview(data: dict[str, object]) -> None:
    """Render persisted security overview metrics."""

    st.header("Security Overview")
    st.caption("Live information from the ToolFence database.")

    decisions = data["decision_counts"]
    approvals = data["approval_counts"]

    col1, col2, col3, col4 = st.columns(4)

    col1.metric(
        "Execution events",
        data["execution_total"],
    )

    col2.metric(
        "ALLOW decisions",
        decisions.get("ALLOW", 0),
    )

    col3.metric(
        "REVIEW decisions",
        decisions.get("REVIEW", 0),
    )

    col4.metric(
        "BLOCK decisions",
        decisions.get("BLOCK", 0),
    )

    st.divider()

    left, right = st.columns(2)

    with left:
        st.subheader("Execution Decisions")

        if decisions:
            st.bar_chart(
                {
                    "Decision count": decisions,
                }
            )
        else:
            st.info("No persisted execution decision records are available.")

    with right:
        st.subheader("Approval Status")

        if approvals:
            st.bar_chart(
                {
                    "Approval count": approvals,
                }
            )
        else:
            st.info("No persisted approval records are available.")

    st.divider()

    st.subheader("Threat Monitoring")

    st.info(
        "Threat-event history is not yet independently persisted. "
        "Execution decisions are displayed above using actual audit records. "
        "Dedicated threat-event persistence will be added separately."
    )


def render_execution_activity(data: dict[str, object]) -> None:
    """Display protected execution audit records."""

    st.header("Execution Activity")

    events = data["execution_events"]

    if not events:
        st.info("No execution audit events are available.")
        return

    rows = [
        {
            **row,
            "time": format_timestamp(row["time"]),
        }
        for row in events
    ]

    st.caption(f"Showing the latest {len(rows)} persisted events.")
    st.dataframe(
        rows,
        width="stretch",
        hide_index=True,
    )


def render_approvals(data: dict[str, object]) -> None:
    """Display persistent approval records."""

    st.header("Human Approval Monitoring")

    approvals = data["latest_approvals"]

    if not approvals:
        st.info("No approval records are available.")
        return

    rows = [
        {
            **row,
            "created": format_timestamp(row["created"]),
            "expires": format_timestamp(row["expires"]),
        }
        for row in approvals
    ]

    st.caption(f"Showing the latest {len(rows)} approval records.")

    st.dataframe(
        rows,
        width="stretch",
        hide_index=True,
    )

    st.warning(
        "This dashboard is read-only. Approval and rejection actions "
        "must go through an authenticated approval interface."
    )


def render_approval_history(data: dict[str, object]) -> None:
    """Display immutable approval lifecycle events."""

    st.header("Approval History")

    events = data["approval_events"]

    if not events:
        st.info("No approval lifecycle events are available.")
        return

    rows = [
        {
            **row,
            "time": format_timestamp(row["time"]),
        }
        for row in events
    ]

    st.dataframe(
        rows,
        width="stretch",
        hide_index=True,
    )


def render_system_status(data: dict[str, object]) -> None:
    """Display database and application monitoring information."""

    st.header("System Status")

    tables = data["tables"]

    st.success("Database connection successful.")

    st.metric("Available database tables", len(tables))

    st.subheader("Database Schema")

    expected_tables = {
        "approvals",
        "approval_events",
        "execution_audit_events",
    }

    for table in sorted(expected_tables):
        if table in tables:
            st.success(f"{table}: available")
        else:
            st.warning(f"{table}: not available")

    st.divider()

    st.subheader("Security Limitations")

    st.markdown(
        """
        - Dashboard access is read-only.
        - No approval tokens or raw action parameters are displayed.
        - No tool execution is performed by this dashboard.
        - Threat-event history requires a dedicated persistence module.
        - Dashboard access control must be enforced at deployment level.
        """
    )


# ---------------------------------------------------------------------
# APPLICATION
# ---------------------------------------------------------------------


def main() -> None:
    """Run the ToolFence dashboard."""

    render_sidebar()

    st.title("🛡️ ToolFence Security Command Center")

    st.caption(
        "Monitor AI-agent security decisions, execution activity "
        "and human approval lifecycle."
    )

    data = render_status()

    if data is None:
        st.stop()

    tab_overview, tab_execution, tab_approvals, tab_history, tab_system = st.tabs(
        [
            "Overview",
            "Execution Activity",
            "Approvals",
            "Approval History",
            "System Status",
        ]
    )

    with tab_overview:
        render_overview(data)

    with tab_execution:
        render_execution_activity(data)

    with tab_approvals:
        render_approvals(data)

    with tab_history:
        render_approval_history(data)

    with tab_system:
        render_system_status(data)

    st.divider()

    st.caption(
        f"ToolFence Dashboard · Last rendered: "
        f"{datetime.now(UTC).strftime('%Y-%m-%d %H:%M:%S UTC')}"
    )


if __name__ == "__main__":
    main()
