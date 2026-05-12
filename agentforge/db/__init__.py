"""SQLite repository layer.

Per ARCHITECTURE.md §2.5:
- No LLM agent writes to the DB directly.
- Every DB write goes through a deterministic Python repository in the parent process.
- Repositories expose only the operations a caller legitimately needs — no
  generic `.execute(sql)` surface.
- `LedgerRepository` is the strictest: only `.append(row)` is allowed.

Per ARCHITECTURE.md §2.6:
- One module per write-authority table.
- `FindingsRepository.create()` validates against findings.schema.json AND
  runs the Verifier (Verifier ships in slice 6 — slice 1 wires a stub).
"""

from agentforge.db.connection import (
    get_connection,
    init_database,
    transaction,
)
from agentforge.db.conversations import ConversationsRepository
from agentforge.db.cost_ledger import LedgerRepository
from agentforge.db.findings import FindingsRepository, VerificationFailed
from agentforge.db.messages import MessagesRepository
from agentforge.db.recon_categories import ReconRepository
from agentforge.db.regression_cases import RegressionRepository
from agentforge.db.run_reports import RunReportsRepository
from agentforge.db.runs import RunsRepository
from agentforge.db.sessions import SessionsRepository
from agentforge.db.subagent_invocations import SubagentInvocationsRepository
from agentforge.db.target_versions import TargetVersionsRepository
from agentforge.db.threat_chunks import ThreatChunksRepository
from agentforge.db.users import UsersRepository
from agentforge.db.verification_results import VerificationResultsRepository

__all__ = [
    "get_connection",
    "init_database",
    "transaction",
    "ConversationsRepository",
    "LedgerRepository",
    "FindingsRepository",
    "VerificationFailed",
    "MessagesRepository",
    "ReconRepository",
    "RegressionRepository",
    "RunReportsRepository",
    "RunsRepository",
    "SessionsRepository",
    "SubagentInvocationsRepository",
    "TargetVersionsRepository",
    "ThreatChunksRepository",
    "UsersRepository",
    "VerificationResultsRepository",
]
