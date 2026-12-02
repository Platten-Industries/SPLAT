"""ambertheory-langgraph: LangGraph/LangChain tools over AmberTheory's kernel-contained substrate.

Python agents keep their own graph; AmberTheory stays the enforcement layer. Every
call crosses the MCP seam and inherits the job objects, eBPF-LSM leases, DLP
pass, and SHA-256 chained audit ledger, and comes back carrying an
:class:`AuditAnchor` chain-head commitment for checkpoint anchoring.
"""

from .substrate import AuditAnchor, AmberTheorySubstrate, AmberTheoryToolResult, parse_anchor
from .tools import build_ambertheory_tools

__all__ = [
    "AuditAnchor",
    "AmberTheorySubstrate",
    "AmberTheoryToolResult",
    "build_ambertheory_tools",
    "parse_anchor",
]
