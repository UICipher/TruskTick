"""
Compatibility layer for app.agentdna.
The canonical AgentDNA implementation resides in the root package 'agentdna'.
"""

from agentdna.permissions import *
from agentdna.permissions import (
    DENIED_BY_DEFAULT,
    GUARDIAN_PERMISSIONS,
    MATCHER_PERMISSIONS,
    READER_PERMISSIONS,
    REPORT_PERMISSIONS,
    VERDICT_PERMISSIONS,
    Permission,
    PermissionChecker,
    PermissionDecision,
)
