"""
Compatibility layer for app.agentdna.
The canonical AgentDNA implementation resides in the root package 'agentdna'.
"""

from agentdna.identity import *
from agentdna.identity import (
    AgentIdentity,
    AgentInactiveError,
    AgentNotRegisteredError,
    AgentRole,
    AgentStatus,
    IdentityRegistry,
)
