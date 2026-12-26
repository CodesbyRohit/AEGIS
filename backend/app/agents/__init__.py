"""Shared contract for AEGIS analysis agents."""

from .base import BaseAgent, UnimplementedM2Agent
from .models import (
    AgentContext,
    AgentExecutionState,
    AgentResult,
    AgentRunRecord,
)
from .registry import AgentRegistry, build_default_m2_registry

__all__ = [
    "AgentContext",
    "AgentExecutionState",
    "AgentRegistry",
    "AgentResult",
    "AgentRunRecord",
    "BaseAgent",
    "UnimplementedM2Agent",
    "build_default_m2_registry",
]
