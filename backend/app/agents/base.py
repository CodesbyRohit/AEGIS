"""Abstract base interface shared by all 4 AEGIS analysis agents."""

from __future__ import annotations

from abc import ABC, abstractmethod

from ..findings.models import AgentName
from .models import AgentContext, AgentExecutionState, AgentResult


class BaseAgent(ABC):
    """Common execution contract implemented by each AEGIS analysis agent."""

    @property
    @abstractmethod
    def name(self) -> AgentName:
        """Canonical machine identifier (`security`, `functional_qa`, `code_quality`, `dependency`)."""

    @property
    @abstractmethod
    def display_name(self) -> str:
        """Human-readable agent name."""

    @property
    @abstractmethod
    def description(self) -> str:
        """Short description of the agent's scope."""

    @property
    def implemented(self) -> bool:
        """Whether this agent performs real analysis in the current milestone."""
        return False

    @abstractmethod
    async def run(self, context: AgentContext) -> AgentResult:
        """Execute read-only analysis against the ingested repository context.

        Implementations MUST:
        - never modify the repository
        - never execute untrusted repository code
        - never fabricate findings, passed checks, or security mappings
        - return an explicit `AgentExecutionState`
        """


class UnimplementedM2Agent(BaseAgent):
    """Placeholder contract registered during Milestone M2 before M3 agent execution."""

    def __init__(self, agent_name: AgentName, display_name: str, description: str) -> None:
        self._name = agent_name
        self._display_name = display_name
        self._description = description

    @property
    def name(self) -> AgentName:
        return self._name

    @property
    def display_name(self) -> str:
        return self._display_name

    @property
    def description(self) -> str:
        return self._description

    @property
    def implemented(self) -> bool:
        return False

    async def run(self, context: AgentContext) -> AgentResult:
        return AgentResult(
            agent=self._name,
            state=AgentExecutionState.SKIPPED,
            summary=(
                f"{self._display_name} is registered as a contract only in Milestone M2; "
                "no analysis checks were executed."
            ),
            findings=[],
            checks_executed=0,
            checks_passed=0,
            warnings=["Real analysis implementation is deferred to Milestone M3."],
            duration_ms=0,
        )
