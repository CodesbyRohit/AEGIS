"""Registry holding the 4 canonical AEGIS analysis agents."""

from __future__ import annotations

from ..findings.models import AgentName
from .base import BaseAgent, UnimplementedM2Agent


class AgentRegistry:
    """Ordered registry of AEGIS agents."""

    def __init__(self, agents: list[BaseAgent] | None = None) -> None:
        self._agents: dict[AgentName, BaseAgent] = {}
        for agent in agents or []:
            self.register(agent)

    def register(self, agent: BaseAgent) -> None:
        self._agents[agent.name] = agent

    def get(self, name: AgentName) -> BaseAgent:
        return self._agents[name]

    def list_all(self) -> list[BaseAgent]:
        return list(self._agents.values())


def build_default_m2_registry() -> AgentRegistry:
    """Return the M2 contract-only registry (all 4 agents declared, none fabricated)."""
    return AgentRegistry(
        [
            UnimplementedM2Agent(
                AgentName.SECURITY,
                "Security Agent",
                "Static security scanning, secrets detection, and verified OWASP/MITRE mapping (planned for M3).",
            ),
            UnimplementedM2Agent(
                AgentName.FUNCTIONAL_QA,
                "Functional QA Agent",
                "API/form contract checks, validation hygiene, and safe behavioral verification (planned for M3+).",
            ),
            UnimplementedM2Agent(
                AgentName.CODE_QUALITY,
                "Code Quality Agent",
                "Maintainability, complexity, duplication, and type-safety analysis (planned for M3).",
            ),
            UnimplementedM2Agent(
                AgentName.DEPENDENCY,
                "Dependency Agent",
                "Manifest inspection, known vulnerability advisories, and package verification (planned for M3).",
            ),
        ]
    )
