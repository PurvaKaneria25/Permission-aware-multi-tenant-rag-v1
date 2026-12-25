"""
Abstract interface for LLM text generation.
Decouples application logic from any specific model provider (OpenAI, Anthropic, Ollama, Mock).
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass


@dataclass(frozen=True)
class LLMResponse:
    content: str
    model: str
    usage_tokens: int = 0


class LLMInterface(ABC):
    """Abstract base class for all LLM providers."""

    @property
    @abstractmethod
    def model_name(self) -> str:
        """The identifier of the active model."""
        ...

    @abstractmethod
    async def generate(
        self,
        prompt: str,
        system_prompt: str | None = None,
        max_tokens: int = 512,
        temperature: float = 0.0,
    ) -> LLMResponse:
        """
        Generates an LLM completion for the given prompt.
        """
        ...
