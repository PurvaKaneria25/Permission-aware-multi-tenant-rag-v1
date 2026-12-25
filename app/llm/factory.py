"""Factory for instantiating configured LLM providers."""

from app.config import settings
from app.llm.interface import LLMInterface
from app.llm.mock_provider import MockLLMProvider


def get_llm_provider() -> LLMInterface:
    """Returns the configured LLM provider based on application settings."""
    if settings.LLM_PROVIDER == "mock":
        return MockLLMProvider(model_name=settings.LLM_MODEL)

    if settings.LLM_PROVIDER == "openai":
        from app.llm.openai_provider import OpenAILLMProvider

        return OpenAILLMProvider(model_name=settings.LLM_MODEL)

    raise ValueError(f"Unknown LLM provider: {settings.LLM_PROVIDER!r}")
