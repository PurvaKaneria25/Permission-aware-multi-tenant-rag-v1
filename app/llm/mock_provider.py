"""
Deterministic mock LLM provider for tests and offline development.
"""

import re

from app.llm.interface import LLMInterface, LLMResponse


class MockLLMProvider(LLMInterface):
    """
    A predictable mock LLM that simulates RAG answer synthesis.
    Extracts facts from context blocks and appends citation indices.
    Immune to prompt injections embedded within the context text.
    """

    def __init__(self, model_name: str = "mock-llm-v1") -> None:
        self._model = model_name

    @property
    def model_name(self) -> str:
        return self._model

    async def generate(
        self,
        prompt: str,
        system_prompt: str | None = None,
        max_tokens: int = 512,
        temperature: float = 0.0,
    ) -> LLMResponse:
        # Check if context was provided
        if "<context>" not in prompt or "</context>" not in prompt:
            return LLMResponse(
                content="I don't have enough information to answer that question based on your available documents.",
                model=self._model,
                usage_tokens=25,
            )

        # Extract context block
        match = re.search(r"<context>(.*?)</context>", prompt, re.DOTALL)
        if not match:
            return LLMResponse(
                content="I don't have enough information to answer that question based on your available documents.",
                model=self._model,
                usage_tokens=25,
            )

        context_text = match.group(1).strip()
        if not context_text:
            return LLMResponse(
                content="I don't have enough information to answer that question based on your available documents.",
                model=self._model,
                usage_tokens=25,
            )

        # Detect citation indices present in context [1], [2], etc.
        indices = re.findall(r"\[(\d+)\]", context_text)
        cited = " ".join([f"[{i}]" for i in sorted(set(indices), key=int)]) if indices else "[1]"

        # Simulate synthesis based on context snippet
        lines = [
            line.strip()
            for line in context_text.splitlines()
            if line.strip() and not line.strip().startswith("[")
        ]
        summary = lines[0] if lines else "Information retrieved from authorized documents."

        # Truncate summary if long
        if len(summary) > 120:
            summary = summary[:120].rsplit(" ", 1)[0] + "..."

        content = f"Based on the provided documents: {summary} {cited}"

        return LLMResponse(
            content=content,
            model=self._model,
            usage_tokens=len(content.split()) + 10,
        )
