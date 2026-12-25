"""
OpenAI LLM provider implementation.
"""

from app.config import settings
from app.llm.interface import LLMInterface, LLMResponse


class OpenAILLMProvider(LLMInterface):
    """
    OpenAI Chat Completion provider using AsyncOpenAI.
    """

    def __init__(self, model_name: str | None = None) -> None:
        self._model = model_name or settings.LLM_MODEL
        if not settings.OPENAI_API_KEY:
            raise ValueError(
                "OPENAI_API_KEY is not set. Set EMBEDDING_PROVIDER=mock and LLM_PROVIDER=mock for offline use."
            )

        try:
            from openai import AsyncOpenAI

            self._client = AsyncOpenAI(api_key=settings.OPENAI_API_KEY)
        except ImportError as e:
            raise ImportError(
                "The 'openai' package is required for OpenAILLMProvider. Install it or set LLM_PROVIDER=mock."
            ) from e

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
        messages = []
        if system_prompt:
            messages.append({"role": "system", "content": system_prompt})
        messages.append({"role": "user", "content": prompt})

        response = await self._client.chat.completions.create(
            model=self._model,
            messages=messages,
            max_tokens=max_tokens,
            temperature=temperature,
        )

        choice = response.choices[0]
        content = choice.message.content or ""
        tokens = response.usage.total_tokens if response.usage else 0

        return LLMResponse(
            content=content,
            model=self._model,
            usage_tokens=tokens,
        )
