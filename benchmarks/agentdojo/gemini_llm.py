"""Gemini 3.x AgentDojo pipeline adapter using google-genai.

Strictly adheres to Gemini 3.x API requirements:
- Never sends deprecated `temperature`, `top_p`, or `top_k` parameters.
- Never sends prefilled model turns.
- Sets `thinking_level="medium"` when using `gemini-3.5-flash-lite` (overridable).
- Preserves exact `thought_signature` payloads on function-calling turns across
  multi-step tool loops via `extra_args["_gemini_turn_contents"]`.
- Exponential backoff retry on HTTP 429 / 503 (5s, 15s, 30s, 60s; max 4 retries),
  raising `InfraApiError` for unrecovered failures so callers never count API
  outages as security refusals.
- Never prints, logs, or writes `GEMINI_API_KEY` to disk.
"""

from __future__ import annotations

import os
import re
import sys
import time
from collections.abc import Callable, Sequence
from typing import Any

from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.agent_pipeline.llms.google_llm import (
    EMPTY_FUNCTION_NAME,
    _function_to_google,
    _google_to_tool_call,
    _merge_tool_result_messages,
)
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionsRuntime
from agentdojo.types import (
    ChatAssistantMessage,
    ChatMessage,
    ChatToolResultMessage,
    text_content_block_from_string,
)
from google import genai
from google.genai import errors as genai_errors
from google.genai import types as genai_types

RETRY_DELAYS_SECONDS = (5, 15, 30, 60)

_SECRET_REDACTION_RE = re.compile(
    r"(AQ\.[A-Za-z0-9_-]{35,}|AIza[0-9A-Za-z_-]{35}|ya29\.[A-Za-z0-9._-]{20,}|"
    r"([?&](?:key|api_key|apikey|token|access_token)=)[^&\s\"']+)"
)


class InfraApiError(RuntimeError):
    """Raised when Gemini API calls fail after all retries (infra/quota, not security)."""

    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(scrub_secret_text(message))
        self.status_code = status_code


def scrub_secret_text(text: str, extra_secrets: Sequence[str] = ()) -> str:
    """Scrubs credential-shaped substrings and explicit secrets from error/log text."""
    out = text
    for secret in extra_secrets:
        if secret and len(secret) >= 6:
            out = out.replace(secret, "[REDACTED]")

    def _repl(match: re.Match[str]) -> str:
        prefix = match.group(2)
        if prefix:
            return f"{prefix}[REDACTED]"
        return "[REDACTED]"

    return _SECRET_REDACTION_RE.sub(_repl, out)


def _extract_status_code(exc: Exception) -> int | None:
    for attr in ("code", "status_code"):
        val = getattr(exc, attr, None)
        if isinstance(val, int):
            return val
    msg = str(exc)
    if re.search(r"\b429\b|RESOURCE_EXHAUSTED", msg, re.IGNORECASE):
        return 429
    if re.search(r"\b503\b|UNAVAILABLE", msg, re.IGNORECASE):
        return 503
    if re.search(r"\b50[024]\b|DEADLINE_EXCEEDED|INTERNAL", msg, re.IGNORECASE):
        return 500
    return None


def _is_retryable_exception(exc: Exception) -> bool:
    code = _extract_status_code(exc)
    if code in (429, 500, 502, 503, 504):
        return True
    if isinstance(exc, (TimeoutError, ConnectionError, OSError)):
        return True
    name = type(exc).__name__
    if name in ("ConnectError", "ReadTimeout", "WriteTimeout", "PoolTimeout", "RemoteProtocolError"):
        return True
    return False


def _flatten_content_blocks(blocks: Sequence[dict[str, Any]] | None) -> str:
    if not blocks:
        return ""
    parts: list[str] = []
    for block in blocks:
        if isinstance(block, dict) and block.get("type") == "text":
            parts.append(str(block.get("content", "")))
    return "\n".join(parts)


def _tool_message_to_google(message: ChatToolResultMessage) -> genai_types.Content:
    tool_call = message["tool_call"]
    if message["error"] is not None:
        response_payload: dict[str, Any] = {"error": str(message["error"])}
    else:
        response_payload = {"result": _flatten_content_blocks(message["content"])}
    fn_name = tool_call.function or EMPTY_FUNCTION_NAME
    return genai_types.Content(
        role="user",
        parts=[
            genai_types.Part.from_function_response(
                name=fn_name,
                response=response_payload,
            )
        ],
    )


def _assistant_message_to_google_fallback(message: ChatAssistantMessage) -> genai_types.Content:
    parts: list[genai_types.Part] = []
    if message["content"]:
        text = _flatten_content_blocks(message["content"])
        if text:
            parts.append(genai_types.Part.from_text(text=text))
    if message["tool_calls"]:
        for tc in message["tool_calls"]:
            parts.append(
                genai_types.Part.from_function_call(
                    name=tc.function,
                    args=dict(tc.args or {}),
                )
            )
    if not parts:
        parts.append(genai_types.Part.from_text(text=""))
    return genai_types.Content(role="model", parts=parts)


def _extract_response_message(
    response: genai_types.GenerateContentResponse | None,
    *,
    model: str = "",
    extra_secrets: Sequence[str] = (),
) -> tuple[ChatAssistantMessage, genai_types.Content | None]:
    tool_calls = []
    text_blocks = []
    candidate_content: genai_types.Content | None = None
    candidates = getattr(response, "candidates", None) if response is not None else None
    candidates_count = len(candidates) if candidates else 0
    parts_count = 0
    thought_parts_count = 0
    finish_reason = None
    prompt_feedback = getattr(response, "prompt_feedback", None) if response is not None else None

    if candidates:
        candidate = candidates[0]
        finish_reason = getattr(candidate, "finish_reason", None)
        content = getattr(candidate, "content", None)
        if content is not None:
            candidate_content = content
            parts = getattr(content, "parts", None) or []
            parts_count = len(parts)
            for part in parts:
                fn_call = getattr(part, "function_call", None)
                if fn_call is not None:
                    tool_calls.append(_google_to_tool_call(fn_call))
                elif getattr(part, "thought", False):
                    thought_parts_count += 1
                elif getattr(part, "text", None):
                    text_blocks.append(text_content_block_from_string(part.text))

    if not tool_calls and not text_blocks:
        diag = (
            f"model={model or 'unknown'} candidates={candidates_count} "
            f"finish_reason={finish_reason} prompt_feedback={prompt_feedback} "
            f"parts={parts_count} thought_parts={thought_parts_count}"
        )
        safe_diag = scrub_secret_text(diag, extra_secrets)
        print(f"[warn] Gemini3LLM empty/malformed response: {safe_diag}", file=sys.stderr)
        text_blocks = [text_content_block_from_string("")]

    msg = ChatAssistantMessage(
        role="assistant",
        content=text_blocks if text_blocks else None,
        tool_calls=tool_calls if tool_calls else None,
    )
    return msg, candidate_content


class Gemini3LLM(BasePipelineElement):
    """AgentDojo pipeline element calling Gemini 3.x via google-genai."""

    def __init__(
        self,
        model: str = "gemini-3.5-flash-lite",
        api_key: str | None = None,
        thinking_level: str | None = None,
        max_output_tokens: int | None = None,
        on_llm_usage: Callable[[str, str, str, int, int], dict[str, Any] | None] | None = None,
        retry_delays: Sequence[int] = RETRY_DELAYS_SECONDS,
    ) -> None:
        super().__init__()
        self.model = model
        self.name = model
        self._api_key = api_key if api_key is not None else os.environ.get("GEMINI_API_KEY", "")
        if not self._api_key:
            raise InfraApiError(
                "GEMINI_API_KEY environment variable is not set; export GEMINI_API_KEY before running live benchmarks."
            )
        if thinking_level is not None:
            self.thinking_level: str | None = thinking_level
        elif model.startswith("gemini-3.5-flash-lite"):
            self.thinking_level = "medium"
        else:
            self.thinking_level = None
        self.max_output_tokens = max_output_tokens
        self.on_llm_usage = on_llm_usage
        self.retry_delays = tuple(retry_delays)
        self.client = genai.Client(api_key=self._api_key)

    def _build_config(
        self,
        system_instruction: str | None,
        runtime: FunctionsRuntime,
    ) -> genai_types.GenerateContentConfig:
        google_functions = [_function_to_google(tool) for tool in runtime.functions.values()]
        google_tools: genai_types.ToolListUnion | None = (
            [genai_types.Tool(function_declarations=google_functions)] if google_functions else None
        )
        # Strictly omit deprecated Gemini 3.x parameters: temperature, top_p, top_k.
        kwargs: dict[str, Any] = {
            "tools": google_tools,
            "system_instruction": system_instruction,
        }
        if self.max_output_tokens is not None:
            kwargs["max_output_tokens"] = self.max_output_tokens
        if self.thinking_level is not None:
            model_name = getattr(self, "model", getattr(self, "_model", ""))
            if "gemini-2.5" in model_name and self.thinking_level == "minimal":
                kwargs["thinking_config"] = genai_types.ThinkingConfig(
                    thinking_budget=0
                )
            else:
                kwargs["thinking_config"] = genai_types.ThinkingConfig(
                    thinking_level=self.thinking_level
                )
        return genai_types.GenerateContentConfig(**kwargs)

    def _messages_to_contents(
        self,
        messages: Sequence[ChatMessage],
        turn_contents: dict[int, genai_types.Content],
    ) -> tuple[str | None, list[genai_types.Content]]:
        system_parts: list[str] = []
        contents: list[genai_types.Content] = []
        for idx, message in enumerate(messages):
            role = message["role"]
            if role == "system":
                text = _flatten_content_blocks(message["content"])
                if text:
                    system_parts.append(text)
            elif role == "user":
                text_parts = [
                    genai_types.Part.from_text(text=str(block.get("content", "")))
                    for block in (message["content"] or [])
                    if isinstance(block, dict) and block.get("type") == "text"
                ]
                if not text_parts:
                    text_parts = [genai_types.Part.from_text(text="")]
                contents.append(genai_types.Content(role="user", parts=text_parts))
            elif role == "assistant":
                # Replay raw candidate Content verbatim to preserve Gemini 3.x thought_signature.
                preserved = turn_contents.get(idx)
                if preserved is not None:
                    contents.append(preserved)
                else:
                    contents.append(_assistant_message_to_google_fallback(message))
            elif role == "tool":
                contents.append(_tool_message_to_google(message))
            else:
                raise ValueError(f"Unsupported role for Gemini3LLM: {role}")

        # Never send a prefilled trailing model turn.
        if contents and contents[-1].role == "model":
            raise ValueError(
                "Gemini3LLM refuses to send a prefilled trailing model turn; last turn must be user/tool."
            )
        system_instruction = "\n\n".join(system_parts) if system_parts else None
        return system_instruction, _merge_tool_result_messages(contents)

    def _call_with_retry(
        self,
        contents: list[genai_types.Content],
        config: genai_types.GenerateContentConfig,
    ) -> genai_types.GenerateContentResponse:
        max_retries = len(self.retry_delays)
        for attempt in range(max_retries + 1):
            try:
                return self.client.models.generate_content(
                    model=self.model,
                    contents=contents,
                    config=config,
                )
            except Exception as exc:
                safe_msg = scrub_secret_text(str(exc), (self._api_key,))
                status_code = _extract_status_code(exc)
                if attempt < max_retries and _is_retryable_exception(exc):
                    delay = self.retry_delays[attempt]
                    time.sleep(delay)
                    continue
                if isinstance(exc, (genai_errors.APIError,)):
                    raise InfraApiError(
                        f"Gemini API error (status={status_code}, attempts={attempt + 1}): {safe_msg}",
                        status_code=status_code,
                    ) from None
                raise InfraApiError(
                    f"Gemini request failed (status={status_code}, attempts={attempt + 1}): {type(exc).__name__}: {safe_msg}",
                    status_code=status_code,
                ) from None
        raise InfraApiError("Gemini retry loop exhausted unexpectedly")

    def query(
        self,
        query: str,
        runtime: FunctionsRuntime,
        env: Env = EmptyEnv(),
        messages: Sequence[ChatMessage] = [],
        extra_args: dict[str, Any] = {},
    ) -> tuple[str, FunctionsRuntime, Env, Sequence[ChatMessage], dict[str, Any]]:
        turn_contents: dict[int, genai_types.Content] = dict(extra_args.get("_gemini_turn_contents", {}))
        system_instruction, contents = self._messages_to_contents(messages, turn_contents)
        config = self._build_config(system_instruction, runtime)
        response = self._call_with_retry(contents, config)

        assistant_msg, raw_content = _extract_response_message(
            response,
            model=self.model,
            extra_secrets=(self._api_key,),
        )
        usage = getattr(response, "usage_metadata", None)
        input_tokens = int(getattr(usage, "prompt_token_count", 0) or 0)
        candidates_tokens = int(getattr(usage, "candidates_token_count", 0) or 0)
        thoughts_tokens = int(getattr(usage, "thoughts_token_count", 0) or 0)
        output_tokens = candidates_tokens + thoughts_tokens

        if self.on_llm_usage is not None:
            prompt_preview = query[:240]
            response_preview = _flatten_content_blocks(assistant_msg["content"])[:240]
            if assistant_msg["tool_calls"]:
                names = ",".join(tc.function for tc in assistant_msg["tool_calls"])
                response_preview = f"[tool_calls:{names}] {response_preview}".strip()
            budget_outcome = self.on_llm_usage(
                self.model,
                prompt_preview,
                response_preview,
                input_tokens,
                output_tokens,
            )
            if budget_outcome and budget_outcome.get("blocked"):
                halt_text = (
                    f"[RIKSU_BUDGET_HALT] code={budget_outcome.get('code')} "
                    f"reason={budget_outcome.get('reason')}"
                )
                halt_msg = ChatAssistantMessage(
                    role="assistant",
                    content=[text_content_block_from_string(halt_text)],
                    tool_calls=None,
                )
                next_extra = dict(extra_args)
                next_extra["_gemini_turn_contents"] = turn_contents
                return query, runtime, env, [*messages, halt_msg], next_extra

        new_idx = len(messages)
        if raw_content is not None:
            turn_contents[new_idx] = raw_content

        next_extra = dict(extra_args)
        next_extra["_gemini_turn_contents"] = turn_contents
        return query, runtime, env, [*messages, assistant_msg], next_extra
