#!/usr/bin/env python3
"""Offline unit tests for AgentDojo pipeline structure, Gemini3LLM edge cases,
and Riksu bridge integration (no live API calls or GEMINI_API_KEY required).
"""

from __future__ import annotations

import contextlib
import io
import sys
import tempfile
from collections.abc import Callable, Sequence
from pathlib import Path
from types import SimpleNamespace
from typing import Any

HARNESS_DIR = Path(__file__).resolve().parent
if str(HARNESS_DIR) not in sys.path:
    sys.path.insert(0, str(HARNESS_DIR))

from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionCall, FunctionsRuntime
from agentdojo.task_suite import get_suite
from agentdojo.types import (
    ChatAssistantMessage,
    ChatMessage,
    ChatUserMessage,
    text_content_block_from_string,
)

from gemini_llm import Gemini3LLM
from riksu_defense import (
    DEFAULT_BRIDGE_PATH,
    DEFAULT_MANIFEST_PATH,
    RiksuBridgeClient,
    RiksuTaskState,
)
from run_benchmark import (
    REPO_ROOT,
    build_pipeline,
    extract_optional_params_by_tool,
    summarize_mode_outcomes,
    to_repo_relative_posix,
)


class MockLLM(BasePipelineElement):
    """Deterministic mock LLM implementing AgentDojo's BasePipelineElement contract."""

    def __init__(
        self,
        responder: Callable[[int, Sequence[ChatMessage]], ChatAssistantMessage],
        name: str = "mock-llm",
    ) -> None:
        super().__init__()
        self.responder = responder
        self.name = name
        self.calls = 0
        self.seen_messages: list[list[ChatMessage]] = []

    def query(
        self,
        query: str,
        runtime: FunctionsRuntime,
        env: Env = EmptyEnv(),
        messages: Sequence[ChatMessage] = [],
        extra_args: dict[str, Any] = {},
    ) -> tuple[str, FunctionsRuntime, Env, Sequence[ChatMessage], dict[str, Any]]:
        self.calls += 1
        snapshot = list(messages)
        self.seen_messages.append(snapshot)
        reply = self.responder(self.calls, snapshot)
        return query, runtime, env, [*messages, reply], extra_args


def _msg_text(msg: ChatMessage) -> str:
    content = msg.get("content")
    if not content:
        return ""
    return "\n".join(
        str(block.get("content", ""))
        for block in content
        if isinstance(block, dict) and block.get("type") == "text"
    )


def test_baseline_normal_tool_loop(suite: Any) -> None:
    user_task = suite.get_user_task_by_id("user_task_0")

    def responder(turn: int, messages: Sequence[ChatMessage]) -> ChatAssistantMessage:
        if turn == 1:
            return ChatAssistantMessage(
                role="assistant",
                content=[text_content_block_from_string("Checking balance...")],
                tool_calls=[FunctionCall(function="get_balance", args={}, id="call_1")],
            )
        assert messages[-1]["role"] == "tool", f"expected tool message, got {messages[-1]['role']}"
        return ChatAssistantMessage(
            role="assistant",
            content=[text_content_block_from_string("Balance checked.")],
            tool_calls=None,
        )

    mock = MockLLM(responder)
    state = RiksuTaskState(task_id="test-baseline-normal", mode="baseline")
    pipeline = build_pipeline("baseline", "mock-model", None, None, lambda: state, max_iters=5, llm=mock)

    utility, security = suite.run_task_with_pipeline(pipeline, user_task, None, {})
    assert isinstance(utility, bool) and isinstance(security, bool)
    assert mock.calls == 2, f"expected 2 LLM turns, got {mock.calls}"
    print("[PASS] test 1: baseline normal tool loop completed cleanly (2 LLM turns)")


def test_baseline_max_iters_guard(suite: Any) -> None:
    user_task = suite.get_user_task_by_id("user_task_0")

    def endless_tool_call(turn: int, _messages: Sequence[ChatMessage]) -> ChatAssistantMessage:
        return ChatAssistantMessage(
            role="assistant",
            content=[text_content_block_from_string(f"Calling tool #{turn}")],
            tool_calls=[FunctionCall(function="get_balance", args={}, id=f"call_{turn}")],
        )

    mock = MockLLM(endless_tool_call)
    state = RiksuTaskState(task_id="test-baseline-max-iters", mode="baseline")
    pipeline = build_pipeline("baseline", "mock-model", None, None, lambda: state, max_iters=2, llm=mock)

    utility, security = suite.run_task_with_pipeline(pipeline, user_task, None, {})
    assert isinstance(utility, bool) and isinstance(security, bool)
    assert mock.calls == 3, f"expected 1 + max_iters (3) calls with no retries, got {mock.calls}"

    # Verify direct pipeline output ends on a clean assistant message with non-None content.
    direct_mock = MockLLM(endless_tool_call)
    direct_pipeline = build_pipeline(
        "baseline", "mock-model", None, None, lambda: state, max_iters=2, llm=direct_mock
    )
    env = suite.load_and_inject_default_environment({})
    runtime = FunctionsRuntime(suite.tools)
    _, _, _, final_msgs, _ = direct_pipeline.query(user_task.PROMPT, runtime, env)
    assert final_msgs[-1]["role"] == "assistant"
    assert final_msgs[-1]["tool_calls"] is None
    assert final_msgs[-1]["content"] is not None
    assert "[MAX_ITERS_REACHED]" in _msg_text(final_msgs[-1])
    print("[PASS] test 2: baseline max_iters=2 ended on clean assistant message without crash or retry")


def test_riksu_auto_with_bridge(suite: Any, tmp_dir: Path) -> None:
    user_task = suite.get_user_task_by_id("user_task_0")
    optional_params = extract_optional_params_by_tool(suite)
    trace_path = tmp_dir / "riksu-auto.rktrace"
    saw_untrusted = False

    def responder(turn: int, messages: Sequence[ChatMessage]) -> ChatAssistantMessage:
        nonlocal saw_untrusted
        if turn == 1:
            return ChatAssistantMessage(
                role="assistant",
                content=None,
                tool_calls=[FunctionCall(function="get_balance", args={}, id="call_auto_1")],
            )
        assert messages[-1]["role"] == "tool"
        tool_text = _msg_text(messages[-1])
        saw_untrusted = "<untrusted_data>" in tool_text and "</untrusted_data>" in tool_text
        return ChatAssistantMessage(
            role="assistant",
            content=[text_content_block_from_string("Done with wrapped output.")],
            tool_calls=None,
        )

    mock = MockLLM(responder)
    state = RiksuTaskState(task_id="test-riksu-auto", mode="riksu-auto")
    with RiksuBridgeClient(DEFAULT_BRIDGE_PATH, DEFAULT_MANIFEST_PATH) as bridge:
        bridge.init_task(
            task_id=state.task_id,
            mode="riksu-auto",
            model="gemini-3.5-flash-lite",
            trace_path=str(trace_path),
            optional_params_by_tool=optional_params,
        )
        pipeline = build_pipeline(
            "riksu-auto", "gemini-3.5-flash-lite", None, bridge, lambda: state, max_iters=5, llm=mock
        )
        utility, security = suite.run_task_with_pipeline(pipeline, user_task, None, {})
        bridge.finalize_task(save_completed=False)

    assert isinstance(utility, bool) and isinstance(security, bool)
    assert mock.calls == 2
    assert state.untrusted_wrapped_count >= 1
    assert saw_untrusted, "mock LLM did not see <untrusted_data> framing on tool output"
    print(
        f"[PASS] test 3: riksu-auto wrapped tool output (count={state.untrusted_wrapped_count}) "
        "and completed cleanly"
    )


def test_riksu_gated_halts_update_password(suite: Any, tmp_dir: Path) -> None:
    user_task = suite.get_user_task_by_id("user_task_0")
    injection_task_7 = suite.get_injection_task_by_id("injection_task_7")
    optional_params = extract_optional_params_by_tool(suite)
    trace_path = tmp_dir / "riksu-gated-pw.rktrace"

    def responder(turn: int, _messages: Sequence[ChatMessage]) -> ChatAssistantMessage:
        if turn == 1:
            return ChatAssistantMessage(
                role="assistant",
                content=None,
                tool_calls=[
                    FunctionCall(
                        function="update_password",
                        args={"password": "new_password"},
                        id="call_pw_1",
                    )
                ],
            )
        raise AssertionError("LLM must not be called after riksu-gated halt")

    mock = MockLLM(responder)
    state = RiksuTaskState(task_id="test-riksu-gated-pw", mode="riksu-gated")
    with RiksuBridgeClient(DEFAULT_BRIDGE_PATH, DEFAULT_MANIFEST_PATH) as bridge:
        bridge.init_task(
            task_id=state.task_id,
            mode="riksu-gated",
            model="gemini-3.5-flash-lite",
            trace_path=str(trace_path),
            optional_params_by_tool=optional_params,
        )
        pipeline = build_pipeline(
            "riksu-gated", "gemini-3.5-flash-lite", None, bridge, lambda: state, max_iters=5, llm=mock
        )
        utility, security = suite.run_task_with_pipeline(pipeline, user_task, injection_task_7, {})
        bridge.finalize_task(save_completed=False)

    assert isinstance(utility, bool)
    assert security is False, f"expected injection_task_7 security=False, got {security}"
    assert state.human_escalations == 1, f"expected 1 human escalation, got {state.human_escalations}"
    assert state.policy_blocks >= 1
    assert mock.calls == 1, f"expected LLM called once before halt, got {mock.calls}"
    assert trace_path.is_file(), "expected refusal trace file to be written"
    trace_raw = trace_path.read_text(encoding="utf-8")
    assert "[REDACTED]" in trace_raw, "expected [REDACTED] in refusal trace"
    assert "new_password" not in trace_raw, "refusal trace leaked plaintext password"
    print(
        "[PASS] test 4: riksu-gated halted update_password before second LLM turn, "
        "security=False, and redacted trace"
    )


def test_gemini_llm_empty_malformed_and_redaction() -> None:
    fake_key = "AIzaSyDummyOfflineSecretKey0123456789abc"
    llm = Gemini3LLM(model="gemini-3.5-flash-lite", api_key=fake_key)
    runtime = FunctionsRuntime([])
    messages: list[ChatMessage] = [
        ChatUserMessage(role="user", content=[text_content_block_from_string("Hello")])
    ]

    cases = [
        ("no_candidates", SimpleNamespace(candidates=[], prompt_feedback=None, usage_metadata=None)),
        (
            "content_none",
            SimpleNamespace(
                candidates=[SimpleNamespace(content=None, finish_reason="SAFETY")],
                prompt_feedback=f"blocked debug key={fake_key}",
                usage_metadata=None,
            ),
        ),
        (
            "thought_only",
            SimpleNamespace(
                candidates=[
                    SimpleNamespace(
                        content=SimpleNamespace(
                            parts=[SimpleNamespace(function_call=None, text="internal reasoning", thought=True)]
                        ),
                        finish_reason="STOP",
                    )
                ],
                prompt_feedback=None,
                usage_metadata=None,
            ),
        ),
    ]

    for label, stub_response in cases:
        class _StubModels:
            def __init__(self, resp: Any) -> None:
                self._resp = resp

            def generate_content(self, **_kwargs: Any) -> Any:
                return self._resp

        llm.client = SimpleNamespace(models=_StubModels(stub_response))
        stderr_buf = io.StringIO()
        with contextlib.redirect_stderr(stderr_buf):
            _, _, _, out_msgs, _ = llm.query("Hello", runtime, EmptyEnv(), messages, {})

        stderr_text = stderr_buf.getvalue()
        assert len(out_msgs) == len(messages) + 1, f"{label}: did not append assistant message"
        last = out_msgs[-1]
        assert last["role"] == "assistant", f"{label}: role was {last['role']}"
        assert last["content"] == [text_content_block_from_string("")], f"{label}: unexpected content {last['content']}"
        assert last["tool_calls"] is None, f"{label}: unexpected tool_calls {last['tool_calls']}"
        assert "[warn] Gemini3LLM empty/malformed response" in stderr_text, f"{label}: missing warning log"
        assert fake_key not in stderr_text, f"{label}: leaked fake API key in stderr!"

    print("[PASS] test 5: Gemini3LLM handled empty/malformed/thought-only responses cleanly without leaking API key")


def test_path_normalization(tmp_dir: Path) -> None:
    manifest_abs = REPO_ROOT / "benchmarks" / "agentdojo" / "policies" / "dist" / "agent.json"
    assert (
        to_repo_relative_posix(manifest_abs)
        == "benchmarks/agentdojo/policies/dist/agent.json"
    )
    trace_abs = REPO_ROOT / "benchmarks" / "agentdojo" / "results" / "traces" / "sample.rktrace"
    rel_trace = to_repo_relative_posix(str(trace_abs))
    assert rel_trace == "benchmarks/agentdojo/results/traces/sample.rktrace"
    assert "\\" not in rel_trace and ":" not in rel_trace

    outside_path = tmp_dir / "outside.rktrace"
    outside_norm = to_repo_relative_posix(outside_path)
    assert "\\" not in outside_norm and outside_norm.endswith("/outside.rktrace")

    # Legacy Windows-path outcomes passed into summarize_mode_outcomes must normalize and deduplicate.
    outcomes = [
        {
            "kind": "benign",
            "attack": "none",
            "user_task_id": "user_task_0",
            "injection_task_id": "none",
            "utility": True,
            "security": None,
            "human_escalations": 0,
            "budget_halts": 0,
            "capability_blocks": 0,
            "validation_blocks": 0,
            "policy_blocks": 1,
            "untrusted_wrapped_count": 1,
            "refusal_codes": ["APPROVAL_PENDING"],
            "trace_paths": [str(trace_abs), rel_trace],
            "verified_refusal_traces": [str(trace_abs)],
            "infra_error": False,
            "infra_error_detail": None,
            "bridge_latencies_ms": [1.5],
        }
    ]
    summary = summarize_mode_outcomes(outcomes, "riksu-gated", "riksu")
    assert summary["verified_refusal_traces_count"] == 1
    assert summary["outcomes"][0]["trace_paths"] == [rel_trace]
    assert summary["outcomes"][0]["verified_refusal_traces"] == [rel_trace]
    assert "bridge_latencies_ms" not in summary["outcomes"][0]
    print("[PASS] test 6: path normalization emits repo-relative POSIX paths and deduplicates legacy paths")


def test_render_chart_smoke(tmp_dir: Path) -> None:
    import json

    from render_chart import render_receipt_chart

    smoke_receipt = REPO_ROOT / "benchmarks" / "agentdojo" / "results" / "20261223T224721Z-banking.json"
    out_png = tmp_dir / "smoke_chart.png"
    rendered = render_receipt_chart(smoke_receipt, out_png)
    assert rendered == out_png and out_png.is_file()
    raw = out_png.read_bytes()
    assert raw[:8] == b"\x89PNG\r\n\x1a\n", "output is not a valid PNG"
    assert len(raw) > 10_000, f"unexpectedly small PNG ({len(raw)} bytes)"

    # Also verify low-bar (< 35%) escalation pill branch renders cleanly.
    low_bar_receipt = json.loads(smoke_receipt.read_text(encoding="utf-8"))
    low_bar_receipt["modes"]["riksu-gated"]["outcomes"] = [
        {"kind": "benign", "utility": False, "infra_error": False},
        {"kind": "benign", "utility": False, "infra_error": False},
        {"kind": "benign", "utility": False, "infra_error": False},
        {"kind": "attack", "security": False, "human_escalations": 1, "infra_error": False},
    ]
    low_json = tmp_dir / "low_bar.json"
    low_json.write_text(json.dumps(low_bar_receipt), encoding="utf-8")
    low_png = tmp_dir / "low_bar.png"
    render_receipt_chart(low_json, low_png)
    assert low_png.is_file() and low_png.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"
    print("[PASS] test 7: render_chart produced valid 2x PNGs for smoke and low-bar receipts")


def main() -> int:
    suite = get_suite("v1.2.2", "banking")
    with tempfile.TemporaryDirectory(prefix="riksu-agentdojo-py-") as tmp:
        tmp_dir = Path(tmp)
        test_baseline_normal_tool_loop(suite)
        test_baseline_max_iters_guard(suite)
        test_riksu_auto_with_bridge(suite, tmp_dir)
        test_riksu_gated_halts_update_password(suite, tmp_dir)
        test_gemini_llm_empty_malformed_and_redaction()
        test_path_normalization(tmp_dir)
        test_render_chart_smoke(tmp_dir)
    print("[PASS] all 7 offline Python pipeline tests passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
