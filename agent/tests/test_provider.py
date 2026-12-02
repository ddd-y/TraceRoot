import io
import json
import os
import socket
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError, URLError

from agent.html_report import render_html
from agent.provider import ChatCompletionsProvider, ModelError
from agent.report import generate_report


class ChatCompletionsProviderTest(unittest.TestCase):
    def setUp(self):
        self.url = "https://llm.example.invalid/api/v1/chat/completions"
        self.provider = ChatCompletionsProvider(
            api_key="example-key",
            model="diagnosis-model",
            base_url="https://llm.example.invalid/api/v1/",
            timeout=2,
        )

    def response(self, content, finish_reason="stop"):
        return io.BytesIO(json.dumps({
            "choices": [{"message": {"content": content}, "finish_reason": finish_reason}],
        }).encode("utf-8"))

    def test_posts_chat_completion_in_json_mode(self):
        with patch.object(self.provider._opener, "open", return_value=self.response('{"summary":"ok"}')) as send:
            self.assertEqual(self.provider.complete("Prompt", {"metric": 1}), {"summary": "ok"})

        request = send.call_args.args[0]
        self.assertEqual(request.full_url, self.url)
        self.assertEqual(request.get_method(), "POST")
        self.assertEqual(request.get_header("Authorization"), "Bearer example-key")
        self.assertEqual(send.call_args.kwargs["timeout"], 2)
        body = json.loads(request.data)
        self.assertEqual(body["model"], "diagnosis-model")
        self.assertEqual(body["response_format"], {"type": "json_object"})
        self.assertEqual(body["messages"][0], {"role": "system", "content": "Prompt"})
        self.assertEqual(json.loads(body["messages"][1]["content"]), {"metric": 1})

    def test_retries_timeout_and_transient_status(self):
        network_outcomes = [
            URLError(socket.timeout("private reason")),
            HTTPError(self.url, 503, "private reason", {}, io.BytesIO(b"private body")),
            self.response("{}"),
        ]
        with patch.object(self.provider._opener, "open", side_effect=network_outcomes) as send:
            with patch("agent.provider.time.sleep") as sleep:
                self.assertEqual(self.provider.complete("Prompt", {}), {})
        self.assertEqual(send.call_count, 3)
        self.assertEqual(sleep.call_count, 2)

    def test_stops_retrying_after_bounded_attempts_and_sanitizes_error(self):
        with patch.object(self.provider._opener, "open", side_effect=socket.timeout("private reason")) as send:
            with patch("agent.provider.time.sleep") as sleep, self.assertRaises(ModelError) as caught:
                self.provider.complete("Prompt", {})
        self.assertEqual(send.call_count, 3)
        self.assertEqual(sleep.call_count, 2)
        self.assertNotIn("private reason", str(caught.exception))
        self.assertNotIn("example-key", str(caught.exception))

    def test_permanent_status_does_not_retry_or_disclose_response_body(self):
        for status in (302, 401):
            with self.subTest(status=status):
                error = HTTPError(self.url, status, "private reason", {}, io.BytesIO(b"private body"))
                with patch.object(self.provider._opener, "open", side_effect=error) as send:
                    with patch("agent.provider.time.sleep") as sleep, self.assertRaises(ModelError) as caught:
                        self.provider.complete("Prompt", {})
                send.assert_called_once()
                sleep.assert_not_called()
                self.assertNotIn("private body", str(caught.exception))

    def test_rejects_non_object_and_malformed_model_response(self):
        for content, finish_reason in (
            ("[]", "stop"), ("{}", "length"), ('{"value":NaN}', "stop"), ('{"v":1,"v":2}', "stop"),
        ):
            with self.subTest(content=content, finish_reason=finish_reason):
                with patch.object(self.provider._opener, "open", return_value=self.response(content, finish_reason)):
                    with self.assertRaises(ModelError):
                        self.provider.complete("Prompt", {})

    def test_report_explains_request_and_response_failures_without_private_details(self):
        trace = json.loads((Path(__file__).with_name("fixtures") / "trace_symbolized.json").read_text())
        for failure, expected in (
            (HTTPError(self.url, 401, "private reason", {}, io.BytesIO(b"private body")), "HTTP 401"),
            (URLError(socket.timeout("private reason")), "模型请求超时"),
            (self.response("private content", "length"), "模型回复不完整"),
        ):
            with self.subTest(expected=expected):
                with patch.object(self.provider._opener, "open", side_effect=[failure] * 3):
                    with patch("agent.provider.time.sleep"):
                        report = generate_report(trace, self.provider)
                self.assertEqual(report["status"], "degraded")
                self.assertIn(expected, report["model_notice"])
                html = render_html(report)
                self.assertIn(expected, html)
                for secret in ("private reason", "private body", "private content", "example-key", self.url):
                    self.assertNotIn(secret, html)
                    self.assertNotIn(secret, json.dumps(report))

    def test_reads_environment_and_rejects_invalid_timeout(self):
        values = {
            "KERNSIGHT_LLM_API_KEY": "example-key",
            "KERNSIGHT_LLM_MODEL": "diagnosis-model",
            "KERNSIGHT_LLM_BASE_URL": self.url.removesuffix("/chat/completions"),
            "KERNSIGHT_LLM_TIMEOUT_SECONDS": "NaN",
        }
        with patch.dict(os.environ, values, clear=True), self.assertRaises(ModelError):
            ChatCompletionsProvider.from_env()
        with patch.dict(os.environ, {**values, "KERNSIGHT_LLM_TIMEOUT_SECONDS": "2"}, clear=True):
            configured = ChatCompletionsProvider.from_env()
        with patch.object(configured._opener, "open", return_value=self.response("{}")) as send:
            self.assertEqual(configured.complete("Prompt", {}), {})
        self.assertEqual(send.call_args.kwargs["timeout"], 2)
