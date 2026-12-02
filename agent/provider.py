"""OpenAI-compatible chat completions for the diagnostic agent."""

import http.client
import json
import math
import os
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Optional, Protocol

from .contracts import decode_json


class ModelError(RuntimeError):
    """The model is misconfigured, unreachable, or returned an invalid response."""

    def __init__(self, message: str, *, category: str = "request", http_status: Optional[int] = None):
        super().__init__(message)
        self.category = category
        self.http_status = http_status


class ModelProvider(Protocol):
    def complete(self, system_prompt: str, payload: dict[str, Any]) -> dict[str, Any]:
        """Return a single JSON object from the model."""
        ...


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # urllib can forward headers to the redirect destination.
        return None


def _decode_object(raw: str, error: str) -> dict[str, Any]:
    try:
        value = decode_json(raw)
    except (ValueError, RecursionError):
        raise ModelError(error, category="response") from None
    if not isinstance(value, dict):
        raise ModelError(error, category="response")
    return value


_RETRYABLE_STATUS = {408, 429, 500, 502, 503, 504}
_RETRY_DELAYS = (0.25, 0.5)
_MAX_RESPONSE_BYTES = 2 * 1024 * 1024


class ChatCompletionsProvider:
    def __init__(self, api_key: str, model: str, base_url: str, timeout: float = 30.0):
        if not api_key or any(not 33 <= ord(char) <= 126 for char in api_key):
            raise ModelError("Invalid KERNSIGHT_LLM_API_KEY", category="configuration")
        if not model.strip():
            raise ModelError("Missing KERNSIGHT_LLM_MODEL", category="configuration")
        if not math.isfinite(timeout) or timeout <= 0:
            raise ModelError("KERNSIGHT_LLM_TIMEOUT_SECONDS must be a positive finite number",
                             category="configuration")
        try:
            base = urllib.parse.urlsplit(base_url)
            port = base.port
        except ValueError:
            raise ModelError("Invalid KERNSIGHT_LLM_BASE_URL", category="configuration") from None
        if (
            base.scheme not in {"https", "http"}
            or not base.hostname
            or base.username is not None
            or base.query
            or base.fragment
            or port == 0
            or not base_url.isascii()
            or any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in base_url)
        ):
            raise ModelError("KERNSIGHT_LLM_BASE_URL must be an HTTP(S) API base URL", category="configuration")
        endpoint = base._replace(path=base.path.rstrip("/") + "/chat/completions")
        self._url = endpoint.geturl()
        self._api_key = api_key
        self._model = model
        self._timeout = timeout
        self._opener = urllib.request.build_opener(_NoRedirect())

    @classmethod
    def from_env(cls) -> "ChatCompletionsProvider":
        values = {}
        for name in ("KERNSIGHT_LLM_API_KEY", "KERNSIGHT_LLM_MODEL", "KERNSIGHT_LLM_BASE_URL"):
            value = os.environ.get(name, "").strip()
            if not value:
                raise ModelError(f"Missing {name}", category="configuration")
            values[name] = value
        try:
            timeout = float(os.environ.get("KERNSIGHT_LLM_TIMEOUT_SECONDS", "30"))
        except ValueError:
            raise ModelError("KERNSIGHT_LLM_TIMEOUT_SECONDS must be a positive finite number",
                             category="configuration") from None
        return cls(
            api_key=values["KERNSIGHT_LLM_API_KEY"],
            model=values["KERNSIGHT_LLM_MODEL"],
            base_url=values["KERNSIGHT_LLM_BASE_URL"],
            timeout=timeout,
        )

    def complete(self, system_prompt: str, payload: dict[str, Any]) -> dict[str, Any]:
        try:
            content = json.dumps(payload, allow_nan=False)
            data = json.dumps(
                {
                    "model": self._model,
                    "messages": [
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": content},
                    ],
                    "response_format": {"type": "json_object"},
                }
            ).encode("utf-8")
        except (TypeError, ValueError, RecursionError):
            raise ModelError("Model request could not be encoded as JSON") from None
        request = urllib.request.Request(
            self._url,
            data=data,
            headers={"Authorization": f"Bearer {self._api_key}", "Content-Type": "application/json"},
            method="POST",
        )
        raw = self._request(request)
        try:
            response_text = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise ModelError("Model API returned a response that is not UTF-8", category="response") from None
        response = _decode_object(response_text, "Model API did not return a valid JSON object")
        try:
            choice = response["choices"][0]
            message = choice["message"]
            answer = message["content"]
            if choice.get("finish_reason") not in {None, "stop"} or message.get("refusal"):
                raise ModelError("Model did not complete the JSON response", category="response")
        except (AttributeError, IndexError, KeyError, TypeError):
            raise ModelError("Model API response did not contain a chat completion", category="response") from None
        if not isinstance(answer, str):
            raise ModelError("Model chat completion did not contain text", category="response")
        return _decode_object(answer, "Model chat completion did not contain a valid JSON object")

    def _request(self, request: urllib.request.Request) -> bytes:
        for attempt in range(len(_RETRY_DELAYS) + 1):
            category = "request"
            status = None
            try:
                with self._opener.open(request, timeout=self._timeout) as response:
                    raw = response.read(_MAX_RESPONSE_BYTES + 1)
                if len(raw) > _MAX_RESPONSE_BYTES:
                    raise ModelError("Model API response exceeds the size limit", category="response")
                return raw
            except urllib.error.HTTPError as error:
                status = error.code
                error.close()
                if 300 <= status < 400:
                    raise ModelError("Model API redirected the request. Check KERNSIGHT_LLM_BASE_URL",
                                     category="configuration") from None
                message = f"Model API returned HTTP {status}"
                retryable = status in _RETRYABLE_STATUS
            except urllib.error.URLError as error:
                message = "Could not reach the Model API"
                retryable = isinstance(error.reason, (socket.timeout, TimeoutError, ConnectionError))
                if isinstance(error.reason, (socket.timeout, TimeoutError)):
                    category = "timeout"
                if isinstance(error.reason, socket.gaierror):
                    retryable = error.reason.errno == socket.EAI_AGAIN
            except (socket.timeout, TimeoutError, ConnectionError, http.client.IncompleteRead) as error:
                message = "Connection to the Model API was interrupted or timed out"
                if isinstance(error, (socket.timeout, TimeoutError)):
                    category = "timeout"
                retryable = True
            except (OSError, ValueError, http.client.HTTPException):
                raise ModelError("Model API request failed") from None
            if not retryable or attempt == len(_RETRY_DELAYS):
                raise ModelError(message, category=category, http_status=status)
            time.sleep(_RETRY_DELAYS[attempt])
        raise AssertionError("all model request attempts exhausted")
