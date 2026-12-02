"""Read and update the model configuration used by the local web interface."""

import os
import re
import shlex
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .contracts import InputError, write_text
from .provider import ChatCompletionsProvider, ModelError


FIELDS = {
    "api_key": "KERNSIGHT_LLM_API_KEY",
    "base_url": "KERNSIGHT_LLM_BASE_URL",
    "model": "KERNSIGHT_LLM_MODEL",
}
MODEL_ENV = (*FIELDS.values(), "KERNSIGHT_LLM_TIMEOUT_SECONDS")
_ASSIGNMENT = re.compile(r"^[ \t]*(?:export[ \t]+)?([A-Za-z_]\w*)[ \t]*=[ \t]*(.*)$")


def dotenv(path: Path) -> tuple[list[str], dict[str, str]]:
    try:
        lines = path.read_text(encoding="utf-8-sig").splitlines(keepends=True)
    except FileNotFoundError:
        lines = []
    settings = {name: os.environ.get(name, "") for name in MODEL_ENV}
    for index, line in enumerate(lines, 1):
        match = _ASSIGNMENT.match(line.rstrip("\r\n"))
        if not match or match[1] not in settings:
            continue
        try:
            values = shlex.split(match[2], comments=True)
        except ValueError:
            raise InputError(f".env 第 {index} 行的模型配置格式有误。") from None
        if len(values) > 1:
            raise InputError(f".env 第 {index} 行的模型配置值需要引号。")
        settings[match[1]] = values[0] if values else ""
    if not settings["KERNSIGHT_LLM_TIMEOUT_SECONDS"]:
        settings["KERNSIGHT_LLM_TIMEOUT_SECONDS"] = "30"
    return lines, settings


def public_config(settings: dict[str, str]) -> dict[str, Any]:
    return {
        "base_url": settings[FIELDS["base_url"]],
        "model": settings[FIELDS["model"]],
        "has_key": bool(settings[FIELDS["api_key"]].strip()),
    }


def _origin(url: str) -> tuple[str, str, int]:
    try:
        parsed = urlsplit(url)
        return parsed.scheme, parsed.hostname or "", parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError:
        return "", "", 0


def model_config(settings: dict[str, str], form: dict[str, Any]) -> dict[str, str]:
    inputs = {}
    for field, label in (("api_key", "API Key"), ("base_url", "API 地址"), ("model", "模型")):
        value = form.get(field, "")
        if not isinstance(value, str) or any(ord(character) < 32 for character in value):
            raise InputError(f"{label}格式有误。")
        inputs[field] = value.strip()
    if not inputs["base_url"] or not inputs["model"]:
        raise InputError("请填写 API 地址和模型名称。")
    previous_key = settings[FIELDS["api_key"]].strip()
    try:
        ChatCompletionsProvider(inputs["api_key"] or previous_key or "validation",
                                inputs["model"], inputs["base_url"])
    except ModelError as error:
        raise InputError(f"请检查 API 地址和 API Key。{error}") from None
    if not inputs["api_key"] and previous_key and _origin(inputs["base_url"]) != _origin(settings[FIELDS["base_url"]]):
        raise InputError("请为新的 API 服务填写对应的 API Key。")
    return {
        **settings,
        FIELDS["base_url"]: inputs["base_url"],
        FIELDS["model"]: inputs["model"],
        FIELDS["api_key"]: inputs["api_key"] or previous_key,
    }


def save_config(path: Path, form: dict[str, Any]) -> dict[str, Any]:
    lines, settings = dotenv(path)
    settings = model_config(settings, form)
    updates = [FIELDS["base_url"], FIELDS["model"]]
    if form.get("api_key", "").strip():
        updates.append(FIELDS["api_key"])
    remaining = []
    for line in lines:
        match = _ASSIGNMENT.match(line.rstrip("\r\n"))
        if not match or match[1] not in updates:
            remaining.append(line)
    if remaining and not remaining[-1].endswith("\n"):
        remaining.append("\n")
    remaining.extend(f"{name}={shlex.quote(settings[name])}\n" for name in updates)
    write_text(path, "".join(remaining))
    return public_config(settings)


def test_model(settings: dict[str, str], form: dict[str, Any]) -> None:
    prepared = model_config(settings, form)
    api_key = prepared[FIELDS["api_key"]]
    if not api_key:
        raise InputError("请先填写 API Key。")
    provider = ChatCompletionsProvider(api_key, prepared[FIELDS["model"]], prepared[FIELDS["base_url"]], timeout=5)
    provider.complete('Return a JSON object with a single field "ok" set to true.', {"test": True})
