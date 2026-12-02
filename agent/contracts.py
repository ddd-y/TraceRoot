import json
import math
import os
import tempfile
from pathlib import Path
from typing import Any


class InputError(ValueError):
    """The input artifact does not follow the agent contract."""


def validate_document(value: Any, schema: str, id_field: str) -> None:
    if not isinstance(value, dict) or value.get("schema_version") != schema:
        raise InputError(f"输入必须是 schema_version 为 {schema} 的 JSON 对象")
    identifier = value.get(id_field)
    if not isinstance(identifier, str) or not identifier.strip():
        raise InputError(f"{id_field} 必须是非空字符串")


def _reject_constant(value: str) -> None:
    raise ValueError(f"非法 JSON 数值 {value}")


def _unique_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("JSON 对象包含重复字段")
        result[key] = value
    return result


def _finite_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("JSON 数值超出范围")
    return number


def decode_json(text: str) -> Any:
    value = json.loads(
        text, parse_constant=_reject_constant, object_pairs_hook=_unique_fields, parse_float=_finite_float
    )
    # Reject escaped lone surrogates, which cannot be written as UTF-8.
    json.dumps(value, ensure_ascii=False).encode("utf-8")
    return value


def read_json(path: Path) -> Any:
    try:
        return decode_json(path.read_text(encoding="utf-8"))
    except (ValueError, RecursionError) as error:
        raise InputError(f"{path} 不是有效的 UTF-8 JSON") from error


def write_text(path: Path, text: str) -> None:
    temp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=path.parent, prefix=f".{path.name}.", delete=False
        ) as output:
            temp_path = Path(output.name)
            output.write(text)
        os.replace(temp_path, path)
    finally:
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)


def write_json(path: Path, value: dict[str, Any]) -> None:
    write_text(path, json.dumps(value, ensure_ascii=False, allow_nan=False, indent=2) + "\n")
