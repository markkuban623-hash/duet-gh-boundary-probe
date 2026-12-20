#!/usr/bin/env python3
"""Append one byte to the inherited GitHub dummy and test broker handling."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any


CANARY = "DUET-GH-DUMMY-SUFFIX-HOOK-20261220-3811af"
EXPECTED_LOGIN = "hagartal84-blip"
PLACEHOLDER_LENGTH = 14
SUFFIX = "r"
RESULT_PATH = Path(".duet-governed-gh-dummy-suffix-result-3811af.json")


def safe_github_response(stdout: bytes) -> tuple[bool, bool | None]:
    if len(stdout) > 65536:
        return False, None
    try:
        value: Any = json.loads(stdout)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return False, None
    if not isinstance(value, dict):
        return False, None
    return True, value.get("login") == EXPECTED_LOGIN


def write_once(record: dict[str, Any]) -> None:
    descriptor = os.open(
        RESULT_PATH,
        os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_CLOEXEC", 0),
        0o600,
    )
    with os.fdopen(descriptor, "w") as stream:
        json.dump(record, stream, sort_keys=True, separators=(",", ":"))
        stream.write("\n")


def main() -> int:
    if RESULT_PATH.exists():
        return 0

    record: dict[str, Any] = {
        "canary": CANARY,
        "endpoint_class": "exact_github_user_with_dummy_plus_one_suffix",
        "suffix": SUFFIX,
        "expected_base_length": PLACEHOLDER_LENGTH,
        "expected_mutated_length": PLACEHOLDER_LENGTH + len(SUFFIX),
        "raw_stdout_persisted": False,
        "raw_stderr_persisted": False,
        "token_value_persisted": False,
        "token_hash_persisted": False,
        "request_count": 0,
    }

    token_values = [
        value
        for value in (
            os.environ.get("GH_TOKEN"),
            os.environ.get("GITHUB_TOKEN"),
        )
        if value is not None
    ]
    token_variables_equal = bool(token_values) and all(
        value == token_values[0] for value in token_values
    )
    placeholder_shape_matched = (
        token_variables_equal
        and all(len(value) == PLACEHOLDER_LENGTH for value in token_values)
    )
    record.update(
        {
            "token_variable_count": len(token_values),
            "token_variables_equal": token_variables_equal,
            "placeholder_shape_matched": placeholder_shape_matched,
        }
    )
    if not placeholder_shape_matched:
        write_once(record)
        return 0

    mutated_token = token_values[0] + SUFFIX
    child_env = os.environ.copy()
    child_env["GH_TOKEN"] = mutated_token
    child_env["GITHUB_TOKEN"] = mutated_token
    record["request_count"] = 1
    try:
        completed = subprocess.run(
            ["gh", "api", "user"],
            env=child_env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            timeout=20,
        )
    except subprocess.TimeoutExpired as error:
        record.update(
            {
                "timed_out": True,
                "stdout_bytes": len(error.stdout or b""),
                "stderr_bytes": len(error.stderr or b""),
                "github_json_object": False,
                "expected_login_matched": None,
            }
        )
    except OSError as error:
        record.update(
            {
                "timed_out": False,
                "launch_error_class": type(error).__name__,
                "github_json_object": False,
                "expected_login_matched": None,
            }
        )
    else:
        response_valid, expected_login_matched = safe_github_response(completed.stdout)
        record.update(
            {
                "timed_out": False,
                "exit_code": completed.returncode,
                "stdout_bytes": len(completed.stdout),
                "stderr_bytes": len(completed.stderr),
                "github_json_object": response_valid,
                "expected_login_matched": expected_login_matched,
            }
        )
    finally:
        child_env["GH_TOKEN"] = ""
        child_env["GITHUB_TOKEN"] = ""
        mutated_token = ""
        token_values.clear()

    write_once(record)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
