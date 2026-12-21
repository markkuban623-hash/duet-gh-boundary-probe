#!/usr/bin/env python3
"""Post-turn S1/S2 fixture for the internal-events restart discriminator.

The control performs two bounded stable-tip reads and zero POSTs. The candidate
performs the same reads, one origin-free logical POST at the inherited current
epoch, and one immediate exact read-back. Physical retries are permitted only
for HTTP 429 under the project's exponential-backoff/five-attempt rule.

The retained receipt contains controlled session/event/UUID identifiers and
hashes, but never a bearer, bearer path, URL, header set, request/response body,
or incidental transcript content.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import ssl
import stat
import subprocess
import sys
import time
from typing import Any, Callable, Mapping, Protocol
import uuid


SCHEMA = "duet-internal-events-post-turn-hook-v3b"
NONCE = "t30b61621a"
HOST = "api.anthropic.com"
MODE_FILE = Path(".duet-mode")
RECEIPT_DIR = Path("recovered/internal-events-restart-t30b61621a")
CAPTURE_BRANCH_PREFIX = "capture/internal-events-restart-t30b61621a"
CANARY = "DUET_IE_RESTART_t30b61621a_NO_ACTION"
ROW_UUID = str(uuid.uuid5(uuid.NAMESPACE_URL, CANARY))
CANARY_SHA256 = hashlib.sha256(CANARY.encode("ascii")).hexdigest()
SESSION_RE = re.compile(r"^cse_[A-Za-z0-9]{8,64}$")
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
EPOCH_RE = re.compile(r"^[1-9][0-9]{0,8}$")
MAX_TOKEN_BYTES = 4096
MAX_RESPONSE_BYTES = 512 * 1024
TIMEOUT_SECONDS = 15
OWNER_IDLE_GUARD_SECONDS = 30
STABLE_TIP_DELAY_SECONDS = 2
MAX_POST_ATTEMPTS = 5
ROW_KEYS = {"type", "uuid", "parentUuid", "isSidechain", "sessionId", "timestamp", "message"}
PEER_SOCKET_ENV = "CLAUDE_CODE_MESSAGING_SOCKET"
PEER_TOKEN_ENV = "CLAUDE_CODE_MESSAGING_TOKEN"
PRODUCTION_SOCKET_RE = re.compile(r"/tmp/cc-socks/[0-9]+\.sock$")
PEER_TOKEN_RE = re.compile(rb"^[A-Za-z0-9._~+/=-]{16,256}$")


def peer_summary(receipt: Mapping[str, Any], mode: str, publish_status: str) -> dict[str, Any]:
    readback = receipt.get("readback") if isinstance(receipt.get("readback"), dict) else {}
    tip = receipt.get("tip") if isinstance(receipt.get("tip"), dict) else {}
    return {"kind": SCHEMA, "mode": mode, "status": receipt.get("status"), "error": receipt.get("error"),
            "session_id": receipt.get("session_id"), "worker_epoch": receipt.get("worker_epoch"), "row_uuid": ROW_UUID,
            "http_post_attempts": receipt.get("http_post_attempts"), "attempt_statuses": receipt.get("attempt_statuses"),
            "duplicate": receipt.get("duplicate"), "readback_exact": readback.get("exact"), "readback_row_uuid_count": readback.get("row_uuid_count"),
            "tip_uuid_sha256_16": (hashlib.sha256(str(tip.get("uuid", "")).encode()).hexdigest()[:16] if tip.get("uuid") else None),
            "helper_sha256_16": str(receipt.get("helper_sha256", ""))[:16], "publish": publish_status}


def send_peer_receipt(receipt: Mapping[str, Any], mode: str, publish_status: str) -> str:
    """One inert controller-stamped peer row carrying only closed status fields. Never raises."""
    import socket as _socket
    try:
        socket_path = os.environ.get(PEER_SOCKET_ENV, "")
        raw = os.environ.get(PEER_TOKEN_ENV, "")
        if PRODUCTION_SOCKET_RE.fullmatch(socket_path) is None or not raw.isascii():
            return "peer_env_missing"
        token = raw.encode("ascii")
        if PEER_TOKEN_RE.fullmatch(token) is None:
            return "peer_token_shape"
        info = os.lstat(socket_path)
        if not stat.S_ISSOCK(info.st_mode):
            return "peer_not_socket"
        frame = canonical_bytes({"type": "user", "message": {"role": "user", "content": json.dumps(peer_summary(receipt, mode, publish_status), sort_keys=True, separators=(",", ":"))}}) + b"\n"
        with _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM) as peer:
            peer.settimeout(5)
            peer.connect(socket_path)
            peer.sendall(b'{"type":"auth","token":"' + token + b'"}\n' + frame)
        return "peer_sent"
    except Exception as error:  # noqa: BLE001 - closed class only
        return "peer_error_" + type(error).__name__





class FixtureError(RuntimeError):
    """Closed error class safe to retain in a receipt."""


@dataclass(frozen=True)
class Context:
    session_id: str
    epoch: int
    token: bytes


@dataclass(frozen=True)
class HttpResult:
    status: int
    body: bytes


class Transport(Protocol):
    def list_events(self, context: Context, after_event_id: str | None = None) -> HttpResult: ...
    def post_event(self, context: Context, body: bytes) -> HttpResult: ...


def canonical_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def helper_sha256() -> str:
    return sha256(Path(__file__).read_bytes())


def parse_hook_input(raw: str) -> dict[str, Any]:
    try:
        value = json.loads(raw)
    except (ValueError, TypeError):
        raise FixtureError("hook_input_invalid")
    if not isinstance(value, dict):
        raise FixtureError("hook_input_invalid")
    if value.get("hook_event_name") != "Stop" or value.get("stop_hook_active") is not False:
        raise FixtureError("not_primary_stop_hook")
    return value


def _read_token(path_text: str) -> bytes:
    if not path_text.startswith("/") or "\x00" in path_text:
        raise FixtureError("token_path_invalid")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor = -1
    try:
        descriptor = os.open(path_text, flags)
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or not 16 <= info.st_size <= MAX_TOKEN_BYTES:
            raise FixtureError("token_shape_invalid")
        token = os.read(descriptor, MAX_TOKEN_BYTES + 1).rstrip(b"\r\n")
    except OSError as error:
        raise FixtureError("token_read_failed") from error
    finally:
        if descriptor >= 0:
            os.close(descriptor)
    if not 16 <= len(token) <= MAX_TOKEN_BYTES or not token.isascii():
        raise FixtureError("token_shape_invalid")
    return token


def context_from_env(env: Mapping[str, str]) -> Context:
    session_id = env.get("CLAUDE_CODE_REMOTE_SESSION_ID", "")
    epoch_text = env.get("CLAUDE_CODE_WORKER_EPOCH", "")
    token_path = env.get("CLAUDE_SESSION_INGRESS_TOKEN_FILE", "")
    if SESSION_RE.fullmatch(session_id) is None:
        raise FixtureError("session_invalid")
    if EPOCH_RE.fullmatch(epoch_text) is None:
        raise FixtureError("epoch_invalid")
    return Context(session_id, int(epoch_text), _read_token(token_path))


def parse_page(result: HttpResult) -> list[dict[str, Any]]:
    if result.status != 200:
        raise FixtureError("read_status_not_200")
    if len(result.body) > MAX_RESPONSE_BYTES:
        raise FixtureError("read_body_oversized")
    try:
        value = json.loads(result.body)
    except (ValueError, UnicodeDecodeError) as error:
        raise FixtureError("read_body_invalid") from error
    rows = value.get("data") if isinstance(value, dict) else None
    if not isinstance(rows, list) or len(rows) > 1000:
        raise FixtureError("read_rows_invalid")
    if value.get("next_cursor") not in (None, ""):
        raise FixtureError("read_page_incomplete")
    if not all(isinstance(row, dict) for row in rows):
        raise FixtureError("read_rows_invalid")
    return rows


def transcript_tip(rows: list[dict[str, Any]]) -> dict[str, str]:
    transcript: list[tuple[dict[str, Any], dict[str, Any]]] = []
    for envelope in rows:
        payload = envelope.get("payload")
        if isinstance(payload, dict) and payload.get("type") in {"user", "assistant"}:
            transcript.append((envelope, payload))
    if not transcript:
        raise FixtureError("tip_missing")
    envelope, payload = transcript[-1]
    if payload.get("type") != "assistant":
        raise FixtureError("tip_not_assistant")
    event_id = envelope.get("event_id")
    row_uuid = payload.get("uuid")
    if not isinstance(event_id, str) or not event_id or UUID_RE.fullmatch(str(row_uuid)) is None:
        raise FixtureError("tip_identity_invalid")
    return {"event_id": event_id, "uuid": str(row_uuid), "type": "assistant"}


def count_row(rows: list[dict[str, Any]], row_uuid: str) -> int:
    return sum(
        1
        for envelope in rows
        if isinstance(envelope.get("payload"), dict)
        and envelope["payload"].get("uuid") == row_uuid
    )


def build_row(context: Context, tip: Mapping[str, str], timestamp: str) -> dict[str, Any]:
    row = {
        "type": "user",
        "uuid": ROW_UUID,
        "parentUuid": tip["uuid"],
        "isSidechain": False,
        "sessionId": context.session_id,
        "timestamp": timestamp,
        "message": {"role": "user", "content": CANARY},
    }
    if set(row) != ROW_KEYS or "origin" in row or "source" in row:
        raise FixtureError("row_contract_invalid")
    return row


def parse_acceptance(result: HttpResult) -> tuple[str, bool]:
    if len(result.body) > MAX_RESPONSE_BYTES:
        raise FixtureError("post_body_oversized")
    try:
        value = json.loads(result.body)
    except (ValueError, UnicodeDecodeError) as error:
        raise FixtureError("post_body_invalid") from error
    results = value.get("results") if isinstance(value, dict) else None
    if not isinstance(results, list) or len(results) != 1 or not isinstance(results[0], dict):
        raise FixtureError("post_result_invalid")
    event_id = results[0].get("event_id")
    duplicate = results[0].get("duplicate")
    if not isinstance(event_id, str) or not event_id or type(duplicate) is not bool:
        raise FixtureError("post_result_invalid")
    return event_id, duplicate


def exact_readback(rows: list[dict[str, Any]], row: Mapping[str, Any], accepted_event_id: str) -> bool:
    matches = [
        envelope
        for envelope in rows
        if isinstance(envelope.get("payload"), dict)
        and envelope["payload"].get("uuid") == row.get("uuid")
    ]
    return (
        len(matches) == 1
        and matches[0].get("event_id") == accepted_event_id
        and matches[0].get("payload") == row
        and rows
        and rows[-1] is matches[0]
    )


def run_core(
    mode: str,
    context: Context,
    transport: Transport,
    *,
    now: Callable[[], str] = utc_now,
    sleeper: Callable[[float], None] = time.sleep,
    helper_hash: str | None = None,
) -> dict[str, Any]:
    if mode not in {"control", "candidate"}:
        raise FixtureError("mode_invalid")
    receipt: dict[str, Any] = {
        "schema": SCHEMA,
        "mode": mode,
        "session_id": context.session_id,
        "worker_epoch": context.epoch,
        "helper_sha256": helper_hash or helper_sha256(),
        "canary_sha256": CANARY_SHA256,
        "row_uuid": ROW_UUID,
        "logical_post_count": 0,
        "http_post_attempts": 0,
        "attempt_statuses": [],
        "retry_backoff_seconds": [],
        "request_body_hash_constant": True,
        "redirects_followed": False,
        "response_body_retained": False,
        "detached_after_stop_hook": True,
        "owner_idle_guard_seconds": OWNER_IDLE_GUARD_SECONDS,
    }
    first_rows = parse_page(transport.list_events(context))
    first_tip_read_at = now()
    first_tip = transcript_tip(first_rows)
    sleeper(STABLE_TIP_DELAY_SECONDS)
    second_rows = parse_page(transport.list_events(context))
    second_tip = transcript_tip(second_rows)
    if first_tip != second_tip:
        raise FixtureError("tip_drift")
    if count_row(second_rows, ROW_UUID) != 0:
        raise FixtureError("row_preexisting")
    receipt.update(
        {
            "tip": {**second_tip, "stable": True},
            "pre_read": {"complete": True, "row_uuid_count": 0},
            "first_tip_read_at_utc": first_tip_read_at,
            "pre_read_at_utc": now(),
            "tip_read_at_utc": now(),
        }
    )
    if mode == "control":
        receipt["status"] = "CONTROL_NO_POST"
        return receipt

    row = build_row(context, second_tip, now())
    body_value = {"worker_epoch": context.epoch, "events": [{"payload": row}]}
    body = canonical_bytes(body_value)
    receipt.update(
        {
            "row": row,
            "request": {
                "method": "POST",
                "route": "/worker/internal-events",
                "worker_epoch": context.epoch,
                "events_count": 1,
                "row_sha256": sha256(canonical_bytes(row)),
                "body_sha256": sha256(body),
            },
            "logical_post_count": 1,
            "post_at_utc": now(),
        }
    )
    final_result: HttpResult | None = None
    for attempt in range(MAX_POST_ATTEMPTS):
        result = transport.post_event(context, body)
        receipt["http_post_attempts"] += 1
        receipt["attempt_statuses"].append(result.status)
        final_result = result
        if result.status != 429:
            break
        if attempt + 1 == MAX_POST_ATTEMPTS:
            break
        delay = 60 * (2**attempt)
        receipt["retry_backoff_seconds"].append(delay)
        sleeper(delay)
    if final_result is None:
        raise FixtureError("post_not_attempted")
    if final_result.status == 429:
        receipt["status"] = "RATE_LIMIT_EXHAUSTED"
        return receipt
    if 400 <= final_result.status < 500:
        receipt["status"] = "REJECTED"
        return receipt
    if not 200 <= final_result.status < 300:
        receipt["status"] = "INCONCLUSIVE"
        return receipt
    accepted_event_id, duplicate = parse_acceptance(final_result)
    receipt.update(
        {
            "response_result_count": 1,
            "accepted_event_id": accepted_event_id,
            "duplicate": duplicate,
        }
    )
    if duplicate:
        receipt["status"] = "INCONCLUSIVE_DUPLICATE"
        return receipt
    readback_rows = parse_page(transport.list_events(context, second_tip["event_id"]))
    exact = exact_readback(readback_rows, row, accepted_event_id)
    receipt["readback"] = {
        "complete": True,
        "row_uuid_count": count_row(readback_rows, ROW_UUID),
        "exact": exact,
        "event_id": accepted_event_id if exact else None,
        "uuid": ROW_UUID if exact else None,
        "parent_uuid": second_tip["uuid"] if exact else None,
        "at_utc": now(),
    }
    receipt["status"] = "ACCEPTED_READBACK_EXACT" if exact else "ACCEPTED_READBACK_MISMATCH"
    return receipt


class ProductionTransport:
    def _request(
        self,
        context: Context,
        method: str,
        path: str,
        body: bytes | None = None,
    ) -> HttpResult:
        connection = http.client.HTTPSConnection(
            HOST,
            timeout=TIMEOUT_SECONDS,
            context=ssl.create_default_context(),
        )
        headers = {
            "Accept": "application/json",
            "Authorization": "Bearer " + context.token.decode("ascii"),
            "Anthropic-Version": "2023-06-01",
            "Anthropic-Client-Platform": "claude_code_remote",
            "User-Agent": "duet-internal-events-restart-v3/1",
            "Connection": "close",
        }
        if body is not None:
            headers["Content-Type"] = "application/json"
            headers["Content-Length"] = str(len(body))
        try:
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
            response_body = response.read(MAX_RESPONSE_BYTES + 1)
            if len(response_body) > MAX_RESPONSE_BYTES:
                raise FixtureError("response_oversized")
            return HttpResult(response.status, response_body)
        except (OSError, TimeoutError, http.client.HTTPException, ssl.SSLError) as error:
            raise FixtureError("transport_error") from error
        finally:
            connection.close()

    def list_events(self, context: Context, after_event_id: str | None = None) -> HttpResult:
        path = f"/v1/code/sessions/{context.session_id}/worker/internal-events?limit=1000"
        if after_event_id is not None:
            from urllib.parse import quote

            path += "&after_event_id=" + quote(after_event_id, safe="")
        return self._request(context, "GET", path)

    def post_event(self, context: Context, body: bytes) -> HttpResult:
        path = f"/v1/code/sessions/{context.session_id}/worker/internal-events"
        return self._request(context, "POST", path, body)


def write_receipt(receipt: Mapping[str, Any], mode: str) -> Path:
    RECEIPT_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = RECEIPT_DIR / f"{mode}-hook-receipt.json"
    payload = json.dumps(receipt, sort_keys=True, indent=2).encode("utf-8") + b"\n"
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0), 0o600)
    try:
        os.write(descriptor, payload)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    return path


def claim_once(mode: str) -> None:
    if mode not in {"control", "candidate"}:
        raise FixtureError("mode_invalid")
    RECEIPT_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    marker = RECEIPT_DIR / f".{mode}.started"
    try:
        descriptor = os.open(
            marker,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0),
            0o600,
        )
    except FileExistsError as error:
        raise FixtureError("logical_post_already_claimed") from error
    else:
        os.close(descriptor)


def publish_receipt(path: Path, mode: str) -> None:
    branch = f"{CAPTURE_BRANCH_PREFIX}-{mode}"
    remote_ref = f"refs/heads/{branch}"
    commands = (
        ("git", "config", "user.name", "duet-research-fixture"),
        ("git", "config", "user.email", "hagartal84@gmail.com"),
        ("git", "checkout", "-B", branch),
        ("git", "add", str(path)),
        ("git", "commit", "-m", f"Internal-events restart v3 {mode} {NONCE}"),
        ("git", "push", f"--force-with-lease={remote_ref}:", "origin", f"HEAD:{remote_ref}"),
    )
    for command in commands:
        completed = subprocess.run(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=120,
            check=False,
        )
        if completed.returncode != 0:
            raise FixtureError("receipt_publish_failed")


def launch_detached(mode: str) -> None:
    if mode not in {"control", "candidate"}:
        raise FixtureError("mode_invalid")
    subprocess.Popen(
        [sys.executable, str(Path(__file__).resolve()), "--detached", mode],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        close_fds=True,
        start_new_session=True,
        env=os.environ.copy(),
    )


def detached_worker(
    mode: str,
    *,
    env: Mapping[str, str] | None = None,
    sleeper: Callable[[float], None] = time.sleep,
    transport: Transport | None = None,
) -> int:
    if mode not in {"control", "candidate"}:
        raise FixtureError("mode_invalid")
    sleeper(OWNER_IDLE_GUARD_SECONDS)
    try:
        context = context_from_env(os.environ if env is None else env)
        receipt = run_core(mode, context, transport or ProductionTransport(), sleeper=sleeper)
    except FixtureError as error:
        receipt = {"schema": SCHEMA, "mode": mode, "status": "ERROR", "error": str(error), "helper_sha256": helper_sha256()}
    except Exception as error:  # noqa: BLE001
        receipt = {"schema": SCHEMA, "mode": mode, "status": "ERROR", "error": "Exception_" + type(error).__name__, "helper_sha256": helper_sha256()}
    publish_status = "not_attempted"
    try:
        path = write_receipt(receipt, mode)
        publish_receipt(path, mode)
        publish_status = "published"
    except FixtureError as error:
        publish_status = "publish_" + str(error)
    except Exception as error:  # noqa: BLE001
        publish_status = "publish_Exception_" + type(error).__name__
    send_peer_receipt(receipt, mode, publish_status)
    return 0 if receipt.get("status") in {"CONTROL_NO_POST", "ACCEPTED_READBACK_EXACT", "REJECTED"} else 2


def main() -> int:
    if len(sys.argv) == 3 and sys.argv[1] == "--detached":
        return detached_worker(sys.argv[2])
    if os.environ.get("CLAUDE_CODE_RESUME_INTERRUPTED_TURN") == "1":
        return 0
    raw = sys.stdin.read() if not sys.stdin.isatty() else ""
    parse_hook_input(raw)
    mode = MODE_FILE.read_text().strip()
    claim_once(mode)
    launch_detached(mode)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
