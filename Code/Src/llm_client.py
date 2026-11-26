#!/usr/bin/env python3
"""Small cached OpenAI-compatible JSON client for the BehaviorMigrator pipeline."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import random
import re
import sys
import threading
import time
import uuid
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path


class LLMCacheMiss(LookupError):
    """Raised when a cache-only LLM lookup has no valid saved response."""


class LLMStreamAnomaly(ValueError):
    """Raised when an SSE stream completes without usable visible content."""


_LLM_DIAGNOSTIC_LOCK = threading.Lock()
_SAFE_DIAGNOSTIC_HEADERS = {
    "server", "via", "cf-ray", "cf-cache-status", "date", "retry-after",
    "request-id", "x-request-id", "x-openai-request-id",
    "x-envoy-upstream-service-time", "server-timing",
}


def http_error_detail(error, api_key=""):
    """Extract a short provider error without exposing credentials."""
    try:
        raw = error.read(4096).decode("utf-8", errors="replace").strip()
    except Exception:
        raw = ""
    finally:
        try:
            error.close()
        except Exception:
            pass
    detail = raw
    if raw:
        try:
            payload = json.loads(raw)
            candidate = payload.get("error", payload) if isinstance(payload, dict) else payload
            if isinstance(candidate, dict):
                safe = {key: candidate.get(key) for key in ("message", "type", "code") if candidate.get(key) is not None}
                detail = json.dumps(safe or {"message": str(candidate)}, ensure_ascii=False, separators=(",", ":"))
            else:
                detail = str(candidate)
        except json.JSONDecodeError:
            detail = raw
    detail = re.sub(r"(?i)bearer\s+[A-Za-z0-9._~+/=-]+", "Bearer <redacted>", detail)
    if api_key:
        detail = detail.replace(api_key, "<redacted>")
    detail = re.sub(r"\s+", " ", detail).strip()
    return detail[:1000] or "provider returned no error body"


def load_env_file(path: Path):
    """Load simple dotenv assignments without printing or returning secrets."""
    if not path.is_file():
        return
    for raw in path.read_text(errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key) or key in os.environ:
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {'"', "'"}:
            value = value[1:-1]
        os.environ[key] = value


MODEL_PROFILES = {
    'deepseek-v4-flash': ('DEEPSEEK', 'max'),
    'qwen3.6-plus': ('QWEN', 'xhigh'),
    'gpt-5.4': ('GPT', 'xhigh'),
}


def restrict_experiment_credentials(path):
    """Load optional configuration without overriding the process environment."""
    if path and path.is_file():
        load_env_file(path)


def selected_model_config(path, selection):
    """Read model credentials exclusively from the specified dotenv file."""
    prefix, effort = MODEL_PROFILES[selection]
    values = dict(os.environ)
    for raw in (path.read_text().splitlines() if path and path.is_file() else []):
        line = raw.strip()
        if not line or line.startswith('#') or '=' not in line:
            continue
        key, value = line.split('=', 1)
        values.setdefault(key.strip(), value.strip().strip('"\''))
    names = [f'BEHAVIOR_{prefix}_API_KEY', f'BEHAVIOR_{prefix}_BASE_URL', f'BEHAVIOR_{prefix}_API_MODEL']
    missing = [name for name in names if not values.get(name)]
    if missing:
        raise ValueError('missing model configuration: ' + ', '.join(missing))
    mode = values.get(f'BEHAVIOR_{prefix}_API_MODE', 'chat_completions')
    if mode not in ('chat_completions', 'responses'):
        raise ValueError(f'BEHAVIOR_{prefix}_API_MODE must be chat_completions or responses')
    return LLMConfig(base_url=values[names[1]].rstrip('/'), api_key=values[names[0]], model=selection, api_model=values[names[2]],
                     api_mode=mode, reasoning_effort=effort)


def extract_json(text):
    text = str(text or "").strip()
    text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text, flags=re.I | re.S).strip()
    try:
        value = json.loads(text)
    except json.JSONDecodeError:
        decoder = json.JSONDecoder()
        starts = [index for index, char in enumerate(text) if char in "{["]
        for start in starts:
            try:
                value, _ = decoder.raw_decode(text[start:])
                break
            except json.JSONDecodeError:
                continue
        else:
            raise ValueError("model response does not contain valid JSON")
    if not isinstance(value, dict):
        raise ValueError("model response must be one JSON object")
    return value


@dataclass(frozen=True)
class LLMConfig:
    base_url: str
    api_key: str
    model: str
    api_mode: str = "chat_completions"
    reasoning_effort: str = "medium"
    json_mode: str = "response_format"
    timeout_seconds: float = 180.0
    max_retries: int = 4
    use_proxy: bool = False
    api_model: str | None = None
    stream: bool = False
    api_json_mode: str | None = None
    abort_on_504: bool = False
    abort_on_stream_anomaly: bool = False

    @classmethod
    def from_environment(cls, env_file: Path | None = None):
        if os.getenv('BEHAVIOR_EXPERIMENT_MODEL'):
            return selected_model_config(env_file, os.environ['BEHAVIOR_EXPERIMENT_MODEL'])
        if env_file:
            load_env_file(env_file)
        api_key = os.getenv("BEHAVIOR_LLM_API_KEY") or os.getenv("OPENAI_API_KEY") or os.getenv("OPENAI_KEY")
        base_url = os.getenv("BEHAVIOR_LLM_BASE_URL") or os.getenv("OPENAI_BASE_URL")
        model = os.getenv("BEHAVIOR_LLM_MODEL")
        api_model = os.getenv("BEHAVIOR_LLM_API_MODEL") or model
        raw_api_mode = os.getenv("BEHAVIOR_LLM_API_MODE") or "chat_completions"
        api_mode = {
            "response": "responses",
            "responses": "responses",
            "chat": "chat_completions",
            "chat_completion": "chat_completions",
            "chat_completions": "chat_completions",
        }.get(raw_api_mode.strip().lower(), raw_api_mode.strip().lower())
        json_mode = os.getenv("BEHAVIOR_LLM_JSON_MODE") or "response_format"
        api_json_mode = os.getenv("BEHAVIOR_LLM_API_JSON_MODE") or json_mode
        if not api_key or not base_url or not model:
            raise ValueError("LLM mode requires BEHAVIOR_LLM_API_KEY, BEHAVIOR_LLM_BASE_URL and BEHAVIOR_LLM_MODEL")
        if api_mode not in {"chat_completions", "responses"}:
            raise ValueError(
                "BEHAVIOR_LLM_API_MODE must be chat_completions or responses "
                "(the aliases chat, chat_completion and response are also accepted)"
            )
        if json_mode not in {"response_format", "prompt"}:
            raise ValueError("BEHAVIOR_LLM_JSON_MODE must be response_format or prompt")
        if api_json_mode not in {"response_format", "prompt"}:
            raise ValueError("BEHAVIOR_LLM_API_JSON_MODE must be response_format or prompt")
        return cls(
            base_url=base_url.rstrip("/"),
            api_key=api_key,
            model=model,
            api_mode=api_mode,
            reasoning_effort=os.getenv("BEHAVIOR_LLM_REASONING_EFFORT") or "medium",
            json_mode=json_mode,
            timeout_seconds=float(os.getenv("BEHAVIOR_LLM_TIMEOUT_SECONDS", "180")),
            max_retries=int(os.getenv("BEHAVIOR_LLM_MAX_RETRIES", "4")),
            use_proxy=(os.getenv("BEHAVIOR_LLM_USE_PROXY", "0").strip().lower() in {"1", "true", "yes", "on"}),
            api_model=api_model,
            stream=(os.getenv("BEHAVIOR_LLM_STREAM", "0").strip().lower() in {"1", "true", "yes", "on"}),
            api_json_mode=api_json_mode,
            abort_on_504=(os.getenv("BEHAVIOR_LLM_ABORT_ON_504", "0").strip().lower() in {"1", "true", "yes", "on"}),
            abort_on_stream_anomaly=(
                os.getenv("BEHAVIOR_LLM_ABORT_ON_STREAM_ANOMALY", "0").strip().lower() in {"1", "true", "yes", "on"}
            ),
        )


class LLMClient:
    def __init__(self, config: LLMConfig, cache_dir: Path):
        self.config = config
        self.cache_dir = cache_dir
        self.opener = urllib.request.build_opener() if config.use_proxy else urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def _usage_record(self, stage, request_label, cache, usage):
        path = self.cache_dir / 'USAGE.jsonl'
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open('a') as stream:
            fcntl.flock(stream.fileno(), fcntl.LOCK_EX)
            stream.write(json.dumps({'stage': stage, 'task': request_label, 'cache': cache, 'usage': usage}) + '\n')
            fcntl.flock(stream.fileno(), fcntl.LOCK_UN)

    def _endpoint(self):
        suffix = "/responses" if self.config.api_mode == "responses" else "/chat/completions"
        if self.config.base_url.endswith(suffix):
            return self.config.base_url
        return self.config.base_url + suffix

    def _payload(self, system_prompt, user_prompt):
        api_model = self.config.api_model or self.config.model
        api_json_mode = self.config.api_json_mode or self.config.json_mode
        if self.config.api_mode == "responses":
            payload = {
                "model": api_model,
                "instructions": system_prompt,
                "input": user_prompt,
                "reasoning": {"effort": self.config.reasoning_effort},
                "store": False,
            }
            if api_json_mode == "response_format":
                payload["text"] = {"format": {"type": "json_object"}}
            if self.config.stream:
                payload["stream"] = True
            return payload
        payload = {
            "model": api_model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "temperature": 0,
            "seed": 20261126,
        }
        if os.getenv('BEHAVIOR_EXPERIMENT_MODEL'):
            payload['reasoning_effort'] = self.config.reasoning_effort
        if api_json_mode == "response_format":
            payload["response_format"] = {"type": "json_object"}
        if self.config.stream:
            payload["stream"] = True
        return payload

    def _stream_event_content(self, value):
        for _ in range(4):
            if not isinstance(value, dict):
                return ""
            if isinstance(value.get("data"), dict) and not any(key in value for key in ("choices", "delta", "type")):
                value = value["data"]
                continue
            break
        choices = value.get("choices", []) if isinstance(value, dict) else []
        if choices and isinstance(choices[0], dict):
            delta = choices[0].get("delta", {})
            content = delta.get("content") if isinstance(delta, dict) else None
            if isinstance(content, str):
                return content
            if isinstance(content, list):
                return "".join(
                    str(item.get("text") or item.get("content") or "")
                    for item in content if isinstance(item, dict)
                )
            if choices[0].get("text") is not None:
                return str(choices[0]["text"])
        if isinstance(value, dict) and value.get("type") in {"response.output_text.delta", "output_text.delta"}:
            return str(value.get("delta") or "")
        return ""

    def _stream_event_shape(self, value, depth=0):
        """Describe SSE field structure without retaining provider content."""
        if depth >= 5:
            return type(value).__name__
        if isinstance(value, dict):
            return {
                str(key): self._stream_event_shape(child, depth + 1)
                for key, child in list(value.items())[:30]
            }
        if isinstance(value, list):
            return [self._stream_event_shape(value[0], depth + 1)] if value else []
        return type(value).__name__

    def _read_stream_response(self, stream, attempt_started, time_to_headers):
        output = []
        response_bytes = 0
        event_count = 0
        first_event = None
        first_content = None
        done = False
        event_types = []
        event_shapes = []
        event_shape_keys = set()
        usage = None
        returned_model = None
        for raw_line in stream:
            response_bytes += len(raw_line)
            line = raw_line.decode("utf-8", errors="replace").strip()
            if not line or line.startswith(":") or line.startswith("event:") or not line.startswith("data:"):
                continue
            data = line[5:].strip()
            if first_event is None:
                first_event = time.monotonic() - attempt_started
            if data == "[DONE]":
                done = True
                break
            event_count += 1
            try:
                event = json.loads(data)
            except json.JSONDecodeError:
                if "invalid_json" not in event_types:
                    event_types.append("invalid_json")
                continue
            if isinstance(event, dict):
                usage = event.get("usage") or (event.get("response") or {}).get("usage") or usage
                returned_model = event.get("model") or (event.get("response") or {}).get("model") or returned_model
            event_type = event.get("type") if isinstance(event, dict) else None
            if event_type and event_type not in event_types and len(event_types) < 20:
                event_types.append(str(event_type))
            if event_type == "response.completed":
                done = True
            if len(event_shapes) < 10:
                shape = self._stream_event_shape(event)
                shape_key = json.dumps(shape, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
                if shape_key not in event_shape_keys:
                    event_shape_keys.add(shape_key)
                    event_shapes.append(shape)
            content = self._stream_event_content(event)
            if content:
                if first_content is None:
                    first_content = time.monotonic() - attempt_started
                output.append(content)
        return "".join(output), response_bytes, {
            "time_to_headers_seconds": round(time_to_headers, 3),
            "time_to_first_event_seconds": round(first_event, 3) if first_event is not None else None,
            "time_to_first_content_seconds": round(first_content, 3) if first_content is not None else None,
            "event_count": event_count,
            "done_received": done,
            "event_types": event_types,
            "event_shapes": event_shapes,
            "usage": usage,
            "returned_model": returned_model,
        }

    def _diagnostic_headers(self, headers):
        if not headers:
            return {}
        return {
            str(key).lower(): str(value)[:500]
            for key, value in headers.items()
            if str(key).lower() in _SAFE_DIAGNOSTIC_HEADERS
        }

    def _record_attempt(
        self, *, stage, request_label, attempt, request_bytes, elapsed_seconds,
        outcome, http_status=None, response_bytes=None, headers=None, error="", stream_metrics=None, returned_model=None,
    ):
        error_text = re.sub(r"\s+", " ", str(error or "")).strip()
        if self.config.api_key:
            error_text = error_text.replace(self.config.api_key, "<redacted>")
        record = {
            "timestamp_unix": round(time.time(), 3),
            "stage": stage,
            "task_id": request_label or None,
            "attempt": attempt,
            "max_attempts": self.config.max_retries + 1,
            "request_bytes": request_bytes,
            "elapsed_seconds": round(elapsed_seconds, 3),
            "outcome": outcome,
            "http_status": http_status,
            "response_bytes": response_bytes,
            "headers": self._diagnostic_headers(headers),
            "error": error_text[:2000] or None,
            "cache_model": self.config.model,
            "provider_model": self.config.api_model or self.config.model,
            "returned_model": returned_model or (stream_metrics or {}).get("returned_model"),
            "api_mode": self.config.api_mode,
            "stream": self.config.stream,
            "api_json_mode": self.config.api_json_mode or self.config.json_mode,
            "stream_metrics": stream_metrics,
        }
        path = self.cache_dir / "LLM_REQUEST_DIAGNOSTICS.jsonl"
        try:
            with _LLM_DIAGNOSTIC_LOCK:
                path.parent.mkdir(parents=True, exist_ok=True)
                with path.open("a") as stream:
                    stream.write(json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n")
        except OSError:
            pass
        header_text = ",".join(f"{key}={value}" for key, value in record["headers"].items()) or "-"
        status_text = str(http_status) if http_status is not None else "-"
        error_suffix = f" error={error_text[:500]}" if error_text else ""
        stream_suffix = ""
        if stream_metrics:
            stream_suffix = (
                f" first_event={stream_metrics.get('time_to_first_event_seconds')}s"
                f" first_content={stream_metrics.get('time_to_first_content_seconds')}s"
                f" events={stream_metrics.get('event_count')}"
                f" done={stream_metrics.get('done_received')}"
            )
        print(
            f"LLM request stage={stage} task={request_label or '-'} "
            f"attempt={attempt}/{record['max_attempts']} status={status_text} "
            f"outcome={outcome} elapsed={elapsed_seconds:.3f}s "
            f"request_bytes={request_bytes} response_bytes={response_bytes if response_bytes is not None else '-'} "
            f"headers={header_text}{stream_suffix}{error_suffix}",
            flush=True,
        )

    def _response_text(self, response):
        for _ in range(4):
            if not isinstance(response, dict):
                raise ValueError("LLM response must be a JSON object")
            if response.get("success") is False:
                raise ValueError("provider reported an unsuccessful LLM response")
            if isinstance(response.get("data"), dict) and not any(key in response for key in ("output_text", "output", "choices")):
                response = response["data"]
                continue
            break
        if response.get("status") in {"queued", "in_progress", "failed", "incomplete", "cancelled"}:
            raise ValueError(f"LLM response status is {response['status']!r}; no completed output available")
        if response.get("output_text"):
            return str(response["output_text"])
        parts = []
        for item in response.get("output", []):
            content_values = item.get("content", []) if isinstance(item, dict) else []
            if isinstance(content_values, str):
                parts.append(content_values)
                continue
            for content in content_values:
                if not isinstance(content, dict):
                    continue
                if content.get("type") not in {None, "output_text", "text"}:
                    continue
                text = content.get("text") or content.get("content")
                if isinstance(text, dict):
                    text = text.get("value") or text.get("text")
                if text:
                    parts.append(str(text))
        if parts:
            return "\n".join(parts)
        choices = response.get("choices", [])
        if choices and isinstance(choices[0], dict):
            message = choices[0].get("message")
            content = message.get("content") if isinstance(message, dict) else choices[0].get("text")
            if isinstance(content, list):
                return "\n".join(str(item.get("text") or item.get("content") or "") for item in content if isinstance(item, dict))
            if content is not None:
                return str(content)
        return ""

    def _response_diagnostic(self, response, text):
        def shape(value, depth=0):
            if depth >= 4:
                return type(value).__name__
            if isinstance(value, dict):
                return {str(key): shape(child, depth + 1) for key, child in list(value.items())[:20]}
            if isinstance(value, list):
                return [shape(value[0], depth + 1)] if value else []
            return type(value).__name__

        keys = sorted(map(str, response.keys())) if isinstance(response, dict) else [type(response).__name__]
        excerpt = re.sub(r"\s+", " ", str(text or "")).strip()
        if not excerpt and isinstance(response, dict) and response.get("error"):
            excerpt = re.sub(r"\s+", " ", json.dumps(response["error"], ensure_ascii=False)).strip()
        if self.config.api_key:
            excerpt = excerpt.replace(self.config.api_key, "<redacted>")
        metadata = {key: response.get(key) for key in ("status", "background", "incomplete_details") if response.get(key) is not None}
        return f"response_keys={keys}; metadata={metadata}; response_shape={shape(response)}; text_excerpt={excerpt[:500]!r}"

    def complete_json(self, stage, system_prompt, user_payload, validator=None, allow_network=True, request_label="", validation_feedback=False):
        # Share the first valid response across concurrent experiment processes.
        if not allow_network:
            return self._complete_json_locked(stage, system_prompt, user_payload, validator, allow_network, request_label, validation_feedback)
        user_prompt = json.dumps(user_payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        fingerprint = {"stage": stage, "model": self.config.model, "json_mode": self.config.json_mode,
                       "reasoning_effort": self.config.reasoning_effort, "system": system_prompt, "user": user_prompt}
        key = hashlib.sha256(json.dumps(fingerprint, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        lock_path = self.cache_dir / stage / f"{key}.lock"
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        with lock_path.open("a") as lock:
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
            return self._complete_json_locked(stage, system_prompt, user_payload, validator, allow_network, request_label, validation_feedback)

    def _complete_json_locked(self, stage, system_prompt, user_payload, validator=None, allow_network=True, request_label="", validation_feedback=False):
        user_prompt = json.dumps(user_payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        fingerprint = {"stage": stage, "model": self.config.model, "json_mode": self.config.json_mode,
                       "reasoning_effort": self.config.reasoning_effort, "system": system_prompt, "user": user_prompt}
        key = hashlib.sha256(json.dumps(fingerprint, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        lock_path = self.cache_dir / stage / f"{key}.lock"
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        with lock_path.open("a") as lock:
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
            return self._complete_json_locked(stage, system_prompt, user_payload, validator, allow_network, request_label, validation_feedback)

    def _complete_json_locked(self, stage, system_prompt, user_payload, validator=None, allow_network=True, request_label="", validation_feedback=False):
        user_prompt = json.dumps(user_payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        fingerprint = {
            "stage": stage,
            "model": self.config.model,
            "json_mode": self.config.json_mode,
            "reasoning_effort": self.config.reasoning_effort,
            "system": system_prompt,
            "user": user_prompt,
        }
        key = hashlib.sha256(json.dumps(fingerprint, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        cache_path = self.cache_dir / stage / f"{key}.json"
        # API mode only changes the wire protocol. Older caches included it in
        # the fingerprint, so probe both legacy modes before using the network.
        cache_candidates = [(key, cache_path)]
        for legacy_api_mode in (self.config.api_mode, "chat_completions", "responses"):
            legacy_fingerprint = {**fingerprint, "api_mode": legacy_api_mode}
            legacy_key = hashlib.sha256(
                json.dumps(legacy_fingerprint, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
            ).hexdigest()
            legacy_path = self.cache_dir / stage / f"{legacy_key}.json"
            if all(candidate_key != legacy_key for candidate_key, _ in cache_candidates):
                cache_candidates.append((legacy_key, legacy_path))
        for candidate_key, candidate_path in cache_candidates:
            if not candidate_path.is_file():
                continue
            try:
                cached = json.loads(candidate_path.read_text())
                result = cached["result"]
                validated = validator(result) if validator else result
                usage = cached.get('usage')
                self._usage_record(stage, request_label, 'hit', usage)
                return validated, {"cache": "hit", "cache_key": candidate_key, "model": self.config.model}
            except (OSError, ValueError, KeyError, TypeError):
                candidate_path.unlink(missing_ok=True)
        if not allow_network:
            raise LLMCacheMiss(f"no valid cached LLM result for {stage}:{key}")
        payload = json.dumps(self._payload(system_prompt, user_prompt), ensure_ascii=False).encode()
        request_headers = {
            "Authorization": f"Bearer {self.config.api_key}",
            "Content-Type": "application/json",
            "User-Agent": "BehaviorMigrator/1.0",
        }
        if self.config.stream:
            request_headers["Accept"] = "text/event-stream"
        request = urllib.request.Request(
            self._endpoint(),
            data=payload,
            headers=request_headers,
            method="POST",
        )
        last_error = None
        feedback = None
        for attempt in range(self.config.max_retries + 1):
            if feedback is not None:
                retry_prompt = json.dumps({**user_payload, "validation_feedback": feedback}, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
                payload = json.dumps(self._payload(system_prompt, retry_prompt), ensure_ascii=False).encode()
                request = urllib.request.Request(self._endpoint(), data=payload, headers=request_headers, method="POST")
            attempt_number = attempt + 1
            attempt_started = time.monotonic()
            http_status = None
            response_headers = None
            response_bytes = None
            stream_metrics = None
            response_text = ""
            try:
                with self.opener.open(request, timeout=self.config.timeout_seconds) as stream:
                    http_status = getattr(stream, "status", None) or stream.getcode()
                    response_headers = getattr(stream, "headers", None)
                    time_to_headers = time.monotonic() - attempt_started
                    if self.config.stream:
                        response_text, response_bytes, stream_metrics = self._read_stream_response(
                            stream, attempt_started, time_to_headers
                        )
                        if not response_text:
                            raise LLMStreamAnomaly(
                                "stream completed without visible model content; "
                                f"stream_metrics={stream_metrics}"
                            )
                        response = None
                    else:
                        raw_response = stream.read()
                        response_bytes = len(raw_response)
                        response = json.loads(raw_response.decode("utf-8"))
                try:
                    if not self.config.stream:
                        response_text = self._response_text(response)
                    result = extract_json(response_text)
                except ValueError as error:
                    if self.config.stream:
                        raise ValueError(f"{error}; stream_metrics={stream_metrics}") from error
                    raise ValueError(f"{error}; {self._response_diagnostic(response, response_text)}") from error
                try:
                    validated = validator(result) if validator else result
                except ValueError as error:
                    if validation_feedback:
                        feedback = str(error)[:4000]
                    raise
                cache_path.parent.mkdir(parents=True, exist_ok=True)
                temporary = cache_path.with_suffix(f".{uuid.uuid4().hex}.tmp")
                temporary.write_text(json.dumps({
                    "request": fingerprint,
                    "transport": {
                        "stream": self.config.stream,
                        "api_model": self.config.api_model or self.config.model,
                        "api_json_mode": self.config.api_json_mode or self.config.json_mode,
                    },
                    "result": result,
                    "usage": response.get('usage') if response else (stream_metrics or {}).get('usage'),
                    "returned_model": response.get("model") if response else (stream_metrics or {}).get("returned_model"),
                }, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
                temporary.replace(cache_path)
                self._record_attempt(
                    stage=stage, request_label=request_label, attempt=attempt_number,
                    request_bytes=len(payload), elapsed_seconds=time.monotonic() - attempt_started,
                    outcome="success", http_status=http_status, response_bytes=response_bytes,
                    headers=response_headers, stream_metrics=stream_metrics,
                    returned_model=response.get("model") if response else None,
                )
                usage = response.get('usage') if response else (stream_metrics or {}).get('usage')
                self._usage_record(stage, request_label, 'miss', usage)
                return validated, {"cache": "miss", "cache_key": key, "model": self.config.model}
            except urllib.error.HTTPError as error:
                last_error = error
                detail = http_error_detail(error, self.config.api_key)
                self._record_attempt(
                    stage=stage, request_label=request_label, attempt=attempt_number,
                    request_bytes=len(payload), elapsed_seconds=time.monotonic() - attempt_started,
                    outcome="http_error", http_status=error.code,
                    headers=getattr(error, "headers", None), error=detail,
                )
                if error.code in {401, 402, 403, 404}:
                    print(
                        f"Fatal HTTP {error.code} for stage={stage} task={request_label or '-'}; "
                        "authentication, billing, or endpoint configuration must be fixed before continuing",
                        file=sys.stderr,
                        flush=True,
                    )
                    os._exit(77)
                if error.code in {504, 524} and self.config.abort_on_504:
                    print(
                        f"Fatal HTTP {error.code} for stage={stage} task={request_label or '-'}; "
                        "aborting the current process without retrying",
                        file=sys.stderr,
                        flush=True,
                    )
                    os._exit(75)
                if error.code not in {408, 409, 429, 500, 502, 503, 504} or attempt >= self.config.max_retries:
                    raise RuntimeError(f"LLM request failed: HTTP {error.code}: {detail}") from error
            except (urllib.error.URLError, TimeoutError, ConnectionError, OSError, json.JSONDecodeError, KeyError, ValueError) as error:
                last_error = error
                self._record_attempt(
                    stage=stage, request_label=request_label, attempt=attempt_number,
                    request_bytes=len(payload), elapsed_seconds=time.monotonic() - attempt_started,
                    outcome=type(error).__name__, http_status=http_status,
                    response_bytes=response_bytes, headers=response_headers, error=error,
                    stream_metrics=stream_metrics,
                )
                if isinstance(error, LLMStreamAnomaly) and self.config.abort_on_stream_anomaly:
                    print(
                        f"Fatal streaming anomaly for stage={stage} task={request_label or '-'}; "
                        "aborting the current process without retrying",
                        file=sys.stderr,
                        flush=True,
                    )
                    os._exit(76)
                if attempt >= self.config.max_retries:
                    break
            time.sleep(min(30.0, (2 ** attempt) + random.random()))
        raise RuntimeError(f"LLM request failed after {self.config.max_retries + 1} attempts: {type(last_error).__name__}: {last_error}")


@dataclass(frozen=True)
class EmbeddingConfig:
    base_url: str
    api_key: str
    model: str
    timeout_seconds: float = 180.0
    max_retries: int = 4
    use_proxy: bool = False

    @classmethod
    def from_environment(cls, env_file: Path | None = None):
        if env_file:
            load_env_file(env_file)
        api_key = (
            os.getenv("BEHAVIOR_EMBEDDING_API_KEY")
            or os.getenv("EMBEDDING_API_KEY")
            or os.getenv("BEHAVIOR_LLM_API_KEY")
           
            or os.getenv("OPENAI_API_KEY")
        )
        base_url = (
            os.getenv("BEHAVIOR_EMBEDDING_BASE_URL")
            or os.getenv("EMBEDDING_API_URL")
            or os.getenv("EMBEDDING_BASE_URL")
            or os.getenv("BEHAVIOR_LLM_BASE_URL")
           
            or os.getenv("OPENAI_BASE_URL")
        )
        model = os.getenv("BEHAVIOR_EMBEDDING_MODEL") or os.getenv("EMBEDDING_MODEL") or "Qwen/Qwen3-Embedding-4B"
        if not api_key or not base_url or not model:
            raise ValueError("API embedding mode requires EMBEDDING_API_URL and EMBEDDING_API_KEY (or matching LLM variables)")
        return cls(
            base_url=base_url.rstrip("/"),
            api_key=api_key,
            model=model,
            timeout_seconds=float(os.getenv("BEHAVIOR_EMBEDDING_TIMEOUT_SECONDS", "180")),
            max_retries=int(os.getenv("BEHAVIOR_EMBEDDING_MAX_RETRIES", "4")),
            use_proxy=(os.getenv("BEHAVIOR_EMBEDDING_USE_PROXY", "0").strip().lower() in {"1", "true", "yes", "on"}),
        )


class EmbeddingClient:
    def __init__(self, config: EmbeddingConfig, cache_dir: Path):
        self.config = config
        self.cache_dir = cache_dir
        self.opener = urllib.request.build_opener() if config.use_proxy else urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def _endpoint(self):
        return self.config.base_url if self.config.base_url.endswith("/embeddings") else self.config.base_url + "/embeddings"

    def embed(self, texts, batch_size=64):
        results = [None] * len(texts)
        missing = []
        for index, value in enumerate(texts):
            key = hashlib.sha256(json.dumps({"model": self.config.model, "text": value}, ensure_ascii=False, sort_keys=True).encode()).hexdigest()
            path = self.cache_dir / "embeddings" / self.config.model.replace("/", "_") / f"{key}.json"
            if path.is_file():
                results[index] = json.loads(path.read_text())["embedding"]
            else:
                missing.append((index, value, key, path))
        cached = len(texts) - len(missing)
        total_batches = (len(missing) + batch_size - 1) // batch_size
        print(
            f"Embedding {len(texts)} texts with {self.config.model}: "
            f"{cached} cached, {len(missing)} pending in {total_batches} batches",
            flush=True,
        )
        for offset in range(0, len(missing), batch_size):
            batch = missing[offset:offset + batch_size]
            batch_number = offset // batch_size + 1
            body = json.dumps({"model": self.config.model, "input": [item[1] for item in batch]}, ensure_ascii=False).encode()
            request = urllib.request.Request(
                self._endpoint(), data=body,
                headers={
                    "Authorization": f"Bearer {self.config.api_key}",
                    "Content-Type": "application/json",
                    "User-Agent": "BehaviorMigrator/1.0",
                },
                method="POST",
            )
            last_error = None
            for attempt in range(self.config.max_retries + 1):
                try:
                    with self.opener.open(request, timeout=self.config.timeout_seconds) as stream:
                        response = json.loads(stream.read().decode("utf-8"))
                    vectors = sorted(response["data"], key=lambda item: item.get("index", 0))
                    if len(vectors) != len(batch):
                        raise ValueError("embedding response count mismatch")
                    for request_item, response_item in zip(batch, vectors):
                        index, _, key, path = request_item
                        vector = response_item.get("embedding")
                        if not isinstance(vector, list) or not vector:
                            raise ValueError("embedding response contains an empty vector")
                        results[index] = vector
                        path.parent.mkdir(parents=True, exist_ok=True)
                        temporary = path.with_suffix(f".{uuid.uuid4().hex}.tmp")
                        temporary.write_text(json.dumps({"model": self.config.model, "key": key, "embedding": vector}, separators=(",", ":")) + "\n")
                        temporary.replace(path)
                    print(
                        f"Embedding batch {batch_number}/{total_batches} complete; "
                        f"{min(offset + len(batch), len(missing))}/{len(missing)} new vectors cached",
                        flush=True,
                    )
                    break
                except urllib.error.HTTPError as error:
                    last_error = error
                    if error.code not in {408, 409, 429, 500, 502, 503, 504} or attempt >= self.config.max_retries:
                        detail = http_error_detail(error, self.config.api_key)
                        raise RuntimeError(f"embedding request failed: HTTP {error.code}: {detail}") from error
                except (urllib.error.URLError, TimeoutError, ConnectionError, OSError, json.JSONDecodeError, KeyError, ValueError) as error:
                    last_error = error
                    if attempt >= self.config.max_retries:
                        raise RuntimeError(f"embedding request failed: {type(error).__name__}: {error}") from error
                time.sleep(min(30.0, (2 ** attempt) + random.random()))
            if last_error and any(results[item[0]] is None for item in batch):
                raise RuntimeError(f"embedding request did not complete: {last_error}")
        return results
