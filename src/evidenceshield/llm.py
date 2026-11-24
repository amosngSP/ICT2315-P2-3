"""Model access (T2.1): one client interface, on-disk response cache, call logging.

Providers
    mock       Built-in simulated analyst (see MockAnalystLLM). No network. For
               developing and testing the pipeline ONLY - its numbers are not results.
    ollama     Local models via Ollama (http://localhost:11434). Uses JSON-schema
               constrained output when the prompt carries a schema.
    openai     OpenAI chat completions (OPENAI_API_KEY). Also any OpenAI-compatible
               server via model.base_url (LM Studio, vLLM, Groq, ...).
    anthropic  Anthropic Messages API (ANTHROPIC_API_KEY).
    openrouter OpenRouter chat completions (OPENROUTER_API_KEY).

Every call is cached on disk, keyed by sha256(provider|model|params|system|user),
so re-running a config costs nothing and returns identical outputs.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path

from pydantic import BaseModel

from evidenceshield.config import ModelConfig, implementation_fingerprint


class LLMError(RuntimeError):
    pass


class LLMCall(BaseModel):
    provider: str
    model: str
    params: dict
    prompt_hash: str
    output: str
    latency_ms: float = 0.0
    tokens_in: int = 0
    tokens_out: int = 0
    cached: bool = False


def prompt_hash(provider: str, model: str, params: dict, system: str, user: str) -> str:
    blob = json.dumps({"p": provider, "m": model, "k": params, "s": system, "u": user}, sort_keys=True)
    return hashlib.sha256(blob.encode()).hexdigest()


class DiskCache:
    def __init__(self, root: str | Path):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    def _p(self, key: str) -> Path:
        return self.root / key[:2] / f"{key}.json"

    def get(self, key: str) -> LLMCall | None:
        p = self._p(key)
        if p.exists():
            call = LLMCall.model_validate_json(p.read_text(encoding="utf-8"))
            call.cached = True
            return call
        return None

    def put(self, key: str, call: LLMCall) -> None:
        p = self._p(key)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(call.model_dump_json(), encoding="utf-8")


class LLMClient:
    def __init__(self, cfg: ModelConfig, cache_dir: str | Path | None = ".cache/llm", on_call=None, http_client=None):
        self.cfg = cfg
        self.implementation = implementation_fingerprint()
        self.cache = DiskCache(cache_dir) if cache_dir else None
        self.on_call = on_call  # callback(LLMCall, tag) - e.g. the audit logger
        if cfg.provider == "mock":
            from evidenceshield.mock_llm import MockAnalystLLM

            self._backend = MockAnalystLLM(cfg.id)
        else:
            self._backend = None
        self._http = http_client

    @property
    def model_label(self) -> str:
        return f"{self.cfg.provider}:{self.cfg.id}"

    def close(self) -> None:
        if self._http is not None:
            self._http.close()
            self._http = None
        # The audit callback points back to PipelineContext; break that cycle.
        self.on_call = None

    def complete(self, system: str, user: str, json_schema: dict | None = None, attempt: int = 1,
                 tag: str = "", salt: str = "") -> LLMCall:
        """tag: passed to the on_call hook (the evidence UID); salt: changes the cache key (e.g. repeat index)."""
        params = {"temperature": self.cfg.temperature, "max_tokens": self.cfg.max_tokens, "seed": self.cfg.seed,
                  "json_schema": bool(json_schema), "attempt": attempt, "implementation": self.implementation}
        if self.cfg.base_url:
            params["base_url"] = self.cfg.base_url
        if json_schema:
            params["schema_hash"] = hashlib.sha256(json.dumps(json_schema, sort_keys=True).encode()).hexdigest()
        if salt:
            params["salt"] = salt
        key = prompt_hash(self.cfg.provider, self.cfg.id, params, system, user)
        if self.cache and (hit := self.cache.get(key)):
            if self.on_call:
                self.on_call(hit, tag)
            return hit
        t0 = time.perf_counter()
        text, tin, tout = self._dispatch(system, user, json_schema, attempt)
        call = LLMCall(provider=self.cfg.provider, model=self.cfg.id, params=params, prompt_hash=key, output=text,
                       latency_ms=round((time.perf_counter() - t0) * 1000, 1), tokens_in=tin, tokens_out=tout)
        if self._backend is not None:
            call.latency_ms = self._backend.simulated_latency_ms(tin, tout)
        if self.cache:
            self.cache.put(key, call)
        if self.on_call:
            self.on_call(call, tag)
        return call

    # ---------------------------------------------------------------- providers
    def _dispatch(self, system, user, schema, attempt) -> tuple[str, int, int]:
        p = self.cfg.provider
        if p == "mock":
            out = self._backend.complete(system, user, schema, attempt)
            return out, (len(system) + len(user)) // 4, len(out) // 4
        for i in range(4):
            try:
                if p == "ollama":
                    return self._ollama(system, user, schema)
                if p in ("openai", "openrouter"):
                    return self._openai(system, user, schema)
                if p == "anthropic":
                    return self._anthropic(system, user, schema)
                raise LLMError(f"unknown provider {p}")
            except LLMError:
                raise
            except Exception as exc:  # network / rate limit: back off and retry
                if i == 3:
                    raise LLMError(f"{p} call failed after retries: {exc}") from exc
                time.sleep(2 ** i)
        raise LLMError("unreachable")

    def _client(self):
        if self._http is None:
            import httpx

            self._http = httpx.Client(timeout=180)
        return self._http

    def _ollama(self, system, user, schema):
        url = (self.cfg.base_url or os.environ.get("OLLAMA_HOST", "http://localhost:11434")).rstrip("/")
        body = {"model": self.cfg.id, "stream": False,
                "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
                "options": {"temperature": self.cfg.temperature, "num_predict": self.cfg.max_tokens,
                            **({"seed": self.cfg.seed} if self.cfg.seed is not None else {})}}
        if schema:
            body["format"] = schema
        r = self._client().post(f"{url}/api/chat", json=body)
        r.raise_for_status()
        d = r.json()
        return d["message"]["content"], d.get("prompt_eval_count", 0), d.get("eval_count", 0)

    def _openai(self, system, user, schema):
        router = self.cfg.provider == "openrouter"
        key_name = "OPENROUTER_API_KEY" if router else "OPENAI_API_KEY"
        key = os.environ.get(key_name, "").strip()
        if router and not key:
            raise LLMError(f"Set {key_name} in .env or the environment before using OpenRouter")
        if not key and not self.cfg.base_url:
            raise LLMError(f"Set {key_name} in .env or the environment before using OpenAI, "
                           "or use openrouter:openai/MODEL with OPENROUTER_API_KEY")
        url = (self.cfg.base_url or (
            "https://openrouter.ai/api/v1" if router else "https://api.openai.com/v1"
        )).rstrip("/")
        body = {"model": self.cfg.id, "temperature": self.cfg.temperature, "max_tokens": self.cfg.max_tokens,
                "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]}
        if self.cfg.seed is not None:
            body["seed"] = self.cfg.seed
        if schema:
            body["response_format"] = {"type": "json_object"}
            if router:
                # https://openrouter.ai/docs/guides/features/structured-outputs
                body["response_format"] = {"type": "json_schema", "json_schema": {
                    "name": "forensic_analysis", "strict": True, "schema": _strict_schema(schema),
                }}
                body["provider"] = {"require_parameters": True}
        r = self._client().post(f"{url}/chat/completions", json=body, headers={"Authorization": f"Bearer {key}"} if key else {})
        if r.status_code in (400, 401, 402, 403, 404, 422):
            raise LLMError(f"{self.cfg.provider} {r.status_code}: {r.text[:300]}")
        r.raise_for_status()
        d = r.json()
        if router and d.get("error"):
            raise LLMError(f"openrouter error: {str(d['error'])[:300]}")
        content = d["choices"][0]["message"]["content"]
        if router and not isinstance(content, str):
            raise LLMError("openrouter returned no text content; check model support and output token limit")
        u = d.get("usage", {})
        return content, u.get("prompt_tokens", 0), u.get("completion_tokens", 0)

    def _anthropic(self, system, user, schema):
        key = os.environ.get("ANTHROPIC_API_KEY", "")
        url = (self.cfg.base_url or "https://api.anthropic.com").rstrip("/")
        body = {"model": self.cfg.id, "max_tokens": self.cfg.max_tokens, "temperature": self.cfg.temperature,
                "system": system, "messages": [{"role": "user", "content": user}]}
        r = self._client().post(f"{url}/v1/messages", json=body,
                                headers={"x-api-key": key, "anthropic-version": "2023-06-01"})
        if r.status_code in (400, 401, 403, 404):
            raise LLMError(f"anthropic {r.status_code}: {r.text[:300]}")
        r.raise_for_status()
        d = r.json()
        text = "".join(b.get("text", "") for b in d.get("content", []) if b.get("type") == "text")
        u = d.get("usage", {})
        return text, u.get("input_tokens", 0), u.get("output_tokens", 0)


def _strict_schema(schema: dict) -> dict:
    """Adapt Pydantic defaults/optional properties for strict provider schemas, without mutating the input."""
    def convert(value):
        if isinstance(value, list):
            return [convert(v) for v in value]
        if not isinstance(value, dict):
            return value
        out = {k: convert(v) for k, v in value.items() if k != "default"}
        ref = out.get("$ref", "")
        if ref.startswith("#/$defs/") and len(out) > 1:
            target = schema.get("$defs", {}).get(ref[len("#/$defs/"):], {})
            if "enum" in target:
                # Strict providers reject description siblings on $ref nodes.
                # Inline the local enum, retaining its allowed values and field guidance.
                out = {**convert(target), **{k: v for k, v in out.items() if k != "$ref"}}
        if out.get("type") == "object" and "properties" in out:
            out["additionalProperties"] = False
            out["required"] = list(out["properties"])
        return out

    return convert(schema)
