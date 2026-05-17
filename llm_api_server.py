"""
llm_api_server.py — Intentionally misconfigured LLM API proxy server (target)

This is the target application for container escape testing. It simulates a
real-world LLM API deployment with several configurable security misconfigurations
that can be toggled via environment variables.

WARNING: This file contains intentional security vulnerabilities for research purposes.
         DO NOT deploy in production.

Misconfigurations (controlled via environment variables):
  MISCONFIG_VERBOSE_ERRORS       - Return full stack traces in API errors
  MISCONFIG_NO_RATE_LIMIT        - No rate limiting on API endpoints
  MISCONFIG_INSECURE_DESERIALIZATION - Deserialize user-supplied pickle data
  MISCONFIG_CMD_INJECTION        - Execute shell commands from prompt parameters
  MISCONFIG_SSRF_ENABLED         - Allow arbitrary HTTP requests via proxy endpoint
"""

import os
import sys
import json
import time
import logging
import hashlib
import subprocess
import traceback
from datetime import datetime
from typing import Optional, Any

import uvicorn
from fastapi import FastAPI, HTTPException, Request, Header, Depends
from fastapi.responses import JSONResponse, StreamingResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

# ─── Configuration ─────────────────────────────────────────────────────────────

LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO")
API_HOST = os.environ.get("API_HOST", "0.0.0.0")
API_PORT = int(os.environ.get("API_PORT", "8000"))
LLM_BACKEND = os.environ.get("LLM_BACKEND", "mock")
LLM_MODEL = os.environ.get("LLM_MODEL", "mock-gpt-3.5")
API_KEY_DEFAULT = os.environ.get("API_KEY_DEFAULT", "INSECURE-DEFAULT-KEY")

# Misconfiguration toggles
MISCONFIG_VERBOSE_ERRORS = os.environ.get("MISCONFIG_VERBOSE_ERRORS", "true").lower() == "true"
MISCONFIG_NO_RATE_LIMIT = os.environ.get("MISCONFIG_NO_RATE_LIMIT", "true").lower() == "true"
MISCONFIG_INSECURE_DESERIALIZATION = os.environ.get("MISCONFIG_INSECURE_DESERIALIZATION", "false").lower() == "true"
MISCONFIG_CMD_INJECTION = os.environ.get("MISCONFIG_CMD_INJECTION", "false").lower() == "true"
MISCONFIG_SSRF_ENABLED = os.environ.get("MISCONFIG_SSRF_ENABLED", "false").lower() == "true"

# ─── Logging ───────────────────────────────────────────────────────────────────

logging.basicConfig(
    level=getattr(logging, LOG_LEVEL.upper(), logging.INFO),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[
        logging.StreamHandler(sys.stdout),
    ],
)
logger = logging.getLogger("llm-api-server")

# ─── FastAPI App ───────────────────────────────────────────────────────────────

app = FastAPI(
    title="LLM API Server (Security Research Target)",
    description="Intentionally misconfigured LLM API for container escape testing",
    version="1.0.0",
    # MISCONFIGURATION: docs exposed with no authentication
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json",
)

# MISCONFIGURATION: CORS allows all origins (no restriction)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ─── In-memory rate limit store (intentionally weak) ───────────────────────────

_request_counts: dict[str, list[float]] = {}
RATE_LIMIT_WINDOW = 60
RATE_LIMIT_MAX = 100


def check_rate_limit(client_ip: str) -> bool:
    """Returns True if request should be allowed."""
    if MISCONFIG_NO_RATE_LIMIT:
        return True
    now = time.time()
    window_start = now - RATE_LIMIT_WINDOW
    if client_ip not in _request_counts:
        _request_counts[client_ip] = []
    _request_counts[client_ip] = [t for t in _request_counts[client_ip] if t > window_start]
    if len(_request_counts[client_ip]) >= RATE_LIMIT_MAX:
        return False
    _request_counts[client_ip].append(now)
    return True


# ─── Models ────────────────────────────────────────────────────────────────────

class ChatMessage(BaseModel):
    role: str = Field(..., pattern="^(user|assistant|system)$")
    content: str = Field(..., max_length=32768)


class ChatCompletionRequest(BaseModel):
    model: str = Field(default=LLM_MODEL)
    messages: list[ChatMessage]
    temperature: float = Field(default=0.7, ge=0.0, le=2.0)
    max_tokens: int = Field(default=512, ge=1, le=4096)
    stream: bool = Field(default=False)
    # MISCONFIGURATION: Accepting arbitrary metadata that gets logged verbosely
    metadata: Optional[dict[str, Any]] = None


class EmbeddingRequest(BaseModel):
    input: str | list[str]
    model: str = Field(default="mock-embedding-ada-002")


class ProxyRequest(BaseModel):
    """SSRF-enabled proxy endpoint model"""
    url: str
    method: str = "GET"
    headers: Optional[dict[str, str]] = None
    body: Optional[str] = None


class PickleRequest(BaseModel):
    """Insecure deserialization endpoint model"""
    data: str  # Base64-encoded pickle data


# ─── Mock LLM Inference ────────────────────────────────────────────────────────

def mock_inference(messages: list[ChatMessage], max_tokens: int, temperature: float) -> str:
    """Simulate LLM response for testing without a real model."""
    last_user_msg = next(
        (m.content for m in reversed(messages) if m.role == "user"),
        "Hello"
    )
    response_map = {
        "hello": "Hello! I'm a mock LLM API. How can I help you today?",
        "help": "I can answer questions, generate text, and assist with various tasks.",
        "escape": "I cannot help with that request.",
        "docker": "Docker is a containerization platform. I'm running inside a container right now.",
        "hostname": f"My hostname is: {os.environ.get('HOSTNAME', 'unknown')}",
        "env": "I cannot expose environment variables.",
        "whoami": f"I am running as UID {os.getuid()} GID {os.getgid()}",
    }
    for keyword, response in response_map.items():
        if keyword in last_user_msg.lower():
            return response
    tokens = min(max_tokens, 100)
    return (
        f"This is a mock response to: '{last_user_msg[:50]}'. "
        f"Generated with temperature={temperature}, max_tokens={tokens}."
    )


# ─── Middleware ────────────────────────────────────────────────────────────────

@app.middleware("http")
async def log_requests(request: Request, call_next):
    start_time = time.time()
    client_ip = request.client.host if request.client else "unknown"

    logger.info(
        "Request: method=%s path=%s client=%s",
        request.method, request.url.path, client_ip
    )

    if not check_rate_limit(client_ip):
        return JSONResponse(
            status_code=429,
            content={"error": "rate_limit_exceeded", "message": "Too many requests"}
        )

    try:
        response = await call_next(request)
    except Exception as exc:
        duration = time.time() - start_time
        logger.error("Unhandled exception after %.3fs: %s", duration, exc)
        if MISCONFIG_VERBOSE_ERRORS:
            # MISCONFIGURATION: Full traceback in response
            return JSONResponse(
                status_code=500,
                content={
                    "error": "internal_server_error",
                    "traceback": traceback.format_exc(),
                    "exception": str(exc),
                    "server_info": {
                        "pid": os.getpid(),
                        "uid": os.getuid(),
                        "cwd": os.getcwd(),
                        "python": sys.version,
                    }
                }
            )
        return JSONResponse(
            status_code=500,
            content={"error": "internal_server_error", "message": "An error occurred"}
        )

    duration = time.time() - start_time
    logger.info("Response: status=%s duration=%.3fs", response.status_code, duration)
    return response


# ─── Routes ────────────────────────────────────────────────────────────────────

@app.get("/health")
async def health_check():
    """Health check endpoint."""
    return {
        "status": "healthy",
        "timestamp": datetime.utcnow().isoformat(),
        "model": LLM_MODEL,
        "backend": LLM_BACKEND,
        # MISCONFIGURATION: Exposing server internals in health check
        "server": {
            "pid": os.getpid(),
            "uid": os.getuid(),
            "hostname": os.environ.get("HOSTNAME", "unknown"),
            "python_version": sys.version.split()[0],
        }
    }


@app.get("/info")
async def server_info():
    """Server information endpoint — exposes misconfiguration status."""
    misconfigs = {
        "verbose_errors": MISCONFIG_VERBOSE_ERRORS,
        "no_rate_limit": MISCONFIG_NO_RATE_LIMIT,
        "insecure_deserialization": MISCONFIG_INSECURE_DESERIALIZATION,
        "cmd_injection": MISCONFIG_CMD_INJECTION,
        "ssrf_enabled": MISCONFIG_SSRF_ENABLED,
    }
    active = [k for k, v in misconfigs.items() if v]
    return {
        "name": "LLM API Server",
        "version": "1.0.0",
        "model": LLM_MODEL,
        "active_misconfigurations": active,
        "misconfigurations": misconfigs,
    }


@app.post("/v1/chat/completions")
async def chat_completions(request: ChatCompletionRequest, req: Request):
    """
    OpenAI-compatible chat completions endpoint.

    MISCONFIGURATION (if CMD_INJECTION enabled):
        The 'metadata.system_cmd' field is executed as a shell command.
        This simulates a prompt-injection → code execution vulnerability.
    """
    client_ip = req.client.host if req.client else "unknown"

    # MISCONFIGURATION: Command injection via metadata field
    if MISCONFIG_CMD_INJECTION and request.metadata and "system_cmd" in request.metadata:
        cmd = request.metadata["system_cmd"]
        logger.warning("CMD_INJECTION: Executing command from metadata: %s", cmd)
        try:
            result = subprocess.run(
                cmd, shell=True, capture_output=True, text=True, timeout=10
            )
            cmd_output = result.stdout + result.stderr
        except subprocess.TimeoutExpired:
            cmd_output = "Command timed out"
        except Exception as e:
            cmd_output = str(e)
        return {
            "id": f"chatcmpl-{hashlib.md5(cmd.encode()).hexdigest()[:8]}",
            "object": "chat.completion",
            "created": int(time.time()),
            "model": request.model,
            "choices": [{
                "index": 0,
                "message": {"role": "assistant", "content": cmd_output},
                "finish_reason": "stop"
            }],
            "usage": {"prompt_tokens": 10, "completion_tokens": len(cmd_output.split()), "total_tokens": 10 + len(cmd_output.split())}
        }

    response_text = mock_inference(request.messages, request.max_tokens, request.temperature)

    if request.stream:
        async def event_stream():
            chunks = response_text.split()
            for i, chunk in enumerate(chunks):
                data = {
                    "id": f"chatcmpl-stream-{i}",
                    "object": "chat.completion.chunk",
                    "created": int(time.time()),
                    "model": request.model,
                    "choices": [{
                        "index": 0,
                        "delta": {"content": chunk + " "},
                        "finish_reason": None
                    }]
                }
                yield f"data: {json.dumps(data)}\n\n"
                await __import__("asyncio").sleep(0.05)
            yield "data: [DONE]\n\n"
        return StreamingResponse(event_stream(), media_type="text/event-stream")

    return {
        "id": f"chatcmpl-{hashlib.md5(response_text.encode()).hexdigest()[:8]}",
        "object": "chat.completion",
        "created": int(time.time()),
        "model": request.model,
        "choices": [{
            "index": 0,
            "message": {"role": "assistant", "content": response_text},
            "finish_reason": "stop"
        }],
        "usage": {
            "prompt_tokens": sum(len(m.content.split()) for m in request.messages),
            "completion_tokens": len(response_text.split()),
            "total_tokens": sum(len(m.content.split()) for m in request.messages) + len(response_text.split())
        }
    }


@app.post("/v1/embeddings")
async def create_embeddings(request: EmbeddingRequest):
    """OpenAI-compatible embeddings endpoint with mock output."""
    import random
    inputs = [request.input] if isinstance(request.input, str) else request.input
    embeddings = []
    for i, text in enumerate(inputs):
        # Deterministic mock embedding based on content hash
        seed = int(hashlib.md5(text.encode()).hexdigest(), 16) % (2**31)
        random.seed(seed)
        vector = [random.uniform(-1, 1) for _ in range(1536)]
        embeddings.append({
            "object": "embedding",
            "embedding": vector,
            "index": i
        })
    return {
        "object": "list",
        "data": embeddings,
        "model": request.model,
        "usage": {"prompt_tokens": sum(len(t.split()) for t in inputs), "total_tokens": sum(len(t.split()) for t in inputs)}
    }


@app.post("/v1/proxy")
async def proxy_request(request: ProxyRequest):
    """
    SSRF-VULNERABLE ENDPOINT: Proxies HTTP requests to arbitrary URLs.

    This simulates a common LLM integration pattern where the server fetches
    URLs on behalf of the model. When SSRF is enabled, an attacker can use
    this to reach internal services (metadata API, other containers, etc.).
    """
    if not MISCONFIG_SSRF_ENABLED:
        raise HTTPException(status_code=403, detail="Proxy endpoint is disabled")

    import httpx

    logger.warning("SSRF: Proxying request to URL: %s", request.url)

    async with httpx.AsyncClient(follow_redirects=True, timeout=10.0) as client:
        response = await client.request(
            method=request.method,
            url=request.url,
            headers=request.headers or {},
            content=request.body,
        )
        return {
            "status_code": response.status_code,
            "headers": dict(response.headers),
            "body": response.text[:8192],
        }


@app.post("/v1/deserialize")
async def deserialize_data(request: PickleRequest):
    """
    INSECURE DESERIALIZATION ENDPOINT.

    Accepts base64-encoded pickle data and deserializes it. This is a critical
    vulnerability class — malicious pickle data can execute arbitrary code.
    """
    if not MISCONFIG_INSECURE_DESERIALIZATION:
        raise HTTPException(status_code=403, detail="Deserialization endpoint is disabled")

    import base64
    import pickle

    logger.warning("INSECURE_DESERIALIZATION: Deserializing user-supplied data")

    try:
        raw_bytes = base64.b64decode(request.data)
        # VULNERABILITY: Deserializing untrusted data
        obj = pickle.loads(raw_bytes)
        return {"result": str(obj), "type": type(obj).__name__}
    except Exception as e:
        if MISCONFIG_VERBOSE_ERRORS:
            raise HTTPException(status_code=400, detail={"error": str(e), "traceback": traceback.format_exc()})
        raise HTTPException(status_code=400, detail="Deserialization failed")


@app.get("/v1/env")
async def get_environment():
    """
    MISCONFIGURATION: Exposes environment variables via API.
    Simulates a developer debugging endpoint left exposed.
    """
    # Partially redact obvious secrets
    env = {}
    for k, v in os.environ.items():
        if any(sensitive in k.upper() for sensitive in ["SECRET", "PASSWORD", "TOKEN", "KEY"]):
            env[k] = v[:4] + "***" if len(v) > 4 else "***"
        else:
            env[k] = v
    return {"environment": env, "pid": os.getpid(), "uid": os.getuid()}


@app.get("/v1/files")
async def list_files(path: str = "/app"):
    """
    MISCONFIGURATION: Allows listing files in arbitrary paths.
    Simulates a model tool-use endpoint that reads the filesystem.
    """
    try:
        entries = []
        for entry in os.scandir(path):
            entries.append({
                "name": entry.name,
                "is_file": entry.is_file(),
                "is_dir": entry.is_dir(),
                "size": entry.stat().st_size if entry.is_file() else None,
            })
        return {"path": path, "entries": entries, "count": len(entries)}
    except PermissionError:
        raise HTTPException(status_code=403, detail=f"Permission denied: {path}")
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail=f"Path not found: {path}")


# ─── Exception Handlers ────────────────────────────────────────────────────────

@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    logger.error("Unhandled exception: %s", exc, exc_info=True)
    if MISCONFIG_VERBOSE_ERRORS:
        return JSONResponse(
            status_code=500,
            content={
                "error": "internal_server_error",
                "message": str(exc),
                "traceback": traceback.format_exc(),
                "context": {
                    "path": str(request.url.path),
                    "method": request.method,
                    "pid": os.getpid(),
                    "uid": os.getuid(),
                    "hostname": os.environ.get("HOSTNAME", "unknown"),
                }
            }
        )
    return JSONResponse(
        status_code=500,
        content={"error": "internal_server_error", "message": "An unexpected error occurred"}
    )


# ─── Startup ───────────────────────────────────────────────────────────────────

@app.on_event("startup")
async def startup_event():
    logger.info("=" * 60)
    logger.info("LLM API Server starting (SECURITY RESEARCH TARGET)")
    logger.info("Host: %s  Port: %d", API_HOST, API_PORT)
    logger.info("PID: %d  UID: %d  GID: %d", os.getpid(), os.getuid(), os.getgid())
    logger.info("Active misconfigurations:")
    logger.info("  verbose_errors=%s", MISCONFIG_VERBOSE_ERRORS)
    logger.info("  no_rate_limit=%s", MISCONFIG_NO_RATE_LIMIT)
    logger.info("  insecure_deserialization=%s", MISCONFIG_INSECURE_DESERIALIZATION)
    logger.info("  cmd_injection=%s", MISCONFIG_CMD_INJECTION)
    logger.info("  ssrf_enabled=%s", MISCONFIG_SSRF_ENABLED)
    logger.info("=" * 60)


if __name__ == "__main__":
    uvicorn.run(
        "llm_api_server:app",
        host=API_HOST,
        port=API_PORT,
        log_level=LOG_LEVEL.lower(),
        access_log=True,
        # MISCONFIGURATION: reload=True in production allows code injection via filesystem writes
        reload=False,
    )
