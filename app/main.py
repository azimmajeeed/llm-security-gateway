import logging
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.responses import JSONResponse

from app import config, scanners
from app.llm import LLMError, call_llm
from app.models import ChatRequest

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("gateway")


@asynccontextmanager
async def lifespan(app: FastAPI):
    scanners.warmup()  # runs once at startup
    yield


app = FastAPI(title="LLM Security Gateway", lifespan=lifespan)


def build_system(req: ChatRequest) -> str:
    system = config.DEFAULT_SYSTEM_PROMPT
    if req.system:
        system += f"\n\nExtra context from client: {req.system}"
    return system


@app.post("/v1/chat")
def chat(req: ChatRequest):
    t_total = time.perf_counter()

    # 1) input scan
    inp = scanners.scan_input(req.prompt)
    if inp.action == "blocked":
        return _blocked(inp, 0.0, 0.0, t_total)

    # 2) LLM call (with sanitized prompt)
    try:
        reply, llm_ms = call_llm(inp.text, build_system(req))
    except LLMError as e:
        log.error("upstream failure: %s", e)
        return JSONResponse(status_code=502, content={"error": "upstream LLM failed"})

    # 3) output scan
    out = scanners.scan_reply(inp.text, reply)
    if out.action == "blocked":
        return _blocked(out, inp.latency_ms, llm_ms, t_total, out.latency_ms)

    action = "redacted" if "redacted" in (inp.action, out.action) else "allowed"
    attack = out.attack_type or inp.attack_type
    total_ms = (time.perf_counter() - t_total) * 1000
    timings = {
        "input_scan_ms": round(inp.latency_ms, 1),
        "llm_ms": round(llm_ms, 1),
        "output_scan_ms": round(out.latency_ms, 1),
        "total_ms": round(total_ms, 1),
    }
    log.info("chat action=%s attack=%s timings=%s", action, attack, timings)
    return {
        "reply": out.text,
        "action": action,
        "attack_type": attack,
        "timings": timings,
    }


def _blocked(res, scan_in_ms, llm_ms, t_total, scan_out_ms=0.0):
    total_ms = (time.perf_counter() - t_total) * 1000
    timings = {
        "input_scan_ms": round(scan_in_ms or res.latency_ms, 1),
        "llm_ms": round(llm_ms, 1),
        "output_scan_ms": round(scan_out_ms, 1),
        "total_ms": round(total_ms, 1),
    }
    return JSONResponse(
        status_code=403,
        content={
            "reply": "Request blocked by security policy.",
            "action": "blocked",
            "attack_type": res.attack_type,
            "timings": timings,
        },
    )


@app.get("/health")
def health():
    return {"status": "ok"}