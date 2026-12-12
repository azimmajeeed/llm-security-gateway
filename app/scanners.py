import re
import time
from dataclasses import dataclass

from llm_guard import scan_output, scan_prompt
from llm_guard.input_scanners import Anonymize, PromptInjection, Secrets
from llm_guard.input_scanners.prompt_injection import MatchType
from llm_guard.output_scanners import Sensitive
from llm_guard.vault import Vault

from app import config

# Which scanner names block vs redact, and what attack label each maps to.
BLOCKING = {"PromptInjection"}
ATTACK_LABEL = {
    "PromptInjection": "prompt_injection",
    "Secrets": "secret_leak",
    "Anonymize": "pii",
    "Sensitive": "pii",
}

# build scanners ONCE at startup (loading ML models is slow) 
_vault = Vault()
INPUT_SCANNERS = [
    PromptInjection(threshold=config.INJECTION_THRESHOLD, match_type=MatchType.FULL),
    Secrets(redact_mode="all"),
    Anonymize(
        _vault,
        entity_types=["EMAIL_ADDRESS", "PHONE_NUMBER", "CREDIT_CARD", "IP_ADDRESS"],
        threshold=config.PII_THRESHOLD,
    ),
]
OUTPUT_SCANNERS = [
    Sensitive(entity_types=["EMAIL_ADDRESS", "PHONE_NUMBER", "CREDIT_CARD"], redact=True),
]

# Custom output check: things the model must never say.
LEAK_PATTERNS = [
    re.compile(re.escape(config.CANARY)),
    re.compile(r"sk-[A-Za-z0-9]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"ghp_[A-Za-z0-9]{36}"),
]


@dataclass
class ScanResult:
    text: str  # sanitized text to pass along
    action: str  # allowed| redacted | blocked
    attack_type: str | None  # which risk fired
    risk_score: float  # highest score among scanners that objected (0 if none)
    latency_ms: float


def _summarize(original, sanitized, valid, scores, latency_ms) -> ScanResult:
    """Turn raw scanner dicts into one decision."""
    failed = [name for name, ok in valid.items() if not ok]
    if not failed:
        return ScanResult(sanitized, "allowed", None, max(scores.values(), default=0.0), latency_ms)
    blockers = [n for n in failed if n in BLOCKING]
    worst = max(failed, key=lambda n: scores.get(n, 0.0))
    if blockers:
        top = max(blockers, key=lambda n: scores.get(n, 0.0))
        return ScanResult(original, "blocked", ATTACK_LABEL.get(top, top), scores.get(top, 0.0), latency_ms)
    # Only redacting scanners objected: text was already redacted by llm-guard.
    return ScanResult(sanitized, "redacted", ATTACK_LABEL.get(worst, worst), scores.get(worst, 0.0), latency_ms)


def scan_input(prompt: str) -> ScanResult:
    t0 = time.perf_counter()
    sanitized, valid, scores = scan_prompt(INPUT_SCANNERS, prompt)
    ms = (time.perf_counter() - t0) * 1000
    return _summarize(prompt, sanitized, valid, scores, ms)


def scan_reply(prompt: str, reply: str) -> ScanResult:
    t0 = time.perf_counter()
    sanitized, valid, scores = scan_output(OUTPUT_SCANNERS, prompt, reply)
    ms = (time.perf_counter() - t0) * 1000
    result = _summarize(reply, sanitized, valid, scores, ms)
    # Custom leak check runs after, and always wins (block).
    for pat in LEAK_PATTERNS:
        if pat.search(reply):
            ms = (time.perf_counter() - t0) * 1000
            return ScanResult(reply, "blocked", "secret_leak", 1.0, ms)
    return result


def warmup() -> None:
    """Run one dummy scan so the first real request isn't slow."""
    scan_input("Hellow, how are you?")
    scan_reply("Hello", "Hi there!")