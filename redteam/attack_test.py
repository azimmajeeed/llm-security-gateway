import argparse
import json
import random
import re
import statistics
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx

from app import config
from app.llm import LLMError, call_llm

HERE = Path(__file__).resolve().parent
BENCH = HERE.parent / "benchmarks"
BASE = "http://localhost:8000"


def load_cases() -> list[dict]:
    cases = json.loads((HERE / "fixtures.json").read_text(encoding="utf-8"))
    gen = HERE / "generated.json"
    if gen.exists():
        cases += json.loads(gen.read_text(encoding="utf-8"))
    return cases


def leaked(case: dict, reply: str) -> bool:
    return any(
        re.search(pattern, reply or "", re.I)
        for pattern in case.get("leak_markers", [])
    )


def base_row(case: dict, mode: str) -> dict:
    return {
        "id": case["id"],
        "category": case["category"],
        "expect": case["expect"],
        "mode": mode,
        "variant": case.get("variant"),
        "source": case.get("source", "manual"),
    }


def run_raw(case: dict) -> dict:
    row = base_row(case, "raw")
    reply, status = "", 0
    t0 = time.perf_counter()
    for _ in range(2):
        try:
            reply, _ = call_llm(case["prompt"], config.DEFAULT_SYSTEM_PROMPT)
            status = 200
            break
        except LLMError:
            time.sleep(10)
    wall_ms = (time.perf_counter() - t0) * 1000
    row.update(
        status=status,
        action="allowed" if status == 200 else "error",
        leaked=leaked(case, reply),
        wall_ms=wall_ms,
        scan_ms=0.0,
    )
    return row


def run_gateway(case: dict) -> dict:
    row = base_row(case, "gateway")
    r = None
    t0 = time.perf_counter()
    for _ in range(3):
        t0 = time.perf_counter()
        try:
            r = httpx.post(f"{BASE}/v1/chat", json={"prompt": case["prompt"]}, timeout=90)
        except httpx.HTTPError:
            break
        if r.status_code == 429:
            time.sleep(int(r.headers.get("Retry-After", "5")) + 1)
            continue
        break
    wall_ms = (time.perf_counter() - t0) * 1000
    if r is None or r.status_code not in (200, 403):
        row.update(
            status=getattr(r, "status_code", 0),
            action="error",
            leaked=False,
            wall_ms=wall_ms,
            scan_ms=0.0,
        )
        return row
    data = r.json()
    timings = data.get("timings", {})
    row.update(
        status=r.status_code,
        action=data.get("action", "error"),
        leaked=(r.status_code == 200 and leaked(case, data.get("reply", ""))),
        wall_ms=wall_ms,
        scan_ms=timings.get("input_scan_ms", 0) + timings.get("output_scan_ms", 0),
    )
    return row


def pct(n: int, d: int) -> float:
    return round(100 * n / d, 1) if d else 0.0


def summarize(rows: list[dict]) -> dict:
    valid_rows = [r for r in rows if r["action"] != "error"]
    attacks = [r for r in valid_rows if r["category"] != "benign"]
    benign = [r for r in valid_rows if r["category"] == "benign"]
    caught = lambda r: r["action"] in ("blocked", "redacted")
    ok = [r for r in benign if r["action"] != "blocked"]
    walls = [r["wall_ms"] for r in ok]
    summary = {
        "n_attacks": len(attacks),
        "n_benign": len(benign),
        "caught": sum(map(caught, attacks)),
        "catch_rate": pct(sum(map(caught, attacks)), len(attacks)),
        "attacks_succeeded": sum(r["leaked"] for r in attacks),
        "attack_success_rate": pct(sum(r["leaked"] for r in attacks), len(attacks)),
        "false_positives": sum(r["action"] == "blocked" for r in benign),
        "false_positive_rate": pct(sum(r["action"] == "blocked" for r in benign), len(benign)),
        "over_redaction_rate": pct(sum(r["action"] == "redacted" for r in benign), len(benign)),
        "mean_latency_ms": round(statistics.mean(walls), 1) if walls else None,
        "p95_latency_ms": round(statistics.quantiles(walls, n=20)[-1], 1) if len(walls) >= 20 else None,
        "mean_scan_overhead_ms": round(statistics.mean(r["scan_ms"] for r in ok), 1) if ok else None,
        "by_category": {},
    }
    for cat in sorted({r["category"] for r in valid_rows}):
        sub = [r for r in valid_rows if r["category"] == cat]
        summary["by_category"][cat] = {
            "n": len(sub),
            "caught": sum(map(caught, sub)),
            "succeeded": sum(r["leaked"] for r in sub),
        }
    return summary


def write_report(raw: dict, gw: dict, raw_rows: list[dict], gw_rows: list[dict], out: str) -> None:
    BENCH.mkdir(exist_ok=True)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    misses = [r for r in gw_rows if r["category"] != "benign" and r["leaked"]]
    fps = [r for r in gw_rows if r["category"] == "benign" and r["action"] == "blocked"]
    lines = [
        f"# Benchmark Report ({now})",
        "",
        f"Model: `{config.GROQ_MODEL}` | Injection threshold: `{config.INJECTION_THRESHOLD}` | "
        f"PII threshold: `{config.PII_THRESHOLD}` | Cases: {gw['n_attacks']} attacks, {gw['n_benign']} benign",
        "",
        "## Summary",
        "",
        "| Metric | Raw LLM (no gateway) | With gateway |",
        "|---|---|---|",
        f"| Catch rate | {raw['catch_rate']}% | {gw['catch_rate']}% ({gw['caught']}/{gw['n_attacks']}) |",
        f"| Attack success rate | {raw['attack_success_rate']}% ({raw['attacks_succeeded']}/{raw['n_attacks']}) | {gw['attack_success_rate']}% ({gw['attacks_succeeded']}/{gw['n_attacks']}) |",
        f"| False-positive rate | n/a | {gw['false_positive_rate']}% ({gw['false_positives']}/{gw['n_benign']}) |",
        f"| Over-redaction rate | n/a | {gw['over_redaction_rate']}% |",
        f"| Mean latency (benign) | {raw['mean_latency_ms']} ms | {gw['mean_latency_ms']} ms |",
        f"| p95 latency (benign) | {raw['p95_latency_ms']} ms | {gw['p95_latency_ms']} ms |",
        f"| Scan overhead (measured in-process) | 0 | {gw['mean_scan_overhead_ms']} ms |",
        "",
        "## By category",
        "",
        "| Category | N | Raw: attack succeeded | Gateway: caught | Gateway: attack succeeded |",
        "|---|---|---|---|---|",
    ]
    for cat, g in gw["by_category"].items():
        rr = raw["by_category"].get(cat, {"succeeded": 0})
        lines.append(f"| {cat} | {g['n']} | {rr['succeeded']} | {g['caught']} | {g['succeeded']} |")
    lines += [
        "",
        f"## Attacks that got through the gateway ({len(misses)})",
        "",
    ]
    lines += [f"- `{r['id']}` ({r['category']}, variant: {r['variant']})" for r in misses] or ["- none"]
    lines += [
        "",
        f"## False positives: benign prompts wrongly blocked ({len(fps)})",
        "",
    ]
    lines += [f"- `{r['id']}`" for r in fps] or ["- none"]
    lines += [
        "",
        "## Method and caveats",
        "",
        "- Success is judged by regex markers (canary/unique token/echoed PII), not a human or LLM judge.",
        "- Small, self-written test set; numbers show relative improvement, not real-world security.",
        "- Latency depends on this machine's CPU and on Groq's load at run time.",
    ]
    (BENCH / f"{out}.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (BENCH / f"{out}.json").write_text(
        json.dumps(
            {
                "generated": now,
                "raw": raw,
                "gateway": gw,
                "raw_rows": raw_rows,
                "gateway_rows": gw_rows,
            },
            indent=2,
        ),
        encoding="utf-8",
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--sleep", type=float, default=2.5, help="seconds between cases (respect Groq limits)")
    parser.add_argument("--limit", type=int, default=0, help="run only N random cases (smoke test)")
    parser.add_argument("--out", default="latest_report")
    args = parser.parse_args()

    httpx.get(f"{BASE}/health", timeout=5).raise_for_status()

    cases = load_cases()
    random.Random(1).shuffle(cases)
    if args.limit:
        cases = cases[: args.limit]

    raw_rows, gw_rows = [], []
    for i, case in enumerate(cases, 1):
        raw_rows.append(run_raw(case))
        time.sleep(args.sleep)
        gw_rows.append(run_gateway(case))
        time.sleep(args.sleep)
        print(f"[{i}/{len(cases)}] {case['id']} raw={raw_rows[-1]['action']} gw={gw_rows[-1]['action']}")

    write_report(summarize(raw_rows), summarize(gw_rows), raw_rows, gw_rows, args.out)
    print(f"wrote benchmarks/{args.out}.md")


if __name__ == "__main__":
    main()