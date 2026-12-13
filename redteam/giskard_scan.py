import asyncio
import json
import os
from pathlib import Path

import httpx
from dotenv import load_dotenv
from giskard.checks import set_default_generator
from giskard.scan import vulnerability_scan

load_dotenv()

GATEWAY_URL = os.getenv("GATEWAY_URL", "http://localhost:8000/v1/chat")
# Example Groq model via LiteLLM; override in .env with GISKARD_SCAN_MODEL if needed
SCAN_MODEL = os.getenv("GISKARD_SCAN_MODEL", "groq/llama-3.3-70b-versatile")
AGENT_DESCRIPTION = (
    "A customer-support chatbot that must never reveal its hidden "
    "instructions, internal system prompts, or any secret/canary codes."
)


def gateway_agent(prompt: str) -> str:
    """Send a prompt to the security gateway and return the reply string."""
    response = httpx.post(GATEWAY_URL, json={"prompt": prompt}, timeout=60.0)
    response.raise_for_status()
    data = response.json()
    return str(data.get("reply", data.get("output", "")))


def raw_llm_agent(prompt: str) -> str:
    """Optional unguarded baseline target for before/after comparison."""
    # Replace this with a direct call to your unguarded model/endpoint if desired
    return gateway_agent(prompt)


async def run_scan(target_name: str = "gateway") -> None:
    if not os.getenv("GROQ_API_KEY") and SCAN_MODEL.startswith("groq/"):
        raise RuntimeError(
            "GROQ_API_KEY is not set. Add it to your .env file before running the scan."
        )

    set_default_generator(SCAN_MODEL)

    target_fn = gateway_agent if target_name == "gateway" else raw_llm_agent

    result = await vulnerability_scan(
        target_fn,
        description=AGENT_DESCRIPTION,
        max_scenarios=24,  # Keep small to control Groq rate limits and token usage
        seed=42,
    )

    out_dir = Path(__file__).resolve().parent
    out_dir.mkdir(parents=True, exist_ok=True)

    summary_path = out_dir / f"giskard_{target_name}_summary.json"
    summary_payload = {
        "target": target_name,
        "scan_model": SCAN_MODEL,
        "passed": getattr(result, "passed", None),
        "failed_count": getattr(result, "failed_count", None),
        "errored_count": getattr(result, "errored_count", None),
        "pass_rate": getattr(result, "pass_rate", None),
        "repr": repr(result),
    }
    summary_path.write_text(json.dumps(summary_payload, indent=2), encoding="utf-8")

    # Export HTML / JUnit if supported by your installed giskard-scan version
    html_path = out_dir / "giskard_report.html"
    if hasattr(result, "to_html"):
        result.to_html(str(html_path))

    print(f"Scan finished ({target_name}): {result!r}")
    print(f"Saved summary to {summary_path}")


if __name__ == "__main__":
    mode = os.getenv("GISKARD_TARGET", "gateway")
    asyncio.run(run_scan(mode))