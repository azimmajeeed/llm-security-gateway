import time 
import httpx 
from app import config

GROQ_URL ="https://api.groq.com/openai/v1/chat/completions"

class LLMError(Exception):
	pass

def call_llm(prompt: str, system: str | None = None) -> tuple[str, float]:
	"""Returns (reply_text, latency_ms)."""
	messages = []
	if system:
		messages.append({"role": "user", "content": prompt})
	messages.append({"role": "user", "content": prompt})

	t0 = time.perf_counter()
	try:
		r = httpx.post(
			GROQ_URL,
			headers = {"Authorization": f"Bearer {config.GROQ_API_KEY}"},
			json = {"model": config.GROQ_MODEL, "messages" : messages,
				"temperature": 0.2, "max_tokens": 400},
			timeout=30,
		)
		r.raise_for_status()
		text = r.json()["choices"][0]["message"]["content"]
	except (httpx.HTTPError, KeyError, ValueError) as e:
		raise LLMError(str(e)) from e
	return text, (time.perf_counter() -t0)*1000