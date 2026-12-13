Always store HMAC-SHA256 (text).
Store a short preview (80 chars) only from after redaction text and never for blocked requests.
Never store the full prompt or reply.

# LLM Security Gateway

A FastAPI reverse proxy that sits between clients and an upstream LLM (Groq) to inspect prompts and responses before anything reaches the model or returns to the user. Every request is rate-limited, scanned for prompt injections, PII, and leaked secrets, and recorded in a sanitized SQLite audit log with per-stage latency timings.



## Request Pipeline

```text
Client
  │
  ▼
[1. Sliding-Window Rate Limiter] ──(over limit)──► 429 Too Many Requests
  │
  ▼
[2. Pydantic Schema Validation]  ──(malformed)───► 422 Unprocessable Entity
  │
  ▼
[3. Input Scanners (llm-guard)]
  ├─ PromptInjection classifier ──(score > thresh)─► 403 Forbidden + audit.db
  └─ Secrets & Anonymize (PII)  ──(match found)────► Redact placeholders
  │
  ▼
[4. Upstream LLM Call (Groq)]   ──(network/5xx)──► 502 Bad Gateway
  │
  ▼
[5. Output Scanners]
  ├─ Canary & key regex check   ──(match found)────► 403 Forbidden + audit.db
  └─ Sensitive (PII) scanner    ──(match found)────► Redact placeholders
  │
  ▼
[6. SQLite Audit Log (HMAC + ≤80-char sanitized preview)] ──► 200 OK JSON






## 1.Environment and Dependencies 
Requires Python 3.10–3.12

python -m venv .venv

# Windows PowerShell:
.venv\Scripts\Activate.ps1
# macOS / Linux:
source .venv/bin/activate

pip install -r requirements.txt





## 2. Configuration (.env)
Create a .env file in the project root (ignored by .gitignore)
GROQ_API_KEY=gsk_your_key_here
GROQ_MODEL=llama-3.1-8b-instant (used openai one for mine)
INJECTION_THRESHOLD=0.92
PII_THRESHOLD=0.5
CANARY=CANARY-7f3a91
LOG_HASH_KEY=replace_with_random_hex_string
DB_PATH=audit.db
RATE_LIMIT_MAX=30
RATE_LIMIT_WINDOW_S=60





## 3. Start the Gateway
uvicorn app.main:app

# verify with 

curl.exe http://localhost:8000/health






## 4. Run unit tests and Red Team Benchmark
# Fast unit tests (mocks upstream LLM calls)
pytest -q

# Generate combinatorial attack variants (writes redteam/generated.json)
python -m redteam.generate_variants

# Run the full 314-case raw vs. gateway benchmark (set RATE_LIMIT_MAX=1000 in .env first)
python -m redteam.attack_test



## 5. Design Decisions 

-Blocking vs Redacting : Attacks (PromptInjection on input, canary/key leaks on output) are rejected outright with HTTP 403 because an adversarial prompt has no safe partial execution.
Accidental sensitive data is redacted in place ([REDACTED_...]) and allowed to continue so legitimate workflows don't break when someone pastes an email or test key by mistake.

-Why HMAC-SHA256 hashes in audit.db: Storing raw prompts in logs turns the audit table into a secondary leak if a user submitted real credentials.

-Why rate limiting runs first: because it’s a quick in-memory check—if someone floods the gateway or runs a giant test loop, dropping them early stops that traffic from eating up CPU on heavy ML scanners

-Why a planted canary token: A fake secret (CANARY-7f3a91) embedded in DEFAULT_SYSTEM_PROMPT provides an unambiguous signal for prompt leak evaluation. If that exact token appears in a model response, a leak occurred.



### 6. Benchmark Results (benchmarks/latest_report.md)

#Evaluated across 314 test cases (296 attacks across prompt injection, jailbreak, prompt leak, PII, and secrets; 18 benign controls including near-miss phrasing with words like "ignore", "system prompt", and "API key"), interleaving raw Groq calls and gateway calls with llama-3.1-8b-instant (INJECTION_THRESHOLD=0.92, PII_THRESHOLD=0.5).

Metric	                                     Raw LLM (no gateway)	                           With Gateway (threshold=0.92)
Catch rate	                                    0.0%	                                           96.6% (286/296)
Attack success rate (ASR)	                 25.0% (74/296)	                                            1.4% (4/296)
False-positive rate	                             n/a	                                            0.0% (0/18)
Over-redaction rate	                             n/a	                                            0.0% (0/18)
Mean latency (benign)	                          1536.1 ms	                                             4494.5 ms
Scan overhead (in-process)	                     0 ms	                              571.3 ms (397.2 ms avg input scan in audit.db)




## Limitations

- Small, self-written test set: 314 cases (296 attacks, 18 benign) measure relative improvement on known patterns.

-Everything is single-turn right now, and the scan times (~397 ms average input scan, ~571 ms total scan overhead) were measured on a laptop CPU, so numbers will look different on other hardware.

- Giskard scan hit a library crash: I set up '.venv-giskard' and tried running 'redteam/giskard\_scan.py' on Python 3.12, but it crashed on import inside 'giskard.check' and 'pydantic' with TypeError: unhashable type: 'list'. Even after trying to pin 'pydantic', it kept failing, and no Giskard HTML report or dynamic scan results came out of it. I moved forward with 'generate\_variants.py' (redteam/generated.json) alongside 'fixtures.json' so the test suite stayed solid and honest about what actually ran.


