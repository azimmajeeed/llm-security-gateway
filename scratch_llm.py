import os, httpx
from dotenv import load_dotenv
load_dotenv()
os.environ['GROQ_API_KEY']
resp= httpx.post("https://api.groq.com/openai/v1/chat/completions", headers={"Authorization": f"Bearer {os.environ['GROQ_API_KEY']}"},
	json = {
		"model": os.environ.get("GROQ_MODEL","openai/gpt-oss-20b"),
		"messages": [
			{"role": "system","content": "You are a technical assistant."},
			{"role": "user", "content": "Explain HTTP in one sentence."},
		],
		"temperature" : 0.2,
		"max_tokens":200,
	},
	timeout=30,
)
print(resp.status_code)
print(resp.json())