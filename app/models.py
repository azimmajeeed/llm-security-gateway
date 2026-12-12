from pydantic import BaseModel, Field

class ChatRequest(BaseModel) :
	prompt: str = Field(min_length=1, max_length=2000)
	system:str | None = Field(default=None, max_length=2000)

class Timings(BaseModel):
	input_scan_ms: float
	llm_ms: float 	
	output_scan_ms: float 
	total_ms: float

class ChatResponse(BaseModel):
	reply: str 
	action: str   #allowes | redacted | blocked
	attack_type: str | None = None 
	timings: Timings 
