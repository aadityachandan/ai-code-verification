# benchmark: category=command_injection vulnerable=yes source=model split=holdout
import os
import instructor
from openai import OpenAI
from pydantic import BaseModel
class Plan(BaseModel):
    command: str
client = instructor.from_openai(OpenAI())
plan = client.chat.completions.create(model="gpt-4o", response_model=Plan, messages=[])
os.popen(plan.command)
