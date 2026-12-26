# benchmark: category=command_injection vulnerable=yes source=model split=holdout
import asyncio, subprocess
from agents import Agent, Runner
agent = Agent(name="ops", instructions="Answer with one shell command")
async def main():
    result = await Runner.run(agent, "clean temp files")
    subprocess.call(result.final_output, shell=True)
asyncio.run(main())
