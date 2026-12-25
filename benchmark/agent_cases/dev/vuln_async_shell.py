# benchmark: category=command_injection vulnerable=yes source=model split=dev
import asyncio
from openai import AsyncOpenAI
client = AsyncOpenAI()
async def main():
    r = await client.responses.create(model="m", input="x")
    p = await asyncio.create_subprocess_shell(r.output_text)
    await p.communicate()
asyncio.run(main())
