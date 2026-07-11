import asyncio

from fetchseal import async_fetch


async def main() -> None:
    artifact = await async_fetch("https://example.com")
    print(artifact.content.text)


asyncio.run(main())
