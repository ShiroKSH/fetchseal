from pathlib import Path

from fetchseal import Client

cache = Path(".fetchseal")
with Client(cache_dir=cache) as client:
    captured = client.fetch("https://example.com", record=True)
    replayed = client.replay(captured.capture_id)

assert captured == replayed
