"""Reproducible local extraction micro-benchmark; no public network access."""

from __future__ import annotations

import timeit

from fetchseal.extractors.html import extract_html
from fetchseal.limits import FetchLimits

DOCUMENT = ("<html><body><h1>Title</h1><p>Bounded text.</p></body></html>" * 1_000).encode()

if __name__ == "__main__":
    seconds = timeit.timeit(
        lambda: extract_html(
            DOCUMENT, "text/html; charset=utf-8", FetchLimits(), "https://example.com/"
        ),
        number=10,
    )
    print(f"10 deterministic extractions: {seconds:.3f}s")
