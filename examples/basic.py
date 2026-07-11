from fetchseal import fetch

artifact = fetch("https://example.com")
print(artifact.render_markdown(with_citations=True))
artifact.verify()
