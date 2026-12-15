"""Check the gzip budget of assets requested by the dashboard's initial HTML."""
import gzip
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit


class EntryAssets(HTMLParser):
    def __init__(self):
        super().__init__()
        self.urls = set()

    def handle_starttag(self, tag, attrs):
        fields = dict(attrs)
        if tag == "script" and fields.get("src"):
            self.urls.add(fields["src"])
        if tag == "link" and fields.get("rel") in {"stylesheet", "modulepreload"}:
            self.urls.add(fields["href"])


def check(dist):
    parser = EntryAssets()
    parser.feed((dist / "index.html").read_text(encoding="utf-8"))
    parser.close()
    sizes = {}
    for url in sorted(parser.urls):
        parts = urlsplit(url)
        path = (dist / parts.path.lstrip("/")).resolve()
        if parts.scheme or parts.netloc or not path.is_relative_to(dist.resolve()):
            raise SystemExit(f"Unexpected dashboard asset: {url}")
        sizes[path] = len(gzip.compress(path.read_bytes(), compresslevel=9, mtime=0))
    if not {".js", ".css"}.issubset(path.suffix for path in sizes):
        raise SystemExit("Expected both JS and CSS in the dashboard entry page")
    total = sum(sizes.values())
    print(f"Dashboard entry assets: {total / 1024:.2f} KiB gzip (120 KiB limit)")
    if total > 120 * 1024:
        raise SystemExit("Dashboard entry assets exceed the budget")


if __name__ == "__main__":
    check(Path(__file__).resolve().parents[1] / "ui" / "dist")
