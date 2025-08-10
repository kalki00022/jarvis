import time
from urllib.parse import urljoin, urlparse
import httpx
from bs4 import BeautifulSoup
from .config import settings


def is_same_domain(base_url: str, url: str) -> bool:
    return (urlparse(url).hostname or "").endswith(urlparse(base_url).hostname or "")


def fetch_robots(base_url: str) -> set[str]:
    if not settings.robots_respect:
        return set()
    try:
        robots_url = urljoin(base_url, "/robots.txt")
        r = httpx.get(robots_url, timeout=10)
        disallow = set()
        if r.status_code == 200:
            for line in r.text.splitlines():
                line = line.strip()
                if line.lower().startswith("disallow:"):
                    path = line.split(":", 1)[1].strip()
                    disallow.add(path)
        return disallow
    except Exception:
        return set()


def crawl(base_url: str, max_pages: int | None = None, max_depth: int | None = None) -> list[str]:
    max_pages = max_pages or settings.crawl_max_pages
    max_depth = max_depth or settings.crawl_max_depth

    visited: set[str] = set()
    to_visit: list[tuple[str, int]] = [(base_url, 0)]
    disallow = fetch_robots(base_url)
    urls: list[str] = []

    client = httpx.Client(timeout=settings.requests_timeout_seconds, follow_redirects=True)
    try:
        while to_visit and len(urls) < max_pages:
            url, depth = to_visit.pop(0)
            if url in visited or depth > max_depth:
                continue
            visited.add(url)

            try:
                if any(urlparse(url).path.startswith(d) for d in disallow):
                    continue
                r = client.get(url)
                if r.status_code >= 400:
                    continue
                urls.append(url)
                soup = BeautifulSoup(r.text, 'html.parser')
                for a in soup.find_all('a', href=True):
                    next_url = urljoin(url, a['href'])
                    if is_same_domain(base_url, next_url) and next_url not in visited:
                        to_visit.append((next_url, depth + 1))
                time.sleep(max(0.0, 1.0 / max(settings.rate_limit_rps, 1)))
            except Exception:
                continue
    finally:
        client.close()
    return urls