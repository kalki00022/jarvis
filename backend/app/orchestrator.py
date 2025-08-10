from typing import List
from .crawler import crawl


def plan_targets(base_url: str) -> List[str]:
    # For now, return base + crawled URLs
    urls = [base_url]
    crawled = crawl(base_url)
    for u in crawled:
        if u not in urls:
            urls.append(u)
    return urls[:200]