"""Stateless DuckDuckGo search crawler with configurable or unlimited depth.

Supports:
1. Primary endpoint: https://html.duckduckgo.com/html/ (requests later pages
   using the VQD token and a calculated result offset).
2. Fallback: https://lite.duckduckgo.com/lite/, only if the first HTML page
   fails or cannot be parsed. Rate limits and challenges stop the crawl.
"""

from __future__ import annotations

import random
import time
from dataclasses import dataclass, asdict
from typing import Callable, Dict, List, Optional
from urllib.parse import parse_qs, urldefrag, urlencode, urljoin, urlsplit

import requests
from bs4 import BeautifulSoup


USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:132.0) Gecko/20100101 Firefox/132.0",
]


@dataclass
class DDGResult:
    url: str
    domain: str
    title: str
    snippet: str
    query: str
    page: int
    position: int

    def to_dict(self) -> Dict:
        return asdict(self)


class DuckDuckGoCrawler:
    """Collect organic result URLs from DuckDuckGo HTML & Lite search pages."""

    HTML_ENDPOINT = "https://html.duckduckgo.com/html/"
    LITE_ENDPOINT = "https://lite.duckduckgo.com/lite/"

    def __init__(
        self,
        region: str = "wt-wt",
        timeout: float = 9.0,
        delay_range: tuple[float, float] = (0.35, 0.75),
    ) -> None:
        self.region = region
        self.timeout = timeout
        self.delay_range = delay_range
        self.session = requests.Session()
        self._rotate_headers(self.HTML_ENDPOINT)

    def _rotate_headers(self, referer: str) -> None:
        parts = urlsplit(referer)
        self.session.headers.update(
            {
                "User-Agent": random.choice(USER_AGENTS),
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Accept-Language": "en-US,en;q=0.8",
                "Content-Type": "application/x-www-form-urlencoded",
                "Referer": f"{parts.scheme}://{parts.netloc}/",
                "Sec-Fetch-Dest": "document",
                "Sec-Fetch-Mode": "navigate",
                "Sec-Fetch-Site": "same-origin",
                "Sec-Fetch-User": "?1",
            }
        )

    @staticmethod
    def unwrap_result_url(href: str, base_url: str = HTML_ENDPOINT) -> Optional[str]:
        """Resolve a DDG redirect URL (uddg=) to its original destination."""
        if not href:
            return None

        url = urljoin(base_url, href)
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()

        if host == "duckduckgo.com" or host.endswith(".duckduckgo.com"):
            target = parse_qs(parts.query).get("uddg")
            if not target:
                return None
            url = target[0]

        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.netloc:
            return None

        return urldefrag(url).url

    @staticmethod
    def _extract_domain(url: str) -> str:
        host = (urlsplit(url).hostname or "").lower()
        return host[4:] if host.startswith("www.") else host

    @staticmethod
    def _extract_next_form_data(soup: BeautifulSoup, is_lite: bool) -> Optional[Dict[str, str]]:
        """HTML: return the VQD token. Lite: return the 'Next' form inputs."""
        if not is_lite:
            vqd_input = soup.select_one('input[name="vqd"]')
            if vqd_input and vqd_input.get("value"):
                return {"vqd": vqd_input["value"]}
            return None

        for form in soup.find_all("form"):
            submit = form.find("input", attrs={"type": "submit"})
            val = (submit.get("value") or "").lower() if submit else ""
            if "next" in val:
                data: Dict[str, str] = {}
                for inp in form.find_all("input"):
                    name = inp.get("name")
                    if name:
                        data[name] = inp.get("value", "")
                if data:
                    return data
        return None

    def _parse_html_page(self, soup: BeautifulSoup, base_url: str) -> List[tuple[str, str, str]]:
        links_div = soup.find("div", id="links")
        if not links_div:
            return []
        blocks = [
            div
            for div in links_div.select("div.web-result")
            if "result--ad" not in (div.get("class") or [])
        ]
        parsed: List[tuple[str, str, str]] = []
        for block in blocks:
            a_tag = block.select_one("h2 a") or block.select_one("a.result__a")
            if not a_tag or not a_tag.get("href"):
                continue
            resolved = self.unwrap_result_url(a_tag["href"], base_url)
            if not resolved:
                continue
            title = " ".join(a_tag.get_text(" ", strip=True).split())
            snippet_el = block.select_one(".result__snippet")
            snippet = " ".join(snippet_el.get_text(" ", strip=True).split()) if snippet_el else ""
            parsed.append((resolved, title, snippet))
        return parsed

    def _parse_lite_page(self, soup: BeautifulSoup, base_url: str) -> List[tuple[str, str, str]]:
        parsed: List[tuple[str, str, str]] = []
        for a_tag in soup.select("a.result-link"):
            href = a_tag.get("href")
            if not href:
                continue
            resolved = self.unwrap_result_url(href, base_url)
            if not resolved:
                continue
            title = " ".join(a_tag.get_text(" ", strip=True).split())
            snippet = ""
            tr = a_tag.find_parent("tr")
            if tr:
                next_tr = tr.find_next_sibling("tr")
                if next_tr:
                    snip_td = next_tr.select_one("td.result-snippet")
                    if snip_td:
                        snippet = " ".join(snip_td.get_text(" ", strip=True).split())
            parsed.append((resolved, title, snippet))
        return parsed

    def crawl_query(
        self,
        query: str,
        max_pages: int = 5,
        max_results: int = 0,
        on_page: Optional[Callable[[int, int, int], None]] = None,
    ) -> Dict:
        """Crawl DuckDuckGo up to `max_pages` (0 = unlimited).

        A page is counted only if it adds at least one new URL.
        """
        query = (query or "").strip()
        if not query:
            raise ValueError("Search query cannot be empty.")
        if len(query) >= 500:
            query = query[:495].strip()

        max_pages = max(0, int(max_pages))
        max_results = max(0, int(max_results))
        seen_urls: set[str] = set()
        seen_fingerprints: set[tuple[str, ...]] = set()
        results: List[DDGResult] = []
        stop_reason = "completed"
        pages_crawled = 0

        use_lite = False
        endpoint = self.HTML_ENDPOINT
        self._rotate_headers(endpoint)
        form_data: Dict[str, str] = {"q": query, "b": "", "kl": self.region}

        def switch_to_lite() -> None:
            nonlocal use_lite, endpoint, form_data
            use_lite = True
            endpoint = self.LITE_ENDPOINT
            self._rotate_headers(endpoint)
            form_data = {"q": query, "kl": self.region}
            time.sleep(0.6)

        while True:
            page = pages_crawled + 1
            if page > 1:
                time.sleep(random.uniform(*self.delay_range))
            can_fall_back = page == 1 and not use_lite

            try:
                resp = self.session.post(
                    endpoint,
                    data=urlencode(form_data),
                    timeout=self.timeout,
                )
            except requests.RequestException as exc:
                if can_fall_back:
                    switch_to_lite()
                    continue
                stop_reason = f"network_error: {exc}"
                break

            # DuckDuckGo is restricting us: stop, do not try another endpoint.
            if resp.status_code in (202, 403, 429):
                stop_reason = f"rate_limited_http_{resp.status_code}"
                break
            if resp.status_code >= 400:
                if can_fall_back:
                    switch_to_lite()
                    continue
                stop_reason = f"http_error_{resp.status_code}"
                break

            soup = BeautifulSoup(resp.text, "lxml")
            if soup.find("form", id="challenge-form"):
                stop_reason = "challenge_page"
                break

            parsed_blocks = (
                self._parse_lite_page(soup, resp.url)
                if use_lite
                else self._parse_html_page(soup, resp.url)
            )

            if not parsed_blocks:
                if can_fall_back:
                    switch_to_lite()
                    continue
                stop_reason = "no_more_results"
                break

            fingerprint = tuple(u for u, _, _ in parsed_blocks)
            if fingerprint in seen_fingerprints:
                stop_reason = "repeated_page"
                break
            seen_fingerprints.add(fingerprint)

            new_on_page = 0
            for url, title, snippet in parsed_blocks:
                if url in seen_urls:
                    continue
                seen_urls.add(url)
                new_on_page += 1
                results.append(
                    DDGResult(
                        url=url,
                        domain=self._extract_domain(url),
                        title=title,
                        snippet=snippet,
                        query=query,
                        page=page,
                        position=len(results) + 1,
                    )
                )
                if max_results and len(results) >= max_results:
                    break

            if not new_on_page:
                stop_reason = "no_new_results"
                break
            pages_crawled = page

            if on_page:
                on_page(page, new_on_page, len(results))

            if max_results and len(results) >= max_results:
                stop_reason = "max_results_reached"
                break

            if max_pages and pages_crawled >= max_pages:
                stop_reason = "max_pages_reached"
                break

            next_data = self._extract_next_form_data(soup, is_lite=use_lite)
            if not next_data:
                stop_reason = "no_next_page_form"
                break

            if use_lite:
                form_data = next_data
            else:
                # Same pagination method as the Scrapy spider: offsets 10, 25, 40...
                offset = 10 + (page - 1) * 15
                form_data = {
                    "q": query,
                    "nextParams": "",
                    "api": "d.js",
                    "o": "json",
                    "v": "l",
                    "dc": str(offset + 1),
                    "s": str(offset),
                    "vqd": next_data["vqd"],
                    "kl": self.region,
                }

        return {
            "query": query,
            "pages_crawled": pages_crawled,
            "stop_reason": stop_reason,
            "endpoint_used": "lite" if use_lite else "html",
            "results": [r.to_dict() for r in results],
        }


def build_phishing_dork_queries(brand: str, registered_domain: str = "") -> List[str]:
    """Generate targeted DuckDuckGo search queries to uncover lookalike & phishing pages."""
    clean_brand = brand.strip()
    excl = f" -site:{registered_domain}" if registered_domain else ""
    return [
        f'"{clean_brand}" (login OR signin OR verify OR account){excl}',
        f'"{clean_brand}" (secure OR update OR billing OR support){excl}',
    ]


def resolve_brand_official_domain(brand_query: str) -> str:
    """Best-effort lookup of a brand's official domain from DuckDuckGo page 1."""
    clean = (brand_query or "").strip()
    if not clean:
        return ""
    tokens = [t.lower() for t in clean.split() if len(t) >= 2]
    try:
        crawler = DuckDuckGoCrawler(timeout=5.0, delay_range=(0.1, 0.2))
        res = crawler.crawl_query(f"{clean} official website", max_pages=1, max_results=5)
        for item in res.get("results", []):
            dom = (item.get("domain") or "").lower()
            if not dom:
                continue
            if any(tok in dom for tok in tokens):
                return dom
        if res.get("results"):
            return (res["results"][0].get("domain") or "").lower()
    except Exception:
        pass
    return ""
