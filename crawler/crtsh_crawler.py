"""Certificate Transparency (crt.sh) lookalike & subdomain discovery."""

from __future__ import annotations

from typing import List, Set
import requests


def fetch_crtsh_domains(brand: str, registered_domain: str, max_results: int = 25, timeout: float = 6.0) -> List[str]:
    """Query crt.sh JSON API for certificates matching the brand name."""
    if not brand or len(brand) < 3:
        return []

    url = f"https://crt.sh/?q=%25{brand}%25&output=json"
    try:
        resp = requests.get(
            url,
            timeout=timeout,
            headers={"User-Agent": "WebCrawler/2.0 (CT-Monitor)"},
        )
        if resp.status_code != 200:
            return []
        data = resp.json()
    except Exception:
        return []

    seen: Set[str] = set()
    results: List[str] = []
    for entry in data:
        name_val = entry.get("name_value") or ""
        for raw in name_val.splitlines():
            dom = raw.strip().lower().lstrip("*.")
            if not dom or " " in dom or "." not in dom:
                continue
            if dom == registered_domain or dom == f"www.{registered_domain}":
                continue
            if dom not in seen:
                seen.add(dom)
                results.append(dom)
                if len(results) >= max_results:
                    return results
    return results
