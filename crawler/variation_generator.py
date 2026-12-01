"""Smart domain variation generator (combosquatting, typosquatting, homoglyphs, TLD swaps)
with concurrent DNS A-record resolution."""

from __future__ import annotations

import concurrent.futures
import re
from typing import Dict, List, Tuple
from urllib.parse import urlsplit

import dns.resolver

try:
    import tldextract

    _EXTRACTOR = tldextract.TLDExtract(cache_dir="/tmp/tldextract_cache")
except Exception:
    _EXTRACTOR = None


def extract_domain_parts(domain_or_url: str) -> Tuple[str, str, str]:
    """Return (subdomain, domain_label, suffix) safely in read-only environments."""
    cleaned = domain_or_url.strip().lower()
    if "://" in cleaned:
        cleaned = urlsplit(cleaned).hostname or cleaned
    cleaned = cleaned.split(":")[0].strip(".")
    if cleaned.startswith("www."):
        cleaned = cleaned[4:]

    if " " in cleaned or "." not in cleaned:
        slug = re.sub(r"[^a-z0-9-]+", "", cleaned.replace(" ", ""))
        return "", slug, ""

    if _EXTRACTOR is not None:
        parts = _EXTRACTOR(cleaned)
        return parts.subdomain, parts.domain, parts.suffix

    segs = cleaned.split(".")
    if len(segs) >= 2:
        return ".".join(segs[:-2]), segs[-2], segs[-1]
    return "", cleaned, ""


def brand_to_slugs(brand_input: str) -> List[str]:
    """Convert a free-text brand like 'sbi bank' into clean DNS-safe brand slugs."""
    tokens = [re.sub(r"[^a-z0-9]", "", t.lower()) for t in brand_input.split()]
    tokens = [t for t in tokens if len(t) >= 2]
    if not tokens:
        return []

    slugs: List[str] = []
    joined = "".join(tokens)
    hyphenated = "-".join(tokens)
    for cand in (joined, hyphenated, tokens[0]):
        if cand and cand not in slugs:
            slugs.append(cand)
    return slugs


COMBO_PREFIXES = [
    "login",
    "signin",
    "verify",
    "secure",
    "account",
    "auth",
    "sso",
    "portal",
    "support",
    "update",
    "billing",
    "my",
]

COMBO_SUFFIXES = [
    "login",
    "signin",
    "verify",
    "secure",
    "account",
    "auth",
    "support",
    "portal",
    "help",
    "online",
]

ALT_TLDS = ["com", "net", "org", "info", "biz", "co", "io", "app", "xyz", "online", "site", "in", "co.in"]

HOMOGLYPHS = {
    "o": ["0"],
    "l": ["1", "i"],
    "i": ["1", "l"],
    "e": ["3"],
    "s": ["5"],
    "m": ["rn"],
    "w": ["vv"],
    "d": ["cl"],
}


def generate_domain_variations(target_domain: str, max_candidates: int = 85) -> List[Dict[str, str]]:
    """Generate prioritized phishing/typosquatting domain variations with technique labels.
    Supports both full domains (e.g. paypal.com) and free-text brand names (e.g. sbi bank).
    """
    raw = target_domain.strip().lower()
    if " " in raw or "." not in raw:
        slugs = brand_to_slugs(raw)
        if not slugs:
            return []
        brand = slugs[0]
        suffix = "com"
        registered = ""
    else:
        _, brand, suffix = extract_domain_parts(raw)
        if not brand:
            return []
        suffix = suffix or "com"
        registered = f"{brand}.{suffix}"

    candidates: Dict[str, str] = {}

    def add(dom: str, technique: str) -> None:
        dom = dom.lower().strip(".")
        if dom and dom != registered and dom not in candidates:
            candidates[dom] = technique

    # 1. Combosquatting prefixes & suffixes
    for kw in COMBO_PREFIXES:
        add(f"{kw}-{brand}.{suffix}", f"combosquat_prefix:{kw}")
        add(f"{kw}{brand}.{suffix}", f"combosquat_prefix:{kw}")
        if registered:
            add(f"{kw}.{registered}", f"subdomain_lure:{kw}")

    for kw in COMBO_SUFFIXES:
        add(f"{brand}-{kw}.{suffix}", f"combosquat_suffix:{kw}")
        add(f"{brand}{kw}.{suffix}", f"combosquat_suffix:{kw}")

    # 2. TLD swaps
    for tld in ALT_TLDS:
        if tld != suffix or not registered:
            add(f"{brand}.{tld}", f"tld_swap:.{tld}")

    # 3. Typosquatting (omission, transposition, doubling)
    if len(brand) >= 4:
        for i in range(len(brand)):
            omitted = brand[:i] + brand[i + 1 :]
            if len(omitted) >= 3:
                add(f"{omitted}.{suffix}", "typosquat_omission")
            add(f"{brand[:i]}{brand[i]}{brand[i:]}.{suffix}", "typosquat_repetition")

        for i in range(len(brand) - 1):
            if brand[i] != brand[i + 1]:
                swapped = brand[:i] + brand[i + 1] + brand[i] + brand[i + 2 :]
                add(f"{swapped}.{suffix}", "typosquat_transposition")

    # 4. Homoglyphs (1-char substitution)
    for i, ch in enumerate(brand):
        for rep in HOMOGLYPHS.get(ch, []):
            homo = brand[:i] + rep + brand[i + 1 :]
            add(f"{homo}.{suffix}", f"homoglyph:{ch}->{rep}")

    items = [{"domain": d, "technique": t} for d, t in candidates.items()]
    return items[:max_candidates]


def resolve_live_domains(
    candidates: List[Dict[str, str]],
    max_workers: int = 16,
    dns_timeout: float = 2.0,
) -> List[Dict[str, str]]:
    """Concurrently check DNS A records for generated domain variations."""
    resolver = dns.resolver.Resolver(configure=True)
    resolver.timeout = dns_timeout
    resolver.lifetime = dns_timeout

    def check_one(item: Dict[str, str]) -> Dict[str, str] | None:
        dom = item["domain"]
        try:
            answers = resolver.resolve(dom, "A")
            ips = [str(r) for r in answers]
            if ips:
                return {**item, "resolved_ips": ips}
        except Exception:
            return None
        return None

    live: List[Dict[str, str]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = [executor.submit(check_one, c) for c in candidates]
        for fut in concurrent.futures.as_completed(futures):
            res = fut.result()
            if res is not None:
                live.append(res)
    return live
