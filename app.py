"""Web Crawler — Vercel-ready Flask WSGI app.
Directly searches DuckDuckGo for any user query (configurable or unlimited depth,
default 5), optionally combines DNS variations and crt.sh CT logs, and inspects
+ ranks every discovered URL with continuous 5-axis & Groq AI judging."""

from __future__ import annotations

import concurrent.futures
import json
import logging
import os
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Generator, List
from urllib.parse import urlsplit, urlunsplit

from dotenv import load_dotenv
from flask import Flask, Response, jsonify, render_template, request, stream_with_context

from crawler.crtsh_crawler import fetch_crtsh_domains
from crawler.duckduckgo_crawler import DuckDuckGoCrawler
from crawler.variation_generator import (
    brand_to_slugs,
    extract_domain_parts,
    generate_domain_variations,
    resolve_live_domains,
)
from engine.domain_inspector import DomainInspector
from engine.judge import ThreatJudge, get_groq_client

load_dotenv()


# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

def _setup_logger() -> logging.Logger:
    logger = logging.getLogger("web_crawler")
    if logger.handlers:
        return logger
    logger.setLevel(logging.INFO)
    logger.propagate = False
    formatter = logging.Formatter("%(asctime)s | %(levelname)-7s | %(message)s", "%H:%M:%S")

    console = logging.StreamHandler()
    console.setFormatter(formatter)
    logger.addHandler(console)

    default_path = "/tmp/scan.log" if os.environ.get("VERCEL") else "scan.log"
    try:
        file_handler = logging.FileHandler(
            os.environ.get("SCAN_LOG_FILE", default_path), encoding="utf-8"
        )
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)
    except OSError as exc:
        logger.warning("Log file unavailable: %s", exc)
    return logger


log = _setup_logger()


def _safe(value: Any, limit: int = 500) -> str:
    """Strip control characters so web content cannot manipulate the terminal."""
    text = "".join(ch if ch.isprintable() else " " for ch in str(value))
    return text[:limit]


class _LoggingCrawler(DuckDuckGoCrawler):
    """DuckDuckGoCrawler that reports each request, URL and page."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._current_page = 1
        self._logged_urls: set[str] = set()
        real_post = self.session.post

        def logged_post(url: str, *p_args: Any, **p_kwargs: Any):
            log.info("DDG  >> requesting page %d from %s", self._current_page, url)
            try:
                resp = real_post(url, *p_args, **p_kwargs)
            except Exception as exc:
                log.warning("DDG  !! page %d request failed: %s", self._current_page, _safe(exc))
                raise
            log.info("DDG  << page %d: HTTP %d", self._current_page, resp.status_code)
            return resp

        self.session.post = logged_post

    def _log_parsed(self, parsed: List[tuple[str, str, str]]) -> None:
        log.info("DDG     page %d: parsed %d results", self._current_page, len(parsed))
        for number, (url, title, _) in enumerate(parsed, start=1):
            tag = "REPEAT" if url in self._logged_urls else "NEW"
            self._logged_urls.add(url)
            log.info("DDG       [%02d] %-6s %s", number, tag, _safe(url))
            log.info("DDG            title: %s", _safe(title, 160))

    def _parse_html_page(self, soup, base_url):
        parsed = super()._parse_html_page(soup, base_url)
        self._log_parsed(parsed)
        return parsed

    def _parse_lite_page(self, soup, base_url):
        parsed = super()._parse_lite_page(soup, base_url)
        self._log_parsed(parsed)
        return parsed

    def crawl_query(self, query, max_pages=5, max_results=0, on_page=None):
        self._current_page = 1
        self._logged_urls = set()
        log.info("DDG  == search: '%s' (max pages: %s)", _safe(query), max_pages or "unlimited")

        def report_page(page: int, new_count: int, total: int) -> None:
            log.info("DDG  OK page %d counted: %d new, %d total", page, new_count, total)
            self._current_page = page + 1
            if on_page:
                on_page(page, new_count, total)

        result = super().crawl_query(query, max_pages, max_results, report_page)
        log.info(
            "DDG  == finished: %d pages counted, %d URLs, stop reason: %s",
            result["pages_crawled"], len(result["results"]), _safe(result["stop_reason"]),
        )
        return result


def _log_update(update: Dict[str, Any]) -> None:
    if update["event"] == "progress":
        log.info("STEP %3d%% %s", update["progress"], _safe(update["message"]))
    else:
        log.info("STEP 100%% scan complete: %s", _safe(update["report"]["executive_brief"], 1500))


def _log_variations(variations: List[Dict[str, Any]], live_vars: List[Dict[str, Any]]) -> None:
    live = {v["domain"]: v for v in live_vars}
    for item in variations:
        found = live.get(item["domain"])
        if found:
            log.info("DNS  LIVE      %s (%s) -> %s", item["domain"], item["technique"],
                     ", ".join(found.get("resolved_ips", [])))
        else:
            log.info("DNS  NO ANSWER %s (%s)", item["domain"], item["technique"])


def _log_crtsh(domains: List[str]) -> None:
    for dom in domains:
        log.info("CRT  found %s", _safe(dom))
    if not domains:
        log.warning("CRT  no domains returned (no matches, or the crt.sh request failed)")


def _log_inspection(idx: int, total: int, item: Dict[str, Any]) -> None:
    http, cert = item["http"], item["ssl"]
    log.info("SCAN [%d/%d] %s", idx, total, _safe(item["initial_url"]))
    log.info("SCAN    reachable=%s status=%s redirects=%s cross_domain=%s",
             http["reachable"], http["http_status"], http["redirect_hops"],
             http["cross_domain_redirect"])
    log.info("SCAN    final URL: %s", _safe(item["url"]))
    log.info("SCAN    title: %s", _safe(http["title"], 160))
    log.info("SCAN    ssl_valid=%s ssl_error=%s domain_age_days=%s",
             cert["valid"], _safe(cert["error"]), item["whois"]["age_days"])
    log.info("SCAN    dmarc=%s spf=%s mx=%s",
             item["dns_auth"]["dmarc"], item["dns_auth"]["spf"], item["dns_auth"]["has_mx"])
    log.info("SCAN    login_form=%s external_form_action=%s",
             http["has_login_form"], http["external_form_action"])
    if http["error"]:
        log.warning("SCAN    HTTP error: %s", _safe(http["error"]))
    if item["whois"]["error"]:
        log.warning("SCAN    WHOIS error: %s", _safe(item["whois"]["error"]))


def _log_ranking(judged: Dict[str, Any]) -> None:
    log.info("RANK ========== results (estimates, not proof) ==========")
    for item in judged["ranked_results"]:
        scores = item["scores"]
        method = "AI + rules" if scores["ai_semantic"] is not None else "rules only"
        log.info("RANK #%d score=%.2f/100 | %s | %s", item["rank"], item["threat_score"],
                 _safe(item.get("classification")), method)
        log.info("RANK    URL: %s", _safe(item["url"]))
        log.info("RANK    sources: %s", ", ".join(item.get("sources", [])))
        log.info("RANK    scores: ai=%s content=%s infra=%s lexical=%s provenance=%s",
                 scores["ai_semantic"], scores["content"], scores["infrastructure"],
                 scores["lexical"], scores["provenance"])
        log.info("RANK    reason: %s", _safe(item.get("ai_reasoning", "")))
        for signal in item.get("signals", []):
            log.info("RANK      - %s", _safe(signal))


# ---------------------------------------------------------------------------
# App
# ---------------------------------------------------------------------------

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "web-crawler-dev-secret-change-in-prod")


def _parse_target(text: str) -> tuple[bool, str, str, List[str]]:
    """Return (is_domain_like, registered_domain, inspect_target, brand_slugs)."""
    if " " not in text and "." in text:
        _, brand, suffix = extract_domain_parts(text)
        last_label = suffix.split(".")[-1]
        # A real suffix is alphabetic or punycode, so "v2.0" is not a domain.
        if brand and last_label and (last_label.isalpha() or last_label.startswith("xn--")):
            registered_domain = f"{brand}.{suffix}"
            return True, registered_domain, registered_domain, [brand]

    brand_slugs = brand_to_slugs(text)
    inspect_target = text
    # Stop the inspector and judge from reading a non-domain as a domain.
    if " " not in text and "." in text and brand_slugs:
        inspect_target = brand_slugs[0]
    return False, "", inspect_target, brand_slugs


def _canonical_key(url: str) -> str:
    """Key for de-duplication: ignores host case, default port, '/' root and fragment."""
    try:
        parts = urlsplit(url)
        scheme = parts.scheme.lower()
        netloc = parts.netloc.lower()
        default_port = {"http": ":80", "https": ":443"}.get(scheme)
        if default_port and netloc.endswith(default_port):
            netloc = netloc[: -len(default_port)]
        path = "" if parts.path == "/" else parts.path
        return urlunsplit((scheme, netloc, path, parts.query, ""))
    except ValueError:
        return url


def _is_crawl_failure(stop_reason: str) -> bool:
    return stop_reason.startswith(("rate_limited", "challenge", "network_error", "http_error"))


def _merge_candidate(
    pool: Dict[str, Dict[str, Any]],
    key: str,
    url: str,
    domain: str,
    source: str,
    **extra: Any,
) -> None:
    key = _canonical_key(key)
    if key not in pool:
        log.info("POOL added  [%s] %s", source, _safe(url))
        pool[key] = {
            "url": url,
            "domain": domain,
            "sources": [source],
            "technique": extra.get("technique"),
            "ddg_page": extra.get("ddg_page"),
            "ddg_position": extra.get("ddg_position"),
            "ddg_title": extra.get("ddg_title", ""),
            "ddg_snippet": extra.get("ddg_snippet", ""),
        }
    else:
        log.info("POOL merged [%s] %s", source, _safe(url))
        entry = pool[key]
        if source not in entry["sources"]:
            entry["sources"].append(source)
        for field in ("technique", "ddg_page", "ddg_position", "ddg_title", "ddg_snippet"):
            if extra.get(field) and not entry.get(field):
                entry[field] = extra[field]


def execute_scan_pipeline(
    raw_query: str,
    ddg_pages: int = 5,
    use_ddg: bool = True,
    use_variations: bool = True,
    use_crtsh: bool = True,
    max_inspect: int = 0,
) -> Generator[Dict[str, Any], None, None]:
    """Directly crawl DuckDuckGo for `raw_query` and inspect/rank all discovered URLs."""
    started_at = datetime.now(timezone.utc).isoformat()
    query = " ".join(raw_query.strip().split())

    is_domain_like, registered_domain, inspect_target, brand_slugs = _parse_target(query)

    candidate_pool: Dict[str, Dict[str, Any]] = {}
    ddg_stats = {"pages_crawled": 0, "extra_pages_crawled": 0, "urls_found": 0, "stop_reason": ""}

    yield {
        "event": "progress",
        "stage": "init",
        "progress": 5,
        "message": f"Starting crawl for '{query}'...",
    }

    # 1. Direct DuckDuckGo Search Crawl (no domain normalization/blocking)
    if use_ddg:
        ddg_pages = max(0, int(ddg_pages))
        depth_label = "unlimited" if ddg_pages == 0 else str(ddg_pages)
        yield {
            "event": "progress",
            "stage": "duckduckgo",
            "progress": 15,
            "message": f"Crawling DuckDuckGo for '{query}' (depth: {depth_label} pages)...",
        }

        crawler = _LoggingCrawler(timeout=9.0, delay_range=(0.35, 0.7))
        ddg_res = crawler.crawl_query(query, max_pages=ddg_pages, max_results=0)
        ddg_stats["pages_crawled"] = ddg_res["pages_crawled"]
        ddg_stats["stop_reason"] = f"{ddg_res.get('endpoint_used', 'html')}: {ddg_res['stop_reason']}"

        for item in ddg_res["results"]:
            _merge_candidate(
                candidate_pool,
                key=item["url"],
                url=item["url"],
                domain=item["domain"],
                source="duckduckgo",
                ddg_page=item["page"],
                ddg_position=item["position"],
                ddg_title=item["title"],
                ddg_snippet=item["snippet"],
            )
        base_keys = set(candidate_pool)

        # If user asked for deep/unlimited crawl and DDG stopped early on the base query,
        # run supplementary query variations to gather more unique URLs.
        if (
            (ddg_pages == 0 or ddg_pages > 5)
            and len(candidate_pool) < 40
            and not _is_crawl_failure(ddg_res["stop_reason"])
        ):
            extra_reason = ""
            for suffix_kw in ("login", "online", "verify"):
                time.sleep(1.0)
                sub_q = f"{query} {suffix_kw}"
                sub_res = crawler.crawl_query(
                    sub_q, max_pages=min(ddg_pages, 5) if ddg_pages else 5, max_results=0
                )
                ddg_stats["extra_pages_crawled"] += sub_res["pages_crawled"]
                extra_reason = sub_res["stop_reason"]
                for item in sub_res["results"]:
                    if _canonical_key(item["url"]) in base_keys:
                        continue
                    # No page/position: these ranks do not belong to the user's search.
                    _merge_candidate(
                        candidate_pool,
                        key=item["url"],
                        url=item["url"],
                        domain=item["domain"],
                        source="duckduckgo_extra",
                        ddg_title=item["title"],
                        ddg_snippet=item["snippet"],
                    )
                if _is_crawl_failure(extra_reason):
                    break
            ddg_stats["stop_reason"] += (
                f"; extra searches: {ddg_stats['extra_pages_crawled']} pages, last: {extra_reason}"
            )

        ddg_stats["urls_found"] = len(candidate_pool)

        yield {
            "event": "progress",
            "stage": "duckduckgo_done",
            "progress": 42,
            "message": (
                f"DuckDuckGo: your search {ddg_stats['pages_crawled']} pages, "
                f"extra searches {ddg_stats['extra_pages_crawled']} pages, "
                f"{ddg_stats['urls_found']} unique URLs ({ddg_stats['stop_reason']})"
            ),
        }

    # 2. Optional Lookalike DNS Variations
    if use_variations and brand_slugs:
        yield {
            "event": "progress",
            "stage": "variations",
            "progress": 48,
            "message": "Checking DNS lookalike variations...",
        }
        variations = generate_domain_variations(inspect_target, max_candidates=60)
        live_vars = resolve_live_domains(variations, max_workers=16, dns_timeout=2.0)
        _log_variations(variations, live_vars)
        for lv in live_vars:
            dom = lv["domain"]
            _merge_candidate(
                candidate_pool,
                key=f"https://{dom}",
                url=f"https://{dom}",
                domain=dom,
                source="variation_dns",
                technique=lv["technique"],
            )
        yield {
            "event": "progress",
            "stage": "variations_done",
            "progress": 56,
            "message": f"Resolved {len(live_vars)} live DNS variations",
        }

    # 3. Optional Certificate Transparency (crt.sh)
    if use_crtsh and brand_slugs:
        yield {
            "event": "progress",
            "stage": "crtsh",
            "progress": 60,
            "message": "Querying Certificate Transparency (crt.sh) logs...",
        }
        ct_domains = fetch_crtsh_domains(brand_slugs[0], registered_domain, max_results=20, timeout=5.5)
        _log_crtsh(ct_domains)
        for dom in ct_domains:
            _merge_candidate(
                candidate_pool,
                key=f"https://{dom}",
                url=f"https://{dom}",
                domain=dom,
                source="crtsh",
            )
        yield {
            "event": "progress",
            "stage": "crtsh_done",
            "progress": 64,
            "message": f"Discovered {len(ct_domains)} CT log domains",
        }

    all_candidates = list(candidate_pool.values())
    candidates = all_candidates[:max_inspect] if max_inspect > 0 else all_candidates
    total_candidates = len(candidates)

    if total_candidates == 0:
        brief = f"No URLs or lookalike domains were returned for '{query}'."
        if ddg_stats["stop_reason"]:
            brief += f" DuckDuckGo status: {ddg_stats['stop_reason']}."
        report = {
            "scan_id": str(uuid.uuid4()),
            "target_domain": query,
            "registered_domain": registered_domain or query,
            "started_at": started_at,
            "completed_at": datetime.now(timezone.utc).isoformat(),
            "stats": {
                "total_discovered": 0,
                "total_ranked": 0,
                "ddg_pages_crawled": ddg_stats["pages_crawled"],
                "ddg_extra_pages_crawled": ddg_stats["extra_pages_crawled"],
                "ddg_urls_found": ddg_stats["urls_found"],
                "ddg_stop_reason": ddg_stats["stop_reason"],
                "inspection_failed": 0,
                "ai_enabled": bool(get_groq_client()),
                "top_score": 0.0,
                "avg_score": 0.0,
            },
            "executive_brief": brief,
            "results": [],
        }
        yield {"event": "complete", "progress": 100, "report": report}
        return

    # 4. Concurrent Forensic Inspection of ALL collected URLs
    yield {
        "event": "progress",
        "stage": "inspecting",
        "progress": 68,
        "message": f"Scanning {total_candidates} discovered URLs (SSL, DNS, WHOIS & HTML)...",
    }

    brand_hint = "" if is_domain_like else query
    inspector = DomainInspector(inspect_target, target_brand_hint=brand_hint)
    inspected: List[Dict[str, Any]] = []
    inspection_failed = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as executor:
        futures = {executor.submit(inspector.inspect_candidate, c): c for c in candidates}
        for idx, fut in enumerate(concurrent.futures.as_completed(futures), start=1):
            try:
                result = fut.result()
                inspected.append(result)
                _log_inspection(idx, total_candidates, result)
            except Exception as exc:
                inspection_failed += 1
                log.warning("SCAN [%d/%d] FAILED %s: %s", idx, total_candidates,
                            _safe(futures[fut]["url"]), _safe(exc))
            if idx % 5 == 0 or idx == total_candidates:
                pct = 68 + int((idx / total_candidates) * 20)
                yield {
                    "event": "progress",
                    "stage": "inspecting",
                    "progress": pct,
                    "message": f"Scanned {idx}/{total_candidates} URLs ({inspection_failed} failed)...",
                }

    # 5. Continuous 5-Axis Scoring + Per-Item Groq AI Judging + Exact Ranking
    yield {
        "event": "progress",
        "stage": "ai_judging",
        "progress": 90,
        "message": "Scoring & ranking each URL individually...",
    }

    judge = ThreatJudge(inspect_target, target_brand_hint=brand_hint)
    judged = judge.evaluate_and_rank(inspected)
    ranked_results = judged["ranked_results"]
    _log_ranking(judged)

    executive_brief = judged["executive_brief"]
    if not inspected:
        executive_brief = (
            f"{total_candidates} URLs were discovered, but all inspections failed. "
            "Check the terminal log. This does not mean the URLs are safe."
        )
    elif inspection_failed:
        executive_brief += f" Warning: {inspection_failed} URLs could not be inspected and are not ranked."
    if not registered_domain and ranked_results:
        executive_brief += (
            " Note: the official domain is unknown, so the real website may be scored as impersonation."
        )

    report = {
        "scan_id": str(uuid.uuid4()),
        "target_domain": query,
        "registered_domain": registered_domain or query,
        "started_at": started_at,
        "completed_at": datetime.now(timezone.utc).isoformat(),
        "stats": {
            "total_discovered": len(candidate_pool),
            "total_ranked": len(ranked_results),
            "ddg_pages_crawled": ddg_stats["pages_crawled"],
            "ddg_extra_pages_crawled": ddg_stats["extra_pages_crawled"],
            "ddg_urls_found": ddg_stats["urls_found"],
            "ddg_stop_reason": ddg_stats["stop_reason"],
            "inspection_failed": inspection_failed,
            "ai_enabled": judged["ai_enabled"],
            "top_score": ranked_results[0]["threat_score"] if ranked_results else 0.0,
            "avg_score": round(
                sum(r["threat_score"] for r in ranked_results) / len(ranked_results), 2
            )
            if ranked_results
            else 0.0,
        },
        "executive_brief": executive_brief,
        "results": ranked_results,
    }

    yield {"event": "complete", "progress": 100, "report": report}


@app.route("/")
def index():
    return render_template("index.html", ai_configured=bool(get_groq_client()))


@app.route("/results")
@app.route("/results/<analysis_id>")
def results_page(analysis_id: str | None = None):
    return render_template("results.html", analysis_id=analysis_id or "")


@app.route("/api/health")
def health():
    return jsonify(
        {
            "status": "ok",
            "ai_configured": bool(get_groq_client()),
            "vercel_env": os.environ.get("VERCEL_ENV", "local"),
        }
    )


def _parse_ddg_pages(raw_val: Any, default: int = 5) -> int:
    try:
        val = int(raw_val)
        return val if val >= 0 else default
    except (TypeError, ValueError, OverflowError):
        return default


@app.route("/api/scan/stream", methods=["POST"])
def scan_stream():
    payload = request.get_json(silent=True) or request.form.to_dict()
    raw_query = (payload.get("domain") or payload.get("query") or "").strip()
    if not raw_query:
        return jsonify({"success": False, "error": "Please enter a search query, brand, or domain."}), 400

    ddg_pages = _parse_ddg_pages(payload.get("ddg_pages", 5), default=5)
    use_ddg = str(payload.get("use_ddg", "true")).lower() != "false"
    use_variations = str(payload.get("use_variations", "true")).lower() != "false"
    use_crtsh = str(payload.get("use_crtsh", "true")).lower() != "false"

    def event_stream():
        try:
            for update in execute_scan_pipeline(
                raw_query=raw_query,
                ddg_pages=ddg_pages,
                use_ddg=use_ddg,
                use_variations=use_variations,
                use_crtsh=use_crtsh,
            ):
                _log_update(update)
                yield f"data: {json.dumps(update, ensure_ascii=False)}\n\n"
        except Exception:
            log.exception("Streaming scan failed")
            # Sent as "progress" because index.html only displays progress and complete.
            error_update = {
                "event": "progress",
                "stage": "error",
                "progress": 100,
                "message": "Scan failed. Check the server log for details.",
            }
            yield f"data: {json.dumps(error_update)}\n\n"

    return Response(
        stream_with_context(event_stream()),
        mimetype="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )


@app.route("/api/scan", methods=["POST"])
def scan_sync():
    payload = request.get_json(silent=True) or request.form.to_dict()
    raw_query = (payload.get("domain") or payload.get("query") or "").strip()
    if not raw_query:
        return jsonify({"success": False, "error": "Please enter a search query, brand, or domain."}), 400

    ddg_pages = _parse_ddg_pages(payload.get("ddg_pages", 5), default=5)
    use_ddg = str(payload.get("use_ddg", "true")).lower() != "false"
    use_variations = str(payload.get("use_variations", "true")).lower() != "false"
    use_crtsh = str(payload.get("use_crtsh", "true")).lower() != "false"

    final_report = None
    try:
        for update in execute_scan_pipeline(
            raw_query=raw_query,
            ddg_pages=ddg_pages,
            use_ddg=use_ddg,
            use_variations=use_variations,
            use_crtsh=use_crtsh,
        ):
            _log_update(update)
            if update.get("event") == "complete":
                final_report = update["report"]
    except Exception:
        log.exception("Scan failed")
        return jsonify({"success": False, "error": "Scan failed. Check the server log."}), 500

    return jsonify({"success": True, "report": final_report})


@app.route("/api/check-single", methods=["POST"])
def check_single():
    data = request.get_json(silent=True) or {}
    candidate_input = (data.get("url") or data.get("domain") or "").strip()
    target_input = " ".join((data.get("target_domain") or "").split())
    if not candidate_input or not target_input:
        return jsonify({"error": "Both candidate url/domain and protected brand/domain are required."}), 400

    candidate_url = candidate_input if "://" in candidate_input else f"https://{candidate_input}"
    try:
        parts = urlsplit(candidate_url)
        candidate_dom = (parts.hostname or "").lower()
    except ValueError:
        candidate_dom = ""
    if not candidate_dom or parts.scheme.lower() not in ("http", "https"):
        return jsonify({"error": "Please enter a valid http/https URL or domain."}), 400

    is_domain_like, _, inspect_target, _ = _parse_target(target_input)
    brand_hint = "" if is_domain_like else target_input
    log.info("STEP single check: %s against %s", _safe(candidate_url), _safe(target_input))

    try:
        inspector = DomainInspector(inspect_target, target_brand_hint=brand_hint)
        inspected = inspector.inspect_candidate(
            {
                "url": candidate_url,
                "domain": candidate_dom,
                "sources": ["manual_check"],
            }
        )
        _log_inspection(1, 1, inspected)
        judge = ThreatJudge(inspect_target, target_brand_hint=brand_hint)
        judged = judge.evaluate_and_rank([inspected])
        _log_ranking(judged)
    except Exception:
        log.exception("Single check failed")
        return jsonify({"error": "Check failed. See the server log."}), 500

    item = judged["ranked_results"][0] if judged["ranked_results"] else inspected
    return jsonify({"success": True, "result": item})


if __name__ == "__main__":
    debug_mode = os.environ.get("FLASK_DEBUG", "").lower() in ("1", "true")
    app.run(debug=debug_mode, threaded=True, port=int(os.environ.get("PORT", 5000)))
