"""Concurrent deep forensic inspector for candidate URLs & domains."""

from __future__ import annotations

import ssl
import socket
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin, urlsplit

import dns.resolver
import requests
from bs4 import BeautifulSoup

from crawler.variation_generator import brand_to_slugs, extract_domain_parts

try:
    import whois
except Exception:
    whois = None


PHISHING_KEYWORDS = [
    "login",
    "signin",
    "sign in",
    "verify",
    "account",
    "security",
    "password",
    "credential",
    "suspended",
    "locked",
    "urgent",
    "confirm",
    "update",
    "billing",
    "wallet",
    "authenticate",
    "session expired",
]


class DomainInspector:
    """Extracts SSL, DNS, WHOIS, redirect-chain, and HTML form/content telemetry."""

    def __init__(self, target_domain: str, target_brand_hint: str = "") -> None:
        self.target_domain = target_domain.lower().strip()
        if " " in self.target_domain or "." not in self.target_domain:
            slugs = brand_to_slugs(self.target_domain)
            self.target_brand = slugs[0] if slugs else self.target_domain
            self.target_suffix = ""
            self.target_registered = ""
            self.brand_terms = [self.target_domain] + slugs
        else:
            _, self.target_brand, self.target_suffix = extract_domain_parts(self.target_domain)
            self.target_registered = (
                f"{self.target_brand}.{self.target_suffix}"
                if self.target_suffix
                else self.target_brand
            )
            self.brand_terms = [t for t in ([self.target_brand] + brand_to_slugs(target_brand_hint)) if t]
        self.resolver = dns.resolver.Resolver(configure=True)
        self.resolver.timeout = 2.5
        self.resolver.lifetime = 2.5
        self.headers = {
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
            ),
            "Accept-Language": "en-US,en;q=0.9",
        }

    def check_ssl(self, host: str, port: int = 443) -> Dict[str, Any]:
        info: Dict[str, Any] = {
            "valid": False,
            "org": None,
            "issuer": None,
            "days_to_expiry": None,
            "error": None,
        }
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, port), timeout=4.0) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
            if not cert:
                info["error"] = "No peer certificate"
                return info

            not_after_str = cert.get("notAfter")
            if not_after_str:
                not_after = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(
                    tzinfo=timezone.utc
                )
                delta = (not_after - datetime.now(timezone.utc)).days
                info["days_to_expiry"] = delta
                if delta < 0:
                    info["error"] = f"Expired {abs(delta)}d ago"
                    return info

            for item in cert.get("subject", []):
                for k, v in item:
                    if k == "organizationName":
                        info["org"] = v
            for item in cert.get("issuer", []):
                for k, v in item:
                    if k in ("organizationName", "commonName") and not info["issuer"]:
                        info["issuer"] = v

            info["valid"] = True
            return info
        except Exception as exc:
            info["error"] = str(exc)[:140]
            return info

    def check_dns_auth(self, registered_domain: str) -> Dict[str, Any]:
        dmarc = False
        spf = False
        has_mx = False
        try:
            ans = self.resolver.resolve(f"_dmarc.{registered_domain}", "TXT")
            dmarc = any("v=dmarc1" in str(r).lower() for r in ans)
        except Exception:
            pass

        try:
            ans = self.resolver.resolve(registered_domain, "TXT")
            spf = any("v=spf1" in str(r).lower() for r in ans)
        except Exception:
            pass

        try:
            ans = self.resolver.resolve(registered_domain, "MX")
            has_mx = len(ans) > 0
        except Exception:
            pass

        return {"dmarc": dmarc, "spf": spf, "has_mx": has_mx}

    def check_whois_age(self, registered_domain: str) -> Dict[str, Any]:
        result: Dict[str, Any] = {"age_days": None, "registrar": None, "error": None}
        if whois is None:
            result["error"] = "whois_unavailable"
            return result
        try:
            w = whois.whois(registered_domain)
            cdate = w.creation_date
            if isinstance(cdate, list):
                cdate = cdate[0] if cdate else None
            if isinstance(cdate, str):
                for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d", "%d-%b-%Y"):
                    try:
                        cdate = datetime.strptime(cdate[:19], fmt)
                        break
                    except Exception:
                        continue
            if isinstance(cdate, datetime):
                if cdate.tzinfo is None:
                    cdate = cdate.replace(tzinfo=timezone.utc)
                result["age_days"] = max(0, (datetime.now(timezone.utc) - cdate).days)
            if getattr(w, "registrar", None):
                result["registrar"] = str(w.registrar)[:80]
        except Exception as exc:
            result["error"] = str(exc)[:120]
        return result

    def fetch_and_parse_http(self, target_url: str, host: str) -> Dict[str, Any]:
        telemetry: Dict[str, Any] = {
            "reachable": False,
            "http_status": None,
            "final_url": target_url,
            "used_https": target_url.startswith("https://"),
            "redirect_hops": 0,
            "cross_domain_redirect": False,
            "title": "",
            "meta_description": "",
            "text_excerpt": "",
            "has_login_form": False,
            "external_form_action": False,
            "brand_in_title": False,
            "brand_in_body": False,
            "keyword_hits": [],
            "obfuscation_signals": [],
            "error": None,
        }

        urls_to_try = [target_url]
        if not target_url.startswith(("http://", "https://")):
            urls_to_try = [f"https://{host}", f"http://{host}"]

        resp = None
        for attempt_url in urls_to_try:
            try:
                resp = requests.get(
                    attempt_url,
                    headers=self.headers,
                    timeout=6.0,
                    allow_redirects=True,
                )
                break
            except requests.RequestException as exc:
                telemetry["error"] = str(exc)[:140]

        if resp is None:
            return telemetry

        telemetry["reachable"] = True
        telemetry["http_status"] = resp.status_code
        telemetry["final_url"] = resp.url
        telemetry["used_https"] = resp.url.startswith("https://")
        telemetry["redirect_hops"] = len(resp.history)
        telemetry["error"] = None

        _, final_brand, final_suffix = extract_domain_parts(resp.url)
        final_reg = f"{final_brand}.{final_suffix}" if final_suffix else final_brand
        _, orig_brand, orig_suffix = extract_domain_parts(host)
        orig_reg = f"{orig_brand}.{orig_suffix}" if orig_suffix else orig_brand
        if final_reg != orig_reg:
            telemetry["cross_domain_redirect"] = True

        ctype = (resp.headers.get("Content-Type") or "").lower()
        if "html" not in ctype and "text" not in ctype and ctype:
            return telemetry

        soup = BeautifulSoup(resp.text[:250_000], "lxml")

        title_tag = soup.find("title")
        if title_tag:
            telemetry["title"] = " ".join(title_tag.get_text(" ", strip=True).split())[:160]

        meta_desc = soup.find("meta", attrs={"name": lambda v: v and v.lower() == "description"})
        if meta_desc and meta_desc.get("content"):
            telemetry["meta_description"] = " ".join(meta_desc["content"].split())[:220]

        for tag in soup(["script", "style", "noscript"]):
            tag.decompose()
        visible_text = " ".join(soup.get_text(" ", strip=True).split())
        telemetry["text_excerpt"] = visible_text[:450]

        # Re-parse raw HTML lightly for form & script obfuscation checks
        raw_soup = BeautifulSoup(resp.text[:250_000], "lxml")
        for form in raw_soup.find_all("form"):
            inputs = form.find_all("input")
            has_pw = any((inp.get("type") or "").lower() == "password" for inp in inputs)
            has_user = any(
                (inp.get("type") or "text").lower() in ("text", "email", "tel")
                for inp in inputs
            )
            if has_pw and has_user:
                telemetry["has_login_form"] = True
            elif has_pw:
                telemetry["has_login_form"] = True

            action = (form.get("action") or "").strip()
            if action and not action.startswith(("#", "javascript:")):
                abs_action = urljoin(resp.url, action)
                _, act_brand, act_suffix = extract_domain_parts(abs_action)
                act_reg = f"{act_brand}.{act_suffix}" if act_suffix else act_brand
                if act_reg and act_reg != final_reg and act_reg != self.target_registered:
                    telemetry["external_form_action"] = True

        # Obfuscation checks
        obf: List[str] = []
        if raw_soup.find("meta", attrs={"http-equiv": lambda v: v and v.lower() == "refresh"}):
            obf.append("meta_refresh_redirect")
        for iframe in raw_soup.find_all("iframe"):
            style = (iframe.get("style") or "").lower()
            if "display:none" in style or "visibility:hidden" in style or iframe.get("width") == "0":
                obf.append("hidden_iframe")
                break
        lower_html = resp.text[:150_000].lower()
        if "atob(" in lower_html and "eval(" in lower_html:
            obf.append("base64_eval_script")
        telemetry["obfuscation_signals"] = obf

        # Brand mimicry & keyword hits
        lower_title = telemetry["title"].lower()
        lower_body = visible_text.lower()
        if any(term in lower_title for term in self.brand_terms if len(term) >= 2):
            telemetry["brand_in_title"] = True
        if any(term in lower_body for term in self.brand_terms if len(term) >= 2):
            telemetry["brand_in_body"] = True

        hits = [kw for kw in PHISHING_KEYWORDS if kw in lower_body or kw in lower_title]
        telemetry["keyword_hits"] = hits[:12]

        return telemetry

    def inspect_candidate(self, candidate: Dict[str, Any]) -> Dict[str, Any]:
        """Run full forensic inspection on a single candidate URL/domain."""
        url = candidate.get("url") or f"https://{candidate['domain']}"
        host = (urlsplit(url).hostname or candidate.get("domain") or "").lower()
        if host.startswith("www."):
            host_clean = host[4:]
        else:
            host_clean = host

        _, brand, suffix = extract_domain_parts(host_clean)
        registered_domain = f"{brand}.{suffix}" if suffix else host_clean

        ssl_info = self.check_ssl(host)
        dns_auth = self.check_dns_auth(registered_domain)
        whois_info = self.check_whois_age(registered_domain)
        http_info = self.fetch_and_parse_http(url, host)

        return {
            "url": http_info["final_url"] if http_info["reachable"] else url,
            "initial_url": url,
            "domain": host_clean,
            "registered_domain": registered_domain,
            "same_registered_domain": bool(self.target_registered and registered_domain == self.target_registered),
            "sources": candidate.get("sources", []),
            "technique": candidate.get("technique"),
            "ddg_page": candidate.get("ddg_page"),
            "ddg_position": candidate.get("ddg_position"),
            "ddg_title": candidate.get("ddg_title", ""),
            "ddg_snippet": candidate.get("ddg_snippet", ""),
            "ssl": ssl_info,
            "dns_auth": dns_auth,
            "whois": whois_info,
            "http": http_info,
        }
