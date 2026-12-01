"""Non-rule-based continuous threat scoring, per-item Groq LLM semantic judging,
and exact single-item ranking engine (replaces coarse High/Medium/Low buckets)."""

from __future__ import annotations

import json
import math
import os
from typing import Any, Dict, List, Optional

from crawler.variation_generator import brand_to_slugs, extract_domain_parts

try:
    import jellyfish
except Exception:
    jellyfish = None

try:
    from groq import Groq
except Exception:
    Groq = None


GROQ_MODEL_CHAIN = [
    "llama-3.3-70b-versatile",
    "openai/gpt-oss-20b",
    "llama-3.1-8b-instant",
]

SUSPICIOUS_TLDS = {"xyz", "top", "club", "online", "site", "info", "biz", "click", "gq", "tk", "ml", "cf"}
LURE_TOKENS = {
    "login", "signin", "verify", "secure", "account", "auth", "sso",
    "update", "billing", "wallet", "support", "portal", "confirm", "unlock",
}


def _levenshtein(a: str, b: str) -> int:
    if jellyfish is not None:
        return int(jellyfish.levenshtein_distance(a, b))
    if len(a) < len(b):
        a, b = b, a
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        curr = [i + 1]
        for j, cb in enumerate(b):
            curr.append(min(prev[j + 1] + 1, curr[j] + 1, prev[j] + (ca != cb)))
        prev = curr
    return prev[-1]


def _jaro_winkler(a: str, b: str) -> float:
    if jellyfish is not None:
        return float(jellyfish.jaro_winkler_similarity(a, b))
    if a == b:
        return 1.0
    if not a or not b:
        return 0.0
    max_dist = max(len(a), len(b)) // 2 - 1
    if max_dist < 0:
        max_dist = 0
    a_matches = [False] * len(a)
    b_matches = [False] * len(b)
    matches = 0
    for i, ch in enumerate(a):
        start = max(0, i - max_dist)
        end = min(i + max_dist + 1, len(b))
        for j in range(start, end):
            if not b_matches[j] and ch == b[j]:
                a_matches[i] = True
                b_matches[j] = True
                matches += 1
                break
    if matches == 0:
        return 0.0
    k = 0
    transpositions = 0
    for i in range(len(a)):
        if a_matches[i]:
            while not b_matches[k]:
                k += 1
            if a[i] != b[k]:
                transpositions += 1
            k += 1
    jaro = (matches / len(a) + matches / len(b) + (matches - transpositions / 2) / matches) / 3.0
    prefix = 0
    for ca, cb in zip(a[:4], b[:4]):
        if ca == cb:
            prefix += 1
        else:
            break
    return jaro + 0.1 * prefix * (1.0 - jaro)


def get_groq_client() -> Optional[Any]:
    api_key = os.environ.get("GROQ_API_KEY", "").strip()
    if not api_key or Groq is None:
        return None
    try:
        return Groq(api_key=api_key)
    except Exception:
        return None


class ThreatJudge:
    """Computes continuous 5-axis threat vectors & per-item AI semantic rankings."""

    def __init__(self, target_domain: str, target_brand_hint: str = "") -> None:
        self.target_domain = target_domain.lower().strip()
        if " " in self.target_domain or "." not in self.target_domain:
            slugs = brand_to_slugs(self.target_domain)
            self.target_brand = slugs[0] if slugs else self.target_domain
            self.target_suffix = ""
            self.target_registered = ""
            self.brand_terms = slugs or [self.target_brand]
        else:
            _, self.target_brand, self.target_suffix = extract_domain_parts(self.target_domain)
            self.target_registered = (
                f"{self.target_brand}.{self.target_suffix}"
                if self.target_suffix
                else self.target_brand
            )
            self.brand_terms = list(dict.fromkeys([self.target_brand] + brand_to_slugs(target_brand_hint)))
        self.groq_client = get_groq_client()

    def _compute_lexical_score(self, item: Dict[str, Any]) -> tuple[float, List[str]]:
        if item["same_registered_domain"]:
            return 4.0, ["Matches target registered domain"]

        signals: List[str] = []
        sub, brand, suffix = extract_domain_parts(item["domain"])
        jw = max((_jaro_winkler(t, brand) for t in self.brand_terms), default=0.0)
        lev_sim = max(
            (1.0 - (_levenshtein(t, brand) / max(len(t), len(brand), 1)) for t in self.brand_terms),
            default=0.0,
        )

        # Base similarity blend (0..55)
        score = (0.65 * jw + 0.35 * max(0.0, lev_sim)) * 55.0
        if jw >= 0.85:
            signals.append(f"High brand-string similarity ({jw:.2f})")

        # Brand substring + lure token combosquatting (0..28)
        full_label = f"{sub}.{brand}".strip(".")
        lure_hits = [tok for tok in LURE_TOKENS if tok in full_label]
        if any(t in full_label for t in self.brand_terms if len(t) >= 2) and not item["same_registered_domain"]:
            score += 18.0
            signals.append("Embeds target brand in external domain")
        if lure_hits:
            score += min(18.0, 9.0 * len(lure_hits))
            signals.append(f"Lure tokens in hostname: {', '.join(lure_hits[:3])}")

        # Punycode / IDN homograph
        if "xn--" in item["domain"]:
            score += 22.0
            signals.append("Internationalized punycode (xn--) domain")

        # Deep subdomain nesting
        sub_depth = len([s for s in sub.split(".") if s]) if sub else 0
        if sub_depth >= 2:
            score += min(12.0, sub_depth * 4.5)
            signals.append(f"Deep subdomain nesting ({sub_depth} levels)")

        return round(min(100.0, score), 2), signals

    def _compute_infra_score(self, item: Dict[str, Any]) -> tuple[float, List[str]]:
        signals: List[str] = []
        score = 0.0
        ssl_info = item["ssl"]
        dns_auth = item["dns_auth"]
        whois_info = item["whois"]
        _, _, suffix = extract_domain_parts(item["domain"])

        # SSL posture (0..32)
        if not ssl_info["valid"]:
            score += 28.0
            signals.append(f"Invalid/missing SSL ({ssl_info.get('error') or 'unverified'})")
        elif not item["http"]["used_https"] and item["http"]["reachable"]:
            score += 22.0
            signals.append("Served over plaintext HTTP")

        # Continuous exponential domain-age decay (0..35) instead of binary 30-day rule
        age_days = whois_info.get("age_days")
        if age_days is not None:
            age_risk = 35.0 * math.exp(-age_days / 120.0)
            score += age_risk
            if age_days < 90:
                signals.append(f"Young domain ({age_days} days old)")
        else:
            score += 10.0  # Mild uncertainty penalty when WHOIS is redacted/unavailable

        # Email/Domain auth absence (0..18)
        if not dns_auth["dmarc"] and not dns_auth["spf"]:
            score += 16.0
            signals.append("No DMARC or SPF DNS authentication")
        elif not dns_auth["dmarc"]:
            score += 7.0
            signals.append("Missing DMARC record")

        # Suspicious TLD prior (0..15)
        if suffix in SUSPICIOUS_TLDS and suffix != self.target_suffix:
            score += 14.0
            signals.append(f"Higher-risk TLD (.{suffix})")

        if item["same_registered_domain"]:
            score *= 0.25

        return round(min(100.0, score), 2), signals

    def _compute_content_score(self, item: Dict[str, Any]) -> tuple[float, List[str]]:
        http = item["http"]
        signals: List[str] = []
        if not http["reachable"]:
            return 14.0, ["Host unreachable via HTTP/HTTPS"]

        score = 0.0
        if http["has_login_form"] and not item["same_registered_domain"]:
            score += 36.0
            signals.append("Credential/password form on non-official domain")
        elif http["has_login_form"]:
            score += 8.0

        if http["external_form_action"]:
            score += 30.0
            signals.append("Form submits credentials to external third-party domain")

        if http["cross_domain_redirect"]:
            score += 18.0
            signals.append(f"Cross-domain redirect ({http['redirect_hops']} hops)")

        if http["brand_in_title"] and not item["same_registered_domain"]:
            score += 18.0
            signals.append("Target brand name impersonated in page title")
        elif http["brand_in_body"] and not item["same_registered_domain"]:
            score += 10.0
            signals.append("Target brand referenced in page body")

        kw_count = len(http["keyword_hits"])
        if kw_count > 0:
            kw_score = 16.0 * (1.0 - math.exp(-kw_count / 3.5))
            score += kw_score
            if kw_count >= 2:
                signals.append(f"Urgency/auth keywords: {', '.join(http['keyword_hits'][:4])}")

        if http["obfuscation_signals"]:
            score += min(20.0, 12.0 * len(http["obfuscation_signals"]))
            signals.append(f"Obfuscation: {', '.join(http['obfuscation_signals'])}")

        if item["same_registered_domain"]:
            score *= 0.20

        return round(min(100.0, score), 2), signals

    def _compute_provenance_score(self, item: Dict[str, Any]) -> tuple[float, List[str]]:
        sources = item.get("sources", [])
        signals: List[str] = []
        score = 15.0

        if "duckduckgo" in sources:
            page = item.get("ddg_page") or 1
            pos = item.get("ddg_position") or 10
            # Higher exposure if indexed on earlier DuckDuckGo pages
            ddg_weight = 48.0 * math.exp(-(page - 1) / 4.5) + max(0.0, 15.0 - pos * 0.25)
            score += ddg_weight
            signals.append(f"Live in DuckDuckGo search (page {page}, #{pos})")

        if "crtsh" in sources:
            score += 24.0
            signals.append("Observed in Certificate Transparency (crt.sh)")

        if "variation_dns" in sources:
            score += 20.0
            tech = item.get("technique") or "variation"
            signals.append(f"Active DNS variation ({tech})")

        return round(min(100.0, score), 2), signals

    def _call_groq_json(self, prompt: str, max_tokens: int = 1600) -> Optional[Dict[str, Any]]:
        if not self.groq_client:
            return None
        for model_name in GROQ_MODEL_CHAIN:
            try:
                resp = self.groq_client.chat.completions.create(
                    model=model_name,
                    messages=[
                        {
                            "role": "system",
                            "content": (
                                "You are a senior phishing & brand-impersonation threat analyst. "
                                "Always respond with valid JSON only, no markdown fences."
                            ),
                        },
                        {"role": "user", "content": prompt},
                    ],
                    response_format={"type": "json_object"},
                    temperature=0.15,
                    max_tokens=max_tokens,
                )
                raw = resp.choices[0].message.content.strip()
                return json.loads(raw)
            except Exception:
                continue
        return None

    def _ai_judge_batch(self, items: List[Dict[str, Any]]) -> Dict[int, Dict[str, Any]]:
        """Send a batch of candidates to Groq so EACH single item gets an independent
        AI threat probability (0-100), confidence, classification, and rationale."""
        if not self.groq_client or not items:
            return {}

        compact_items = []
        for idx, it in enumerate(items):
            compact_items.append(
                {
                    "id": idx,
                    "url": it["url"],
                    "domain": it["domain"],
                    "same_registered_domain": it["same_registered_domain"],
                    "sources": it["sources"],
                    "ddg_page": it.get("ddg_page"),
                    "ddg_title": it.get("ddg_title", "")[:100],
                    "ddg_snippet": it.get("ddg_snippet", "")[:140],
                    "ssl_valid": it["ssl"]["valid"],
                    "ssl_org": it["ssl"]["org"],
                    "whois_age_days": it["whois"]["age_days"],
                    "dmarc": it["dns_auth"]["dmarc"],
                    "spf": it["dns_auth"]["spf"],
                    "http_reachable": it["http"]["reachable"],
                    "page_title": it["http"]["title"][:100],
                    "has_login_form": it["http"]["has_login_form"],
                    "external_form_action": it["http"]["external_form_action"],
                    "cross_domain_redirect": it["http"]["cross_domain_redirect"],
                    "brand_in_title": it["http"]["brand_in_title"],
                    "keyword_hits": it["http"]["keyword_hits"][:6],
                    "text_excerpt": it["http"]["text_excerpt"][:220],
                }
            )

        prompt = f"""Evaluate EACH individual candidate below for phishing / brand-impersonation risk against target domain "{self.target_domain}".
Do NOT use coarse High/Medium/Low buckets. Assign each item an exact continuous threat probability score (0 to 100) and confidence (0 to 100) based on semantic intent, brand mimicry, credential-harvesting forms, SSL/WHOIS posture, and context.

Return JSON in this exact schema:
{{
  "assessments": [
    {{
      "id": 0,
      "ai_score": 87.5,
      "confidence": 92.0,
      "classification": "Credential Harvester | Brand Impersonation | Typosquat / Redirect | Parked / Speculative | Legitimate Partner / Official | Unrelated Organic Result",
      "reasoning": "One concise forensic sentence explaining this specific URL/domain."
    }}
  ]
}}

Candidates:
{json.dumps(compact_items, ensure_ascii=False)}"""

        parsed = self._call_groq_json(prompt, max_tokens=1800)
        if not parsed or not isinstance(parsed.get("assessments"), list):
            return {}

        mapped: Dict[int, Dict[str, Any]] = {}
        for entry in parsed["assessments"]:
            try:
                cid = int(entry["id"])
                mapped[cid] = {
                    "ai_score": max(0.0, min(100.0, float(entry.get("ai_score", 50.0)))),
                    "confidence": max(0.0, min(100.0, float(entry.get("confidence", 70.0)))),
                    "classification": str(entry.get("classification") or "Suspicious Candidate"),
                    "reasoning": str(entry.get("reasoning") or "").strip(),
                }
            except Exception:
                continue
        return mapped

    def _fallback_classification(self, threat_score: float, item: Dict[str, Any]) -> tuple[str, str]:
        http = item["http"]
        if item["same_registered_domain"]:
            return "Legitimate Partner / Official", "Belongs to the official target registered domain."
        if http["has_login_form"] and (http["brand_in_title"] or http["external_form_action"]):
            return "Credential Harvester", "Hosts a login form with brand mimicry or external form submission."
        if threat_score >= 65:
            return "Brand Impersonation", "Strong lexical and infrastructure anomalies indicate likely impersonation."
        if threat_score >= 40:
            return "Typosquat / Redirect", "Shows domain similarity or redirect/DNS anomalies warranting review."
        if not http["reachable"]:
            return "Parked / Unreachable", "Domain resolves or appeared in discovery but did not serve active HTML content."
        return "Unrelated Organic Result", "Low impersonation and credential-harvesting signals detected."

    def evaluate_and_rank(self, inspected_items: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Score every single item continuously, invoke Groq per-item semantic judging,
        rank all items #1..#N, and synthesize an executive threat brief."""
        if not inspected_items:
            return {
                "ranked_results": [],
                "ai_enabled": bool(self.groq_client),
                "executive_brief": (
                    f"No suspicious URLs or active lookalike domains were discovered for {self.target_domain}."
                ),
            }

        # 1. Compute 4 continuous statistical/forensic axes for every item
        pre_scored: List[Dict[str, Any]] = []
        for item in inspected_items:
            lex_score, lex_sig = self._compute_lexical_score(item)
            inf_score, inf_sig = self._compute_infra_score(item)
            cnt_score, cnt_sig = self._compute_content_score(item)
            prv_score, prv_sig = self._compute_provenance_score(item)

            stat_score = round(
                0.36 * cnt_score + 0.27 * inf_score + 0.24 * lex_score + 0.13 * prv_score,
                2,
            )
            pre_scored.append(
                {
                    **item,
                    "scores": {
                        "lexical": lex_score,
                        "infrastructure": inf_score,
                        "content": cnt_score,
                        "provenance": prv_score,
                        "statistical_baseline": stat_score,
                        "ai_semantic": None,
                    },
                    "signals": cnt_sig + inf_sig + lex_sig + prv_sig,
                }
            )

        # 2. Per-item Groq AI semantic judging in batches of 10
        ai_used = False
        if self.groq_client:
            # Sort by statistical baseline first so highest-signal candidates are prioritized
            pre_scored.sort(key=lambda x: x["scores"]["statistical_baseline"], reverse=True)
            batch_size = 10
            for start in range(0, min(len(pre_scored), 40), batch_size):
                batch = pre_scored[start : start + batch_size]
                ai_map = self._ai_judge_batch(batch)
                if ai_map:
                    ai_used = True
                for local_idx, item in enumerate(batch):
                    if local_idx in ai_map:
                        ai_res = ai_map[local_idx]
                        item["scores"]["ai_semantic"] = round(ai_res["ai_score"], 2)
                        item["ai_confidence"] = round(ai_res["confidence"], 1)
                        item["classification"] = ai_res["classification"]
                        item["ai_reasoning"] = ai_res["reasoning"]

        # 3. Final continuous Threat Score & exact single-item rank (#1..#N)
        for item in pre_scored:
            sc = item["scores"]
            if sc["ai_semantic"] is not None:
                final_score = (
                    0.40 * sc["ai_semantic"]
                    + 0.22 * sc["content"]
                    + 0.16 * sc["infrastructure"]
                    + 0.14 * sc["lexical"]
                    + 0.08 * sc["provenance"]
                )
            else:
                final_score = sc["statistical_baseline"]
                cls_label, cls_reason = self._fallback_classification(final_score, item)
                item["classification"] = cls_label
                item["ai_reasoning"] = cls_reason
                item["ai_confidence"] = round(
                    min(95.0, 50.0 + 0.45 * abs(final_score - 50.0)), 1
                )

            item["threat_score"] = round(max(0.0, min(100.0, final_score)), 2)

        pre_scored.sort(
            key=lambda x: (
                -x["threat_score"],
                -(x.get("ai_confidence") or 0.0),
                -x["scores"]["lexical"],
            )
        )

        for rank_idx, item in enumerate(pre_scored, start=1):
            item["rank"] = rank_idx

        brief = self._generate_executive_brief(pre_scored)
        return {
            "ranked_results": pre_scored,
            "ai_enabled": ai_used,
            "executive_brief": brief,
        }

    def _generate_executive_brief(self, ranked_items: List[Dict[str, Any]]) -> str:
        if not self.groq_client:
            top = ranked_items[0]
            return (
                f"Continuous multi-factor scoring ranked {len(ranked_items)} discovered items for "
                f"{self.target_domain}. Top threat: #{top['rank']} {top['domain']} "
                f"(score {top['threat_score']}/100, {top['classification']}). "
                f"Set GROQ_API_KEY to enable LLM semantic judging."
            )

        top_summary = [
            {
                "rank": r["rank"],
                "domain": r["domain"],
                "url": r["url"],
                "threat_score": r["threat_score"],
                "classification": r["classification"],
                "reasoning": r.get("ai_reasoning", ""),
            }
            for r in ranked_items[:6]
        ]

        prompt = f"""Summarize this phishing & brand-threat ranking report for {self.target_domain} in 3 crisp, actionable sentences (plain text, no bullet symbols):
Total ranked items: {len(ranked_items)}
Top ranked threats:
{json.dumps(top_summary, ensure_ascii=False)}"""

        for model_name in GROQ_MODEL_CHAIN:
            try:
                resp = self.groq_client.chat.completions.create(
                    model=model_name,
                    messages=[{"role": "user", "content": prompt}],
                    temperature=0.2,
                    max_tokens=220,
                )
                return resp.choices[0].message.content.strip()
            except Exception:
                continue

        top = ranked_items[0]
        return (
            f"Ranked {len(ranked_items)} items for {self.target_domain}. "
            f"Highest-risk target is #{top['rank']} {top['domain']} ({top['threat_score']}/100)."
        )
