from __future__ import annotations

import argparse
import json
import re
from datetime import date, datetime, timezone
from typing import Any, List, Optional, Tuple

from .models import Article

# =============================================================================
# Utilities
# =============================================================================
def _safe_text(s: Any) -> str:
    if s is None:
        return ""
    return str(s).replace("\u00a0", " ").strip()


def _normalize_ws(s: str) -> str:
    return re.sub(r"\s+", " ", _safe_text(s)).strip()


def _haystack(a: Article) -> str:
    return _normalize_ws(
        " ".join(
            [
                a.title or "",
                a.summary or "",
                a.content_text or "",
                a.url or "",
                a.author or "",
            ]
        )
    )


def _try_parse_iso_date(s: Optional[str]) -> Optional[date]:
    if not s:
        return None
    t = s.strip()
    if not t:
        return None

    m = re.match(r"^(\d{4})-(\d{2})-(\d{2})$", t)
    if m:
        try:
            return datetime.strptime(t, "%Y-%m-%d").date()
        except Exception:
            return None

    try:
        dt = datetime.fromisoformat(t.replace("Z", "+00:00"))
        return dt.date()
    except Exception:
        pass

    m2 = re.match(r"^(\d{4}-\d{2}-\d{2})", t)
    if m2:
        try:
            return datetime.strptime(m2.group(1), "%Y-%m-%d").date()
        except Exception:
            return None

    return None


def _today_utc() -> date:
    return datetime.now(timezone.utc).date()


def _clamp(x: float, lo: float, hi: float) -> float:
    return max(lo, min(hi, x))


def _coerce_float(v: object, default: float = 0.0) -> float:
    try:
        return float(v)
    except Exception:
        return float(default)


def _coerce_int(v: object, default: int = 0) -> int:
    try:
        return int(v)
    except Exception:
        try:
            return int(float(v))
        except Exception:
            return int(default)


def _dedupe_strs(items: List[str]) -> List[str]:
    out: List[str] = []
    seen = set()
    for item in items:
        t = (item or "").strip()
        if not t:
            continue
        key = t.casefold()
        if key in seen:
            continue
        seen.add(key)
        out.append(t)
    return out


def _prepriority_bucket(v: Optional[float]) -> str:
    if v is None:
        return "LOW"
    try:
        x = float(v)
    except Exception:
        return "LOW"
    if x >= 80:
        return "CRITICAL"
    if x >= 60:
        return "HIGH"
    if x >= 40:
        return "MEDIUM"
    return "LOW"


def _ensure_article_analysis_defaults(a: Article) -> None:
    if a.extraction_notes is None:
        a.extraction_notes = []
    if a.reasons is None:
        a.reasons = []


# =============================================================================
# LAYER 2: Relevance + Evidence + Urgency + Keyword Intensity + PrePriority
# =============================================================================

_PAK_LOCATION_PAT = re.compile(
    r"\b(Islamabad|Rawalpindi|Karachi|Lahore|Peshawar|Quetta|Multan|Faisalabad|Gwadar|"
    r"Gilgit|Skardu|Muzaffarabad|Mirpur|Kashmir|Balochistan|Sindh|Punjab|Khyber\s+Pakhtunkhwa|"
    r"KP|GB|AJK|FATA)\b",
    flags=re.IGNORECASE,
)

_PAK_SECURITY_PAT = re.compile(
    r"\b(Pakistan\s+Army|Pak\s+Army|PAF|Pakistan\s+Air\s+Force|Pakistan\s+Navy|ISI|ISPR|DG\s+ISPR|"
    r"FIA|IB\b|Intelligence\s+Bureau|CTD|Counter\s+Terrorism\s+Department|Rangers|Frontier\s+Corps|FC\b|"
    r"NADRA|Police|Sindh\s+Police|Punjab\s+Police|KPK\s+Police|Balochistan\s+Police)\b",
    flags=re.IGNORECASE,
)

_QUOTE_ATTRIB_PAT = re.compile(
    r"(\bsaid\b|\bstated\b|\btold\b|\baccording to\b|\badded\b)\s+[^.]{0,80}",
    flags=re.IGNORECASE,
)

_CITATION_PAT = re.compile(
    r"\b(report|statement|press\s+release|briefing|dossier|white\s+paper|document|UN|United\s+Nations|"
    r"FATF|IMF|World\s+Bank|court|police\s+report|investigation)\b",
    flags=re.IGNORECASE,
)

_NUMERIC_PAT = re.compile(r"(\b\d{1,4}\b|\b\d{1,3}(?:,\d{3})+\b)", flags=re.IGNORECASE)

_NAMED_ENTITY_PAT = re.compile(
    r"\b(Prime\s+Minister|President|Chief\s+Minister|Interior\s+Minister|Foreign\s+Minister|"
    r"Army\s+Chief|COAS|DG\s+ISPR|spokesperson|commissioner|inspector|IG|DIG|"
    r"Ministry|Ministries|Department|Court|High\s+Court|Supreme\s+Court|Parliament|Senate|"
    r"Assembly|Police|Rangers|Army|Navy|Air\s+Force|FIA|NADRA|ISPR|UN|IMF|FATF|World\s+Bank)\b",
    flags=re.IGNORECASE,
)


def _national_hits(a: Article) -> List[str]:
    try:
        return a.national_hits()
    except Exception:
        hits = list(a.kw_national_hits or []) or list(a.keywords_national_matched or [])
        return _dedupe_strs([str(x) for x in hits])


def _threat_hits(a: Article) -> List[str]:
    try:
        return a.threat_hits()
    except Exception:
        hits = list(a.kw_threat_hits or []) or list(a.keywords_threat_matched or [])
        return _dedupe_strs([str(x) for x in hits])


def _is_shortlisted(a: Article) -> bool:
    try:
        return a.is_shortlisted()
    except Exception:
        if a.shortlisted is True:
            return True
        return bool((a.raw or {}).get("kw_shortlisted") is True)


def _count_explicit_pakistan_mentions(text: str) -> int:
    return len(re.findall(r"\bPakistan\b", text, flags=re.IGNORECASE))


def _compute_relevance(a: Article) -> float:
    kw_nat = _national_hits(a)
    n_hits = min(len(kw_nat), 10)

    hay = _haystack(a)
    p_mentions = min(_count_explicit_pakistan_mentions(hay), 5)
    loc_or_security = 1 if (_PAK_LOCATION_PAT.search(hay) or _PAK_SECURITY_PAT.search(hay)) else 0

    source_boost = 10 if (a.country or "").strip().upper() == "PAKISTAN" else 0

    score = 10.0 * n_hits + 8.0 * p_mentions + 25.0 * float(loc_or_security) + float(source_boost)
    return float(_clamp(score, 0.0, 100.0))


def _evidence_points(a: Article) -> int:
    hay = _haystack(a)
    pts = 0

    if _NAMED_ENTITY_PAT.search(hay):
        pts += 2

    if _NUMERIC_PAT.search(hay):
        pts += 2

    if _PAK_LOCATION_PAT.search(hay) or re.search(r"\b(city|district|province|village|tehsil)\b", hay, re.IGNORECASE):
        pts += 2

    if _CITATION_PAT.search(hay):
        pts += 2

    if ('"' in hay or "“" in hay or "’" in hay or "”" in hay) and _QUOTE_ATTRIB_PAT.search(hay):
        pts += 2

    return int(_clamp(float(pts), 0.0, 10.0))


def _evidence_bucket_and_numeric(points: int) -> Tuple[str, float]:
    if points <= 3:
        return "LOW", 25.0
    if points <= 7:
        return "MED", 60.0
    return "HIGH", 90.0


def _compute_urgency(a: Article) -> float:
    today = _today_utc()
    pub = _try_parse_iso_date(a.published_at)

    age_days = 999
    if pub is not None:
        age_days = abs((today - pub).days)

    if age_days <= 0:
        rec = 60.0
    elif age_days <= 1:
        rec = 55.0
    elif age_days <= 2:
        rec = 50.0
    elif age_days <= 3:
        rec = 45.0
    elif age_days <= 7:
        rec = 35.0
    elif age_days <= 14:
        rec = 25.0
    elif age_days <= 30:
        rec = 15.0
    else:
        rec = 5.0

    kw_thr = _threat_hits(a)
    thr = min(len(kw_thr), 10)
    thr_boost = float(thr) * 4.0

    return float(_clamp(rec + thr_boost, 0.0, 100.0))


def _compute_keyword_intensity(a: Article) -> float:
    total = len(_national_hits(a)) + len(_threat_hits(a))
    return float(_clamp(10.0 * float(min(total, 10)), 0.0, 100.0))


def compute_layer2_scores(articles: List[Article]) -> None:
    """
    Mutates articles with Layer 2 scores:
      - relevance_score
      - evidence_strength, evidence_numeric
      - urgency_score
      - keyword_intensity
      - prepriority_score, prepriority_bucket
    """
    for a in articles:
        _ensure_article_analysis_defaults(a)

        r = _compute_relevance(a)
        e_points = _evidence_points(a)
        e_bucket, e_num = _evidence_bucket_and_numeric(e_points)
        u = _compute_urgency(a)
        k = _compute_keyword_intensity(a)

        pre = 0.45 * r + 0.25 * u + 0.20 * e_num + 0.10 * k

        a.relevance_score = float(_clamp(r, 0.0, 100.0))
        a.evidence_strength = e_bucket
        a.evidence_numeric = float(e_num)
        a.urgency_score = float(_clamp(u, 0.0, 100.0))
        a.keyword_intensity = float(_clamp(k, 0.0, 100.0))
        a.prepriority_score = float(_clamp(pre, 0.0, 100.0))
        a.prepriority_bucket = _prepriority_bucket(a.prepriority_score)


# =============================================================================
# Select articles for LLM (Layer 3) based on Layer 2 PrePriority
# =============================================================================
def select_articles_for_llm(
    articles: List[Article],
    *,
    mode: str = "top_n",
    top_n: int = 25,
    threshold: float = 60.0,
) -> List[Article]:
    """
    Returns subset of articles to run through Layer 3 LLM scoring.

    mode:
      - "shortlisted": shortlisted only, sorted by prepriority_score desc
      - "top_n": take top N by prepriority_score
      - "threshold": take all with prepriority_score >= threshold
    """
    items = list(articles)

    for a in items:
        if a.prepriority_score is None:
            compute_layer2_scores([a])

    items.sort(key=lambda x: float(x.prepriority_score or 0.0), reverse=True)

    mode_norm = (mode or "top_n").strip().lower()

    if mode_norm == "shortlisted":
        return [x for x in items if _is_shortlisted(x)]

    if mode_norm == "threshold":
        return [x for x in items if float(x.prepriority_score or 0.0) >= float(threshold)]

    return items[: max(0, int(top_n))]




def run_layer2(articles: List[Article]) -> List[Article]:
    compute_layer2_scores(articles)
    return articles


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="layer2_scoring")
    parser.add_argument("--input", required=True, help="Path to a JSON file containing a list of article dicts.")
    parser.add_argument("--output", default="", help="Optional output JSON path.")
    args = parser.parse_args(argv)

    with open(args.input, "r", encoding="utf-8") as f:
        raw = json.load(f)
    articles = [Article.from_dict(x) for x in raw if isinstance(x, dict)]
    run_layer2(articles)
    payload = [a.to_dict() for a in articles]
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, indent=2)
    else:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
