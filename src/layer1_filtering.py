from __future__ import annotations

import argparse
import json
import re
from dataclasses import dataclass
from typing import Any, List, Tuple

from .core import load_keywords_national, load_keywords_threat
from .models import Article


def _clean_keywords(kws: Any) -> List[str]:
    out: List[str] = []
    if not isinstance(kws, list):
        return out
    for k in kws:
        if isinstance(k, str):
            k2 = k.strip()
            if k2:
                out.append(k2)
    seen = set()
    uniq: List[str] = []
    for k in out:
        key = k.casefold()
        if key not in seen:
            seen.add(key)
            uniq.append(k)
    return uniq


def _normalize_text(s: str) -> str:
    s = (s or "").replace("\u00a0", " ")
    s = re.sub(r"\s+", " ", s).strip()
    return s


def _compile_keyword_patterns(keywords: List[str]) -> List[Tuple[str, re.Pattern[str]]]:
    patterns: List[Tuple[str, re.Pattern[str]]] = []
    for k in _clean_keywords(keywords):
        if re.fullmatch(r"[A-Za-z0-9]+", k):
            pat = re.compile(rf"\b{re.escape(k)}\b", flags=re.IGNORECASE)
        else:
            pat = re.compile(re.escape(k), flags=re.IGNORECASE)
        patterns.append((k, pat))
    return patterns


def _match_keywords(hay: str, patterns: List[Tuple[str, re.Pattern[str]]]) -> List[str]:
    hay = _normalize_text(hay)
    hits: List[str] = []
    for k, pat in patterns:
        if pat.search(hay):
            hits.append(k)
    return hits


def _article_haystack(a: Article) -> str:
    return " ".join([a.title or "", a.translated_title or "", a.summary or "", a.content_text or "", a.translated_text or "", a.url or "", a.author or "", a.detected_language or "", a.source_region or "", a.source_name or "", " ".join(a.source_languages or [])])


def _ensure_raw(a: Article) -> None:
    if a.raw is None:
        a.raw = {}


def _dedupe_preserve(items: List[str]) -> List[str]:
    out: List[str] = []
    seen = set()
    for x in items:
        k = x.casefold()
        if k in seen:
            continue
        seen.add(k)
        out.append(x)
    return out


def _reset_shortlisting_fields(a: Article) -> None:
    a.kw_national_hits = []
    a.kw_threat_hits = []
    a.keywords_national_matched = []
    a.keywords_threat_matched = []
    a.keywords_matched = []
    a.national_relevant = False
    a.threat_relevant = False
    a.shortlisted = False
    _ensure_raw(a)
    a.raw["kw_national_hits"] = []
    a.raw["kw_threat_hits"] = []
    a.raw["kw_shortlisted"] = False


def _write_layer1_fields(a: Article, nat_hits: List[str], thr_hits: List[str], shortlisted: bool) -> None:
    nat_hits = _dedupe_preserve([x.strip() for x in nat_hits if x and x.strip()])
    thr_hits = _dedupe_preserve([x.strip() for x in thr_hits if x and x.strip()])
    a.kw_national_hits = list(nat_hits)
    a.kw_threat_hits = list(thr_hits)
    a.shortlisted = bool(shortlisted)
    a.keywords_national_matched = list(nat_hits)
    a.keywords_threat_matched = list(thr_hits)
    a.national_relevant = bool(nat_hits)
    a.threat_relevant = bool(thr_hits) if a.national_relevant else False
    a.keywords_matched = _dedupe_preserve(list(nat_hits) + list(thr_hits))
    _ensure_raw(a)
    a.raw["kw_national_hits"] = list(nat_hits)
    a.raw["kw_threat_hits"] = list(thr_hits)
    a.raw["kw_shortlisted"] = bool(shortlisted)


@dataclass
class ShortlistResult:
    articles_all: List[Article]
    national_pass: List[Article]
    threat_pass: List[Article]
    national_total_hits: int
    threat_total_hits: int


def shortlist_articles_two_layer(articles: List[Article], national_keywords: List[str], threat_keywords: List[str]) -> ShortlistResult:
    nat_pats = _compile_keyword_patterns(national_keywords)
    thr_pats = _compile_keyword_patterns(threat_keywords)
    national_pass: List[Article] = []
    threat_pass: List[Article] = []
    nat_hits_total = 0
    thr_hits_total = 0

    for a in articles:
        _reset_shortlisting_fields(a)
        if a.is_duplicate is True:
            a.extraction_notes.append("duplicate_skipped_in_filtering")
            continue
        hay = _article_haystack(a)
        nat_hits = _match_keywords(hay, nat_pats)
        nat_hits_total += len(nat_hits)
        if nat_hits:
            national_pass.append(a)
        _write_layer1_fields(a, nat_hits=nat_hits, thr_hits=[], shortlisted=False)

    for a in national_pass:
        hay = _article_haystack(a)
        thr_hits = _match_keywords(hay, thr_pats)
        thr_hits_total += len(thr_hits)
        shortlisted = bool(a.kw_national_hits and thr_hits)
        _write_layer1_fields(a, nat_hits=list(a.kw_national_hits), thr_hits=thr_hits, shortlisted=shortlisted)
        if shortlisted:
            threat_pass.append(a)

    return ShortlistResult(articles_all=articles, national_pass=national_pass, threat_pass=threat_pass, national_total_hits=nat_hits_total, threat_total_hits=thr_hits_total)


def run_layer1(articles: List[Article], base_dir: str) -> ShortlistResult:
    return shortlist_articles_two_layer(articles, load_keywords_national(base_dir), load_keywords_threat(base_dir))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="layer1_filtering")
    parser.add_argument("--base-dir", default=".")
    parser.add_argument("--input", required=True, help="Path to a JSON file containing a list of article dicts.")
    parser.add_argument("--output", default="", help="Optional output JSON path.")
    args = parser.parse_args(argv)
    with open(args.input, "r", encoding="utf-8") as f:
        raw = json.load(f)
    articles = [Article.from_dict(x) for x in raw if isinstance(x, dict)]
    result = run_layer1(articles, args.base_dir)
    payload = [a.to_dict() for a in result.articles_all]
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, indent=2)
    else:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
