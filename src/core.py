from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from .models import Article, Source

COUNTRY_REGION_MAP = {
    "PAKISTAN": "South Asia",
    "INDIA": "South Asia",
    "AFGHANISTAN": "South Asia",
    "IRAN": "Middle East",
    "CHINA (ENGLISH)": "East Asia",
    "CHINA": "East Asia",
    "UNITED ARAB EMIRATES": "Middle East",
    "SAUDI ARABIA": "Middle East",
    "QATAR": "Middle East",
    "TURKEY": "Middle East",
    "UNITED KINGDOM": "Europe",
    "UNITED STATES": "North America",
    "EUROPE (INTERNATIONAL)": "Europe",
    "MIDDLE EAST (REGIONAL)": "Middle East",
}

COUNTRY_LANGUAGE_MAP = {
    "PAKISTAN": ["en", "ur"],
    "INDIA": ["en", "hi"],
    "AFGHANISTAN": ["en", "fa", "ps"],
    "IRAN": ["fa", "en"],
    "CHINA (ENGLISH)": ["en", "zh"],
    "CHINA": ["zh", "en"],
    "UNITED ARAB EMIRATES": ["en", "ar"],
    "SAUDI ARABIA": ["ar", "en"],
    "QATAR": ["ar", "en"],
    "TURKEY": ["tr", "en"],
    "UNITED KINGDOM": ["en"],
    "UNITED STATES": ["en"],
    "EUROPE (INTERNATIONAL)": ["en"],
    "MIDDLE EAST (REGIONAL)": ["ar", "en"],
}

SOURCE_TYPE_HINTS = {
    "agency": ["news agency", "agency", "qna", "qatar news agency"],
    "state": ["press tv", "china daily"],
    "newspaper": ["tribune", "guardian", "dawn", "nation", "times", "express", "recorder"],
    "television": ["geo", "cnn", "ndtv", "sky", "fox", "abc", "cbs", "bbc"],
}

RELIABILITY_HINTS = {
    "HIGH": ["bbc", "reuters", "ap", "associated press", "guardian", "dw", "france 24", "euronews", "dawn"],
    "MEDIUM": ["cnn", "geo", "tribune", "thenews", "express", "cbs", "abc", "sky", "gulf", "daily sabah"],
    "WATCH": ["press tv", "fox", "urdupoint"],
}


def _read_json_file(path: str, default: Any) -> Any:
    if not os.path.isfile(path):
        return default
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def _write_json_file(path: str, payload: Any) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)


def _safe_slug(s: str) -> str:
    s = (s or "").strip().lower()
    s = re.sub(r"\s+", "-", s)
    s = re.sub(r"[^a-z0-9\-_]+", "", s)
    return s or "source"


def _iso_utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _run_id_now_utc() -> str:
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d_%H-%M-%S")
    return f"run_{ts}"


def _ensure_dir(path: str) -> str:
    os.makedirs(path, exist_ok=True)
    return path


def _dedupe(items: List[str]) -> List[str]:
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


def _guess_source_type(name: str) -> str:
    low = (name or "").strip().lower()
    for kind, hints in SOURCE_TYPE_HINTS.items():
        if any(h in low for h in hints):
            return kind
    return "news"


def _guess_reliability_tier(name: str) -> str:
    low = (name or "").strip().lower()
    for tier, hints in RELIABILITY_HINTS.items():
        if any(h in low for h in hints):
            return tier
    return "UNASSESSED"


def normalize_source_metadata(src: Source) -> Source:
    country_key = (src.country or "").strip().upper()
    languages = list(src.languages or [])
    if not languages:
        languages = COUNTRY_LANGUAGE_MAP.get(country_key, ["en"])
    src.languages = _dedupe(languages)
    if not src.primary_language:
        src.primary_language = src.languages[0] if src.languages else "en"
    if not src.region:
        src.region = COUNTRY_REGION_MAP.get(country_key, "Global")
    if not src.source_type:
        src.source_type = _guess_source_type(src.name)
    if not src.coverage_scope:
        src.coverage_scope = "national"
    if not src.reliability_tier or src.reliability_tier == "UNASSESSED":
        src.reliability_tier = _guess_reliability_tier(src.name)
    src.tags = _dedupe(list(src.tags or []) + [src.region, src.source_type])
    if not src.priority:
        src.priority = 100
    return src


def _data_paths(base_dir: str) -> Tuple[str, str, str]:
    data_dir = os.path.join(base_dir, "data")
    sources_path = os.path.join(data_dir, "sources.json")
    keywords_path = os.path.join(data_dir, "keywords.json")
    news_dir = os.path.join(data_dir, "news")
    return sources_path, keywords_path, news_dir


def _ensure_data_dir(base_dir: str) -> str:
    data_dir = os.path.join(base_dir, "data")
    os.makedirs(data_dir, exist_ok=True)
    return data_dir


def ensure_default_data_files(base_dir: str) -> None:
    sources_path, keywords_path, news_dir = _data_paths(base_dir)
    _ensure_data_dir(base_dir)
    os.makedirs(news_dir, exist_ok=True)
    os.makedirs(os.path.join(base_dir, "data", "models"), exist_ok=True)
    if not os.path.isfile(sources_path):
        _write_json_file(sources_path, {"version": 2, "sources": []})
    if not os.path.isfile(keywords_path):
        _write_json_file(keywords_path, {"version": 1, "enabled": True, "keywords": ["Pakistan"]})


def _normalize_sources_payload(data: Any) -> Dict[str, Any]:
    if not isinstance(data, dict):
        return {"version": 2, "sources": [], "countries": [], "country_groups": []}
    version = data.get("version", 2)
    sources = data.get("sources", [])
    if not isinstance(sources, list):
        sources = []
    countries = data.get("countries", [])
    if not isinstance(countries, list):
        countries = []
    country_groups = data.get("country_groups", [])
    if not isinstance(country_groups, list):
        country_groups = []
    normalized = {"version": version, "sources": sources, "countries": countries, "country_groups": country_groups}
    for key in ("generated_at", "registry_note", "coverage_summary"):
        if key in data:
            normalized[key] = data.get(key)
    return normalized


def load_source_registry(base_dir: str) -> Dict[str, Any]:
    sources_path, _, _ = _data_paths(base_dir)
    ensure_default_data_files(base_dir)
    raw = _read_json_file(sources_path, {"version": 2, "sources": [], "countries": [], "country_groups": []})
    return _normalize_sources_payload(raw)


def load_sources(base_dir: str) -> List[Source]:
    data = load_source_registry(base_dir)
    out: List[Source] = []
    for item in data.get("sources", []):
        if not isinstance(item, dict):
            continue
        try:
            src = normalize_source_metadata(Source.from_dict(item))
            if not src.country.strip() and not src.name.strip():
                continue
            out.append(src)
        except Exception:
            continue
    out.sort(key=lambda s: (s.country.casefold(), s.name.casefold()))
    return out


def save_sources(base_dir: str, sources: List[Source]) -> None:
    sources_path, _, _ = _data_paths(base_dir)
    ensure_default_data_files(base_dir)
    existing = load_source_registry(base_dir)
    clean_sources: List[Source] = []
    seen = set()
    for s in sources:
        try:
            country = (s.country or "").strip()
            name = (s.name or "").strip()
        except Exception:
            continue
        if not country or not name:
            continue
        key = (country.casefold(), name.casefold())
        if key in seen:
            continue
        seen.add(key)
        clean_sources.append(normalize_source_metadata(s))
    clean_sources.sort(key=lambda s: (s.country.casefold(), s.name.casefold()))
    payload = dict(existing)
    payload["sources"] = [s.to_dict() for s in clean_sources]
    _write_json_file(sources_path, payload)


def get_all_countries(base_dir: str) -> List[str]:
    countries = {(s.country or "").strip() for s in load_sources(base_dir)}
    countries.discard("")
    return sorted(countries, key=str.casefold)


def get_sources_by_country(base_dir: str, country: str) -> List[Source]:
    wanted = (country or "").strip().casefold()
    if not wanted:
        return []
    return [s for s in load_sources(base_dir) if (s.country or "").strip().casefold() == wanted]


def count_enabled_sources(base_dir: str) -> int:
    return sum(1 for s in load_sources(base_dir) if s.enabled)


def count_total_endpoints(base_dir: str) -> int:
    return sum(len(s.endpoints) for s in load_sources(base_dir))


def count_enabled_endpoints(base_dir: str) -> int:
    total = 0
    for s in load_sources(base_dir):
        total += sum(1 for e in s.endpoints if e.enabled)
    return total


def _kw_paths(base_dir: str) -> Tuple[str, str]:
    data_dir = os.path.join(base_dir, "data")
    os.makedirs(data_dir, exist_ok=True)
    national_path = os.path.join(data_dir, "keywords_national.json")
    threat_path = os.path.join(data_dir, "keywords_threat.json")
    return national_path, threat_path


def _clean_keywords(kws: Any) -> List[str]:
    out: List[str] = []
    if not isinstance(kws, list):
        return out
    for k in kws:
        if isinstance(k, str):
            k2 = k.strip()
            if k2:
                out.append(k2)
    return _dedupe(out)


def _flatten_keywords_payload(data: Any) -> List[str]:
    if not isinstance(data, dict):
        return []
    items: List[str] = []
    raw_keywords = data.get("keywords")
    if isinstance(raw_keywords, list):
        items.extend(_clean_keywords(raw_keywords))
    by_language = data.get("keywords_by_language")
    if isinstance(by_language, dict):
        for value in by_language.values():
            items.extend(_clean_keywords(value))
    sections = data.get("language_sections")
    if isinstance(sections, list):
        for section in sections:
            if isinstance(section, dict):
                items.extend(_clean_keywords(section.get("keywords", [])))
    return _dedupe(items)


def load_keywords_national(base_dir: str) -> List[str]:
    national_path, _ = _kw_paths(base_dir)
    data = _read_json_file(national_path, {"version": 1, "enabled": True, "keywords": []})
    return _flatten_keywords_payload(data)


def load_keywords_threat(base_dir: str) -> List[str]:
    _, threat_path = _kw_paths(base_dir)
    data = _read_json_file(threat_path, {"version": 1, "enabled": True, "keywords": []})
    return _flatten_keywords_payload(data)


def save_keywords_national(base_dir: str, keywords: List[str]) -> None:
    national_path, _ = _kw_paths(base_dir)
    existing = _read_json_file(national_path, {"version": 2, "enabled": True})
    payload = dict(existing) if isinstance(existing, dict) else {"version": 2, "enabled": True}
    payload["version"] = max(int(payload.get("version", 1) or 1), 2)
    payload["enabled"] = True
    payload["keywords"] = _clean_keywords(keywords)
    _write_json_file(national_path, payload)


def save_keywords_threat(base_dir: str, keywords: List[str]) -> None:
    _, threat_path = _kw_paths(base_dir)
    existing = _read_json_file(threat_path, {"version": 2, "enabled": True})
    payload = dict(existing) if isinstance(existing, dict) else {"version": 2, "enabled": True}
    payload["version"] = max(int(payload.get("version", 1) or 1), 2)
    payload["enabled"] = True
    payload["keywords"] = _clean_keywords(keywords)
    _write_json_file(threat_path, payload)


def ensure_default_keyword_files(base_dir: str) -> None:
    national_path, threat_path = _kw_paths(base_dir)
    if not os.path.isfile(national_path):
        save_keywords_national(base_dir, ["Pakistan", "Pakistani", "Islamabad", "Karachi", "Lahore"])
    if not os.path.isfile(threat_path):
        save_keywords_threat(base_dir, ["blast", "bomb", "attack", "explosion", "terror"])


def _normalize_article(a: Article) -> None:
    try:
        a.ensure_derived_fields()
    except Exception:
        pass
    if not getattr(a, "kw_national_hits", None):
        a.kw_national_hits = list((a.raw or {}).get("kw_national_hits") or [])
    if not getattr(a, "kw_threat_hits", None):
        a.kw_threat_hits = list((a.raw or {}).get("kw_threat_hits") or [])
    if a.shortlisted is None and (a.raw or {}).get("kw_shortlisted") is True:
        a.shortlisted = True
    if (not a.content_length) and a.content_text:
        a.content_length = len(a.content_text)


def _load_articles_from_file(path: str, *, normalize: bool = True) -> List[Article]:
    data = _read_json_file(path, [])
    out: List[Article] = []
    if not isinstance(data, list):
        return out
    for d in data:
        if not isinstance(d, dict):
            continue
        try:
            a = Article.from_dict(d)
            if normalize:
                _normalize_article(a)
            out.append(a)
        except Exception:
            continue
    return out


def _save_articles_to_file(path: str, articles: List[Article]) -> None:
    payload = []
    for a in articles:
        try:
            _normalize_article(a)
            payload.append(a.to_dict())
        except Exception:
            continue
    _write_json_file(path, payload)


def _group_articles(articles: List[Article]) -> Dict[str, Dict[str, List[Article]]]:
    grouped: Dict[str, Dict[str, List[Article]]] = {}
    for a in articles:
        country = (a.country or "").strip() or "UNKNOWN"
        source_slug = (a.source_slug or "").strip() or _safe_slug(a.source_name)
        grouped.setdefault(country, {}).setdefault(source_slug, []).append(a)
    return grouped


def _save_articles_grouped(stage_dir: str, articles: List[Article]) -> None:
    grouped = _group_articles(articles)
    for country, by_source in grouped.items():
        cdir = os.path.join(stage_dir, country)
        _ensure_dir(cdir)
        for source_slug, items in by_source.items():
            path = os.path.join(cdir, f"{source_slug}.json")
            _save_articles_to_file(path, items)


def ensure_news_dir(base_dir: str) -> str:
    return _ensure_dir(os.path.join(base_dir, "data", "news"))


def save_articles_country_source(base_dir: str, articles: List[Article]) -> None:
    news_dir = ensure_news_dir(base_dir)
    _save_articles_grouped(news_dir, articles)


def load_all_articles(base_dir: str, *, normalize: bool = True) -> List[Article]:
    news_dir = ensure_news_dir(base_dir)
    out: List[Article] = []
    if not os.path.isdir(news_dir):
        return out
    for country in os.listdir(news_dir):
        cdir = os.path.join(news_dir, country)
        if not os.path.isdir(cdir):
            continue
        for fname in os.listdir(cdir):
            if not fname.lower().endswith(".json"):
                continue
            out.extend(_load_articles_from_file(os.path.join(cdir, fname), normalize=normalize))
    return out


def runs_root_dir(base_dir: str) -> str:
    return _ensure_dir(os.path.join(base_dir, "data", "runs"))


def run_dir(base_dir: str, run_id: str) -> str:
    rid = (run_id or "").strip()
    if not rid:
        raise ValueError("run_id is required")
    return _ensure_dir(os.path.join(runs_root_dir(base_dir), rid))


def list_run_dirs(base_dir: str) -> List[str]:
    root = runs_root_dir(base_dir)
    out: List[str] = []
    if not os.path.isdir(root):
        return out
    for name in os.listdir(root):
        path = os.path.join(root, name)
        if os.path.isdir(path):
            out.append(path)
    out.sort()
    return out


def ensure_run_structure(base_dir: str, run_id: str) -> Dict[str, str]:
    rdir = run_dir(base_dir, run_id)
    fetched_dir = _ensure_dir(os.path.join(rdir, "fetched"))
    shortlisted_dir = _ensure_dir(os.path.join(rdir, "shortlisted"))
    return {"run_dir": rdir, "fetched_dir": fetched_dir, "shortlisted_dir": shortlisted_dir, "raw_dir": fetched_dir}


def create_new_run(base_dir: str, *, run_id: Optional[str] = None, note: str = "") -> Tuple[str, str]:
    rid = (run_id or "").strip() or _run_id_now_utc()
    paths = ensure_run_structure(base_dir, rid)
    meta_path = os.path.join(paths["run_dir"], "meta.json")
    if not os.path.isfile(meta_path):
        meta = {"version": 3, "run_id": rid, "created_at": _iso_utc_now(), "note": note or "", "capabilities": ["source_registry", "source_health_tracking", "language_detection", "translation_pipeline_hooks", "deduplication"]}
        _write_json_file(meta_path, meta)
    return rid, paths["run_dir"]


def save_run_articles(base_dir: str, run_id: str, articles: List[Article], *, shortlisted: bool = False) -> str:
    paths = ensure_run_structure(base_dir, run_id)
    target = paths["shortlisted_dir"] if shortlisted else paths["fetched_dir"]
    _save_articles_grouped(target, articles)
    return target


def load_run_articles(base_dir: str, run_id: str, *, shortlisted: bool = False, normalize: bool = True) -> List[Article]:
    paths = ensure_run_structure(base_dir, run_id)
    stage_dir = paths["shortlisted_dir"] if shortlisted else paths["fetched_dir"]
    out: List[Article] = []
    if not os.path.isdir(stage_dir):
        return out
    for country in os.listdir(stage_dir):
        cdir = os.path.join(stage_dir, country)
        if not os.path.isdir(cdir):
            continue
        for fname in os.listdir(cdir):
            if fname.lower().endswith(".json"):
                out.extend(_load_articles_from_file(os.path.join(cdir, fname), normalize=normalize))
    return out


def run_brief_paths(base_dir: str, run_id: str) -> Dict[str, str]:
    rdir = run_dir(base_dir, run_id)
    brief_dir = _ensure_dir(os.path.join(rdir, "briefing"))
    return {
        "brief_dir": brief_dir,
        "html_path": os.path.join(brief_dir, "operational_brief.html"),
        "md_path": os.path.join(brief_dir, "operational_brief.md"),
        "json_path": os.path.join(brief_dir, "operational_brief.json"),
    }


def save_run_brief(base_dir: str, run_id: str, html_text: str, payload: Dict[str, Any], markdown_text: str = "") -> Dict[str, str]:
    paths = run_brief_paths(base_dir, run_id)
    with open(paths["html_path"], "w", encoding="utf-8") as handle:
        handle.write(html_text or "")
    with open(paths["md_path"], "w", encoding="utf-8") as handle:
        handle.write(markdown_text or "")
    _write_json_file(paths["json_path"], payload or {})
    return paths


def load_run_brief(base_dir: str, run_id: str) -> Dict[str, Any]:
    paths = run_brief_paths(base_dir, run_id)
    html_text = ""
    markdown_text = ""
    if os.path.isfile(paths["html_path"]):
        try:
            with open(paths["html_path"], "r", encoding="utf-8") as handle:
                html_text = handle.read()
        except Exception:
            html_text = ""
    if os.path.isfile(paths["md_path"]):
        try:
            with open(paths["md_path"], "r", encoding="utf-8") as handle:
                markdown_text = handle.read()
        except Exception:
            markdown_text = ""
    payload = _read_json_file(paths["json_path"], {})
    if not isinstance(payload, dict):
        payload = {}
    payload["html"] = html_text
    payload["markdown"] = markdown_text
    return payload
