from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


def _as_str(v: Any, default: str = "") -> str:
    if v is None:
        return default
    try:
        return str(v)
    except Exception:
        return default


def _as_optional_str(v: Any) -> Optional[str]:
    if v is None:
        return None
    try:
        s = str(v)
    except Exception:
        return None
    return s


def _as_bool_or_none(v: Any) -> Optional[bool]:
    if v is None:
        return None
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return bool(v)
    if isinstance(v, str):
        t = v.strip().lower()
        if t in {"true", "1", "yes", "y"}:
            return True
        if t in {"false", "0", "no", "n"}:
            return False
    return None


def _as_float_or_none(v: Any) -> Optional[float]:
    if v is None or v == "":
        return None
    try:
        return float(v)
    except Exception:
        return None


def _as_int(v: Any, default: int = 0) -> int:
    if v is None or v == "":
        return default
    try:
        return int(v)
    except Exception:
        try:
            return int(float(v))
        except Exception:
            return default


def _as_list_of_str(v: Any) -> List[str]:
    if v is None:
        return []
    if isinstance(v, list):
        out: List[str] = []
        for x in v:
            if x is None:
                continue
            try:
                s = str(x).strip()
            except Exception:
                continue
            if s:
                out.append(s)
        return out
    if isinstance(v, str):
        s = v.strip()
        return [s] if s else []
    return []


def _as_dict(v: Any) -> Dict[str, Any]:
    if isinstance(v, dict):
        return dict(v)
    return {}


def _dedupe_preserve_order(items: List[str]) -> List[str]:
    out: List[str] = []
    seen = set()
    for x in items:
        key = x.casefold()
        if key in seen:
            continue
        seen.add(key)
        out.append(x)
    return out


@dataclass
class Endpoint:
    type: str
    url: str
    note: str = ""
    enabled: bool = True
    category: str = "general"
    update_frequency: str = "unknown"
    last_status: str = "UNKNOWN"
    last_error: str = ""
    last_checked_at: Optional[str] = None
    last_success_at: Optional[str] = None
    last_latency_ms: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "type": self.type,
            "url": self.url,
            "note": self.note,
            "enabled": self.enabled,
            "category": self.category,
            "update_frequency": self.update_frequency,
            "last_status": self.last_status,
            "last_error": self.last_error,
            "last_checked_at": self.last_checked_at,
            "last_success_at": self.last_success_at,
            "last_latency_ms": self.last_latency_ms,
        }

    @staticmethod
    def from_dict(d: Dict[str, Any]) -> "Endpoint":
        return Endpoint(
            type=_as_str(d.get("type", "")),
            url=_as_str(d.get("url", "")),
            note=_as_str(d.get("note", "")),
            enabled=bool(d.get("enabled", True)),
            category=_as_str(d.get("category", "general")),
            update_frequency=_as_str(d.get("update_frequency", "unknown")),
            last_status=_as_str(d.get("last_status", "UNKNOWN")),
            last_error=_as_str(d.get("last_error", "")),
            last_checked_at=_as_optional_str(d.get("last_checked_at")),
            last_success_at=_as_optional_str(d.get("last_success_at")),
            last_latency_ms=_as_int(d.get("last_latency_ms"), 0) or None,
        )


@dataclass
class Source:
    country: str
    name: str
    endpoints: List[Endpoint] = field(default_factory=list)
    enabled: bool = True
    region: str = ""
    languages: List[str] = field(default_factory=list)
    primary_language: str = ""
    source_type: str = "news"
    coverage_scope: str = "national"
    reliability_tier: str = "UNASSESSED"
    homepage_url: str = ""
    tags: List[str] = field(default_factory=list)
    notes: str = ""
    priority: int = 100
    last_status: str = "UNKNOWN"
    last_error: str = ""
    last_checked_at: Optional[str] = None
    last_success_at: Optional[str] = None
    last_article_count: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "country": self.country,
            "name": self.name,
            "enabled": self.enabled,
            "region": self.region,
            "languages": self.languages,
            "primary_language": self.primary_language,
            "source_type": self.source_type,
            "coverage_scope": self.coverage_scope,
            "reliability_tier": self.reliability_tier,
            "homepage_url": self.homepage_url,
            "tags": self.tags,
            "notes": self.notes,
            "priority": self.priority,
            "last_status": self.last_status,
            "last_error": self.last_error,
            "last_checked_at": self.last_checked_at,
            "last_success_at": self.last_success_at,
            "last_article_count": self.last_article_count,
            "endpoints": [e.to_dict() for e in self.endpoints],
        }

    @staticmethod
    def from_dict(d: Dict[str, Any]) -> "Source":
        endpoints_raw = d.get("endpoints", []) or []
        endpoints: List[Endpoint] = []
        if isinstance(endpoints_raw, list):
            for item in endpoints_raw:
                if isinstance(item, dict):
                    endpoints.append(Endpoint.from_dict(item))
        return Source(
            country=_as_str(d.get("country", "")),
            name=_as_str(d.get("name", "")),
            enabled=bool(d.get("enabled", True)),
            region=_as_str(d.get("region", "")),
            languages=_dedupe_preserve_order(_as_list_of_str(d.get("languages", []))),
            primary_language=_as_str(d.get("primary_language", "")),
            source_type=_as_str(d.get("source_type", "news")),
            coverage_scope=_as_str(d.get("coverage_scope", "national")),
            reliability_tier=_as_str(d.get("reliability_tier", "UNASSESSED")),
            homepage_url=_as_str(d.get("homepage_url", "")),
            tags=_dedupe_preserve_order(_as_list_of_str(d.get("tags", []))),
            notes=_as_str(d.get("notes", "")),
            priority=_as_int(d.get("priority", 100), 100),
            last_status=_as_str(d.get("last_status", "UNKNOWN")),
            last_error=_as_str(d.get("last_error", "")),
            last_checked_at=_as_optional_str(d.get("last_checked_at")),
            last_success_at=_as_optional_str(d.get("last_success_at")),
            last_article_count=_as_int(d.get("last_article_count", 0), 0),
            endpoints=endpoints,
        )


@dataclass
class Article:
    id: str
    country: str
    source_name: str
    source_slug: str
    url: str
    title: str
    published_at: Optional[str] = None
    author: Optional[str] = None
    summary: Optional[str] = None
    content_text: Optional[str] = None
    content_length: int = 0
    extraction_method: str = ""
    extraction_notes: List[str] = field(default_factory=list)
    run_id: Optional[str] = None
    run_created_at: Optional[str] = None
    fetched_at: Optional[str] = None
    source_region: Optional[str] = None
    source_languages: List[str] = field(default_factory=list)
    source_primary_language: Optional[str] = None
    source_type: Optional[str] = None
    source_reliability_tier: Optional[str] = None
    source_priority: Optional[int] = None
    detected_language: Optional[str] = None
    translated_title: Optional[str] = None
    translated_text: Optional[str] = None
    translation_status: Optional[str] = None
    translation_provider: Optional[str] = None
    translation_source_language: Optional[str] = None
    translation_target_language: Optional[str] = None
    duplicate_group_key: Optional[str] = None
    is_duplicate: Optional[bool] = None
    keywords_matched: List[str] = field(default_factory=list)
    keywords_national_matched: List[str] = field(default_factory=list)
    keywords_threat_matched: List[str] = field(default_factory=list)
    national_relevant: Optional[bool] = None
    threat_relevant: Optional[bool] = None
    shortlisted: Optional[bool] = None
    kw_national_hits: List[str] = field(default_factory=list)
    kw_threat_hits: List[str] = field(default_factory=list)
    relevance_score: Optional[float] = None
    evidence_strength: Optional[str] = None
    evidence_numeric: Optional[float] = None
    urgency_score: Optional[float] = None
    keyword_intensity: Optional[float] = None
    prepriority_score: Optional[float] = None
    prepriority_bucket: Optional[str] = None
    threat_score: Optional[float] = None
    threat_level: Optional[str] = None
    threat_vector: Optional[str] = None
    one_liner_threat: Optional[str] = None
    reasons: List[str] = field(default_factory=list)
    risk_index: Optional[float] = None
    truth_score: Optional[float] = None
    truth_label: Optional[str] = None
    truth_reasons: List[str] = field(default_factory=list)
    threat_factors: List[str] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)

    def best_title(self) -> str:
        t = (self.title or "").strip()
        if t and t != (self.url or "").strip():
            return t
        u = (self.url or "").strip()
        return u or "Untitled"

    def best_text(self) -> str:
        return (self.translated_text or self.content_text or self.summary or "").strip()

    def original_text(self) -> str:
        return (self.content_text or self.summary or "").strip()

    def has_full_text(self, min_len: int = 200) -> bool:
        return bool(self.content_text and len(self.content_text) >= min_len)

    def analysis_text(self) -> str:
        return (self.translated_text or self.content_text or self.summary or self.title or "").strip()

    def national_hits(self) -> List[str]:
        hits = list(self.kw_national_hits or [])
        if not hits:
            hits = list(self.keywords_national_matched or [])
        if not hits and self.raw:
            hits = list(self.raw.get("kw_national_hits") or [])
        return _dedupe_preserve_order(_as_list_of_str(hits))

    def threat_hits(self) -> List[str]:
        hits = list(self.kw_threat_hits or [])
        if not hits:
            hits = list(self.keywords_threat_matched or [])
        if not hits and self.raw:
            hits = list(self.raw.get("kw_threat_hits") or [])
        return _dedupe_preserve_order(_as_list_of_str(hits))

    def is_shortlisted(self) -> bool:
        if self.shortlisted is True:
            return True
        raw_short = self.raw.get("kw_shortlisted") if isinstance(self.raw, dict) else None
        return raw_short is True

    def ensure_derived_fields(self) -> None:
        self.keywords_matched = _dedupe_preserve_order(_as_list_of_str(self.keywords_matched))
        self.keywords_national_matched = _dedupe_preserve_order(_as_list_of_str(self.keywords_national_matched))
        self.keywords_threat_matched = _dedupe_preserve_order(_as_list_of_str(self.keywords_threat_matched))
        self.kw_national_hits = _dedupe_preserve_order(_as_list_of_str(self.kw_national_hits))
        self.kw_threat_hits = _dedupe_preserve_order(_as_list_of_str(self.kw_threat_hits))
        self.extraction_notes = _dedupe_preserve_order(_as_list_of_str(self.extraction_notes))
        self.reasons = _dedupe_preserve_order(_as_list_of_str(self.reasons))
        self.truth_reasons = _dedupe_preserve_order(_as_list_of_str(self.truth_reasons))
        self.threat_factors = _dedupe_preserve_order(_as_list_of_str(self.threat_factors))
        self.source_languages = _dedupe_preserve_order(_as_list_of_str(self.source_languages))
        if not self.keywords_national_matched and self.keywords_matched:
            self.keywords_national_matched = list(self.keywords_matched)
        if not self.kw_national_hits and self.raw:
            self.kw_national_hits = _dedupe_preserve_order(_as_list_of_str(self.raw.get("kw_national_hits")))
        if not self.kw_threat_hits and self.raw:
            self.kw_threat_hits = _dedupe_preserve_order(_as_list_of_str(self.raw.get("kw_threat_hits")))
        if self.shortlisted is None and self.raw.get("kw_shortlisted") is True:
            self.shortlisted = True
        if (not self.content_length) and self.content_text:
            self.content_length = len(self.content_text)
        if not self.translation_source_language and self.detected_language:
            self.translation_source_language = self.detected_language

    def to_dict(self) -> Dict[str, Any]:
        self.ensure_derived_fields()
        return {"id": self.id, "country": self.country, "source_name": self.source_name, "source_slug": self.source_slug, "url": self.url, "title": self.title, "published_at": self.published_at, "author": self.author, "summary": self.summary, "content_text": self.content_text, "content_length": self.content_length, "extraction_method": self.extraction_method, "extraction_notes": self.extraction_notes, "run_id": self.run_id, "run_created_at": self.run_created_at, "fetched_at": self.fetched_at, "source_region": self.source_region, "source_languages": self.source_languages, "source_primary_language": self.source_primary_language, "source_type": self.source_type, "source_reliability_tier": self.source_reliability_tier, "source_priority": self.source_priority, "detected_language": self.detected_language, "translated_title": self.translated_title, "translated_text": self.translated_text, "translation_status": self.translation_status, "translation_provider": self.translation_provider, "translation_source_language": self.translation_source_language, "translation_target_language": self.translation_target_language, "duplicate_group_key": self.duplicate_group_key, "is_duplicate": self.is_duplicate, "keywords_matched": self.keywords_matched, "keywords_national_matched": self.keywords_national_matched, "keywords_threat_matched": self.keywords_threat_matched, "national_relevant": self.national_relevant, "threat_relevant": self.threat_relevant, "shortlisted": self.shortlisted, "kw_national_hits": self.kw_national_hits, "kw_threat_hits": self.kw_threat_hits, "relevance_score": self.relevance_score, "evidence_strength": self.evidence_strength, "evidence_numeric": self.evidence_numeric, "urgency_score": self.urgency_score, "keyword_intensity": self.keyword_intensity, "prepriority_score": self.prepriority_score, "prepriority_bucket": self.prepriority_bucket, "threat_score": self.threat_score, "threat_level": self.threat_level, "threat_vector": self.threat_vector, "one_liner_threat": self.one_liner_threat, "reasons": self.reasons, "risk_index": self.risk_index, "truth_score": self.truth_score, "truth_label": self.truth_label, "truth_reasons": self.truth_reasons, "threat_factors": self.threat_factors, "raw": self.raw}

    @staticmethod
    def from_dict(d: Dict[str, Any]) -> "Article":
        km = _dedupe_preserve_order(_as_list_of_str(d.get("keywords_matched", [])))
        kn = _dedupe_preserve_order(_as_list_of_str(d.get("keywords_national_matched", [])))
        kt = _dedupe_preserve_order(_as_list_of_str(d.get("keywords_threat_matched", [])))
        if km and not kn:
            kn = list(km)
        raw = _as_dict(d.get("raw", {}))
        kw_nat = _dedupe_preserve_order(_as_list_of_str(d.get("kw_national_hits", [])) or _as_list_of_str(raw.get("kw_national_hits", [])))
        kw_thr = _dedupe_preserve_order(_as_list_of_str(d.get("kw_threat_hits", [])) or _as_list_of_str(raw.get("kw_threat_hits", [])))
        a = Article(id=_as_str(d.get("id", "")), country=_as_str(d.get("country", "")), source_name=_as_str(d.get("source_name", "")), source_slug=_as_str(d.get("source_slug", "")), url=_as_str(d.get("url", "")), title=_as_str(d.get("title", "")), published_at=_as_optional_str(d.get("published_at")), author=_as_optional_str(d.get("author")), summary=_as_optional_str(d.get("summary")), content_text=_as_optional_str(d.get("content_text")), content_length=_as_int(d.get("content_length", 0), 0), extraction_method=_as_str(d.get("extraction_method", "")), extraction_notes=_dedupe_preserve_order(_as_list_of_str(d.get("extraction_notes", []))), run_id=_as_optional_str(d.get("run_id")), run_created_at=_as_optional_str(d.get("run_created_at")), fetched_at=_as_optional_str(d.get("fetched_at")), source_region=_as_optional_str(d.get("source_region")), source_languages=_dedupe_preserve_order(_as_list_of_str(d.get("source_languages", []))), source_primary_language=_as_optional_str(d.get("source_primary_language")), source_type=_as_optional_str(d.get("source_type")), source_reliability_tier=_as_optional_str(d.get("source_reliability_tier")), source_priority=_as_int(d.get("source_priority", 0), 0) or None, detected_language=_as_optional_str(d.get("detected_language")), translated_title=_as_optional_str(d.get("translated_title")), translated_text=_as_optional_str(d.get("translated_text")), translation_status=_as_optional_str(d.get("translation_status")), translation_provider=_as_optional_str(d.get("translation_provider")), translation_source_language=_as_optional_str(d.get("translation_source_language")), translation_target_language=_as_optional_str(d.get("translation_target_language")), duplicate_group_key=_as_optional_str(d.get("duplicate_group_key")), is_duplicate=_as_bool_or_none(d.get("is_duplicate")), keywords_matched=km, keywords_national_matched=kn, keywords_threat_matched=kt, national_relevant=_as_bool_or_none(d.get("national_relevant")), threat_relevant=_as_bool_or_none(d.get("threat_relevant")), shortlisted=_as_bool_or_none(d.get("shortlisted")), kw_national_hits=kw_nat, kw_threat_hits=kw_thr, relevance_score=_as_float_or_none(d.get("relevance_score")), evidence_strength=_as_optional_str(d.get("evidence_strength")), evidence_numeric=_as_float_or_none(d.get("evidence_numeric")), urgency_score=_as_float_or_none(d.get("urgency_score")), keyword_intensity=_as_float_or_none(d.get("keyword_intensity")), prepriority_score=_as_float_or_none(d.get("prepriority_score")), prepriority_bucket=_as_optional_str(d.get("prepriority_bucket")), threat_score=_as_float_or_none(d.get("threat_score")), threat_level=_as_optional_str(d.get("threat_level")), threat_vector=_as_optional_str(d.get("threat_vector")), one_liner_threat=_as_optional_str(d.get("one_liner_threat")), reasons=_dedupe_preserve_order(_as_list_of_str(d.get("reasons", []))), risk_index=_as_float_or_none(d.get("risk_index")), truth_score=_as_float_or_none(d.get("truth_score")), truth_label=_as_optional_str(d.get("truth_label")), truth_reasons=_dedupe_preserve_order(_as_list_of_str(d.get("truth_reasons", []))), threat_factors=_dedupe_preserve_order(_as_list_of_str(d.get("threat_factors", []))), raw=raw)
        a.ensure_derived_fields()
        return a
