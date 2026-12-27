
from __future__ import annotations

import argparse
import html
import json
import os
import platform
import re
import traceback
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional

from .layer2_scoring import (
    _clamp,
    _coerce_float,
    _dedupe_strs,
    _ensure_article_analysis_defaults,
    _safe_text,
)
from .models import Article

# =============================================================================
# LAYER 3: LLM scoring
# =============================================================================

# =============================================================================
def _threat_level_from_score(t: float) -> str:
    t = float(t)
    if t >= 75:
        return "CRITICAL"
    if t >= 50:
        return "HIGH"
    if t >= 25:
        return "MED"
    return "LOW"


def _clean_vector(v: str) -> str:
    v = (v or "").strip().upper()
    allowed = {"MILITARY", "TERROR", "CYBER", "DIPLO", "ECON", "INTERNAL", "OTHER"}
    return v if v in allowed else "OTHER"


def _extract_json_object(text: str) -> Optional[dict]:
    if not text:
        return None

    t = text.strip()

    try:
        obj = json.loads(t)
        if isinstance(obj, dict):
            return obj
    except Exception:
        pass

    m = re.search(r"\{[\s\S]*\}", t)
    if not m:
        return None

    blob = m.group(0)
    try:
        obj = json.loads(blob)
        if isinstance(obj, dict):
            return obj
    except Exception:
        return None

    return None


def _sanitize_for_llm(s: str) -> str:
    s = (s or "").replace("\x00", "")
    s = s.replace("\r\n", "\n").replace("\r", "\n")
    return s


def _env_int(name: str, default: int) -> int:
    try:
        value = int(str(os.environ.get(name, "")).strip())
        return value if value > 0 else default
    except Exception:
        return default


def _context_candidates() -> List[int]:
    requested = _env_int("PAK_OSINT_LLM_N_CTX", 32768)
    ladder = [requested, 24576, 16384, 12288, 8192, 4096, 2048, 1024]
    seen: List[int] = []
    for value in ladder:
        if value > 0 and value not in seen:
            seen.append(value)
    return seen


def _batch_for_ctx(n_ctx: int) -> int:
    requested = _env_int("PAK_OSINT_LLM_N_BATCH", min(1024, max(128, n_ctx // 4)))
    return max(64, min(requested, n_ctx))


def _prompt_budget_for_ctx(n_ctx: int) -> int:
    reserve = 512
    budget = max(2048, n_ctx - reserve)
    return min(budget, max(2048, int(n_ctx * 0.8)))


def _brief_completion_tokens_for_ctx(n_ctx: int) -> int:
    return max(400, min(1200, int(n_ctx * 0.08)))


def _gpu_layer_candidates() -> List[int]:
    raw = str(os.environ.get("PAK_OSINT_LLM_N_GPU_LAYERS", "")).strip()
    if raw:
        try:
            value = int(raw)
            return [value]
        except Exception:
            pass
    return [-1, 40, 30, 20, 10, 0]


def _build_llm_prompt(a: Article) -> str:
    title = _safe_text(a.title)
    published = _safe_text(a.published_at)
    source = _safe_text(a.source_name)
    country = _safe_text(a.country)
    url = _safe_text(a.url)
    text = _safe_text(a.content_text or a.summary or "")
    text = text[:24000]

    spec = {
        "threat_score": "number 0-100",
        "threat_level": "LOW|MED|HIGH|CRITICAL (must match score thresholds)",
        "threat_vector": "MILITARY|TERROR|CYBER|DIPLO|ECON|INTERNAL|OTHER",
        "one_liner_threat": "one sentence",
        "reasons": "2-4 short bullet strings",
    }

    return (
        "You are an OSINT threat analyst for Pakistan.\n"
        "Task: Evaluate the threat severity of the article for Pakistan.\n"
        "Output MUST be a single valid JSON object and nothing else.\n"
        "Schema:\n"
        f"{json.dumps(spec, ensure_ascii=False)}\n\n"
        "Threat score thresholds:\n"
        "0-24 LOW, 25-49 MED, 50-74 HIGH, 75-100 CRITICAL.\n\n"
        "Article:\n"
        f"Title: {title}\n"
        f"Published: {published}\n"
        f"Source: {source}\n"
        f"SourceCountry: {country}\n"
        f"URL: {url}\n"
        f"Text:\n{text}\n\n"
        "Now output the JSON object."
    )


def _build_llm_prompt_with_budget(a: Article, llm, *, max_prompt_tokens: int) -> str:
    title = _sanitize_for_llm(_safe_text(a.title))
    published = _sanitize_for_llm(_safe_text(a.published_at))
    source = _sanitize_for_llm(_safe_text(a.source_name))
    country = _sanitize_for_llm(_safe_text(a.country))
    url = _sanitize_for_llm(_safe_text(a.url))

    spec = {
        "threat_score": "number 0-100",
        "threat_level": "LOW|MED|HIGH|CRITICAL (must match score thresholds)",
        "threat_vector": "MILITARY|TERROR|CYBER|DIPLO|ECON|INTERNAL|OTHER",
        "one_liner_threat": "one sentence",
        "reasons": "2-4 short bullet strings",
    }

    header = (
        "You are an OSINT threat analyst for Pakistan.\n"
        "Task: Evaluate the threat severity of the article for Pakistan.\n"
        "Output MUST be a single valid JSON object and nothing else.\n"
        "Schema:\n"
        f"{json.dumps(spec, ensure_ascii=False)}\n\n"
        "Threat score thresholds:\n"
        "0-24 LOW, 25-49 MED, 50-74 HIGH, 75-100 CRITICAL.\n\n"
        "Article:\n"
        f"Title: {title}\n"
        f"Published: {published}\n"
        f"Source: {source}\n"
        f"SourceCountry: {country}\n"
        f"URL: {url}\n"
        "Text:\n"
    )
    footer = "\n\nNow output the JSON object."

    full_text = _sanitize_for_llm(_safe_text(a.content_text or a.summary or ""))

    text_slice = full_text[:24000]

    def tok_count(p: str) -> int:
        try:
            return len(llm.tokenize(p.encode("utf-8", errors="ignore")))
        except Exception:
            return max(1, len(p) // 3)

    while True:
        prompt = header + text_slice + footer
        if tok_count(prompt) <= max_prompt_tokens:
            return prompt

        if len(text_slice) <= 900:
            tiny = text_slice[:900].rstrip() + " ...[TRUNCATED]"
            return header + tiny + footer

        text_slice = text_slice[: int(len(text_slice) * 0.75)]


def _load_llama(model_path: str, progress_cb: Optional[Callable[[str], None]] = None):
    def log(msg: str) -> None:
        if progress_cb:
            progress_cb(msg)

    log("[LLM][DBG] Enter _load_llama()")
    log(f"[LLM][DBG] model_path={model_path!r}")
    log(f"[LLM][DBG] os.getcwd()={os.getcwd()!r}")
    log(f"[LLM][DBG] platform={platform.platform()}")
    log(f"[LLM][DBG] python={platform.python_version()} ({platform.python_implementation()})")
    log(f"[LLM][DBG] machine={platform.machine()} processor={platform.processor()}")
    log(f"[LLM][DBG] pid={os.getpid()}")

    if not model_path or not os.path.isfile(model_path):
        raise RuntimeError(f"Model file not found: {model_path}")

    try:
        size_bytes = os.path.getsize(model_path)
        log(f"[LLM][DBG] model_size_bytes={size_bytes}")
        log(f"[LLM][DBG] model_size_gb={size_bytes / 1024 / 1024 / 1024:.2f}")
    except Exception as ex:
        log(f"[LLM][DBG] getsize failed: {type(ex).__name__}: {ex}")

    log("[LLM][DBG] Importing llama_cpp...")
    try:
        import llama_cpp  # type: ignore
        log(f"[LLM][DBG] llama_cpp imported from: {getattr(llama_cpp, '__file__', 'UNKNOWN')}")
        log(f"[LLM][DBG] llama_cpp version: {getattr(llama_cpp, '__version__', 'UNKNOWN')}")
        from llama_cpp import Llama  # type: ignore
        log("[LLM][DBG] from llama_cpp import Llama OK")
    except Exception as ex:
        tb = traceback.format_exc()
        log(f"[LLM][DBG] llama_cpp import failed: {type(ex).__name__}: {ex}")
        log(tb)
        raise

    threads = max(1, min(8, os.cpu_count() or 4))
    log(f"[LLM][DBG] os.cpu_count()={os.cpu_count()} threads={threads}")

    gpu_supported = False
    try:
        support_fn = getattr(llama_cpp, "llama_supports_gpu_offload", None)
        if callable(support_fn):
            gpu_supported = bool(support_fn())
    except Exception:
        gpu_supported = False
    log(f"[LLM][DBG] gpu_offload_supported={gpu_supported}")

    last_error: Optional[Exception] = None
    gpu_ladder = _gpu_layer_candidates()
    if not gpu_supported and 0 not in gpu_ladder:
        gpu_ladder.append(0)
    elif gpu_supported and 0 not in gpu_ladder:
        gpu_ladder = gpu_ladder + [0]

    for n_gpu_layers in gpu_ladder:
        mode = "GPU" if n_gpu_layers != 0 else "CPU"
        for n_ctx in _context_candidates():
            params = {
                "model_path": model_path,
                "n_ctx": n_ctx,
                "n_threads": threads,
                "n_gpu_layers": n_gpu_layers,
                "use_mmap": True,
                "use_mlock": False,
                "n_batch": _batch_for_ctx(n_ctx),
                "verbose": False,
            }
            log(f"[LLM][DBG] Trying {mode} init with params: {json.dumps(params, ensure_ascii=False)}")
            log("[LLM][DBG] About to call Llama(...) constructor")
            try:
                llm = Llama(**params)
                setattr(llm, "_pak_osint_n_ctx", n_ctx)
                setattr(llm, "_pak_osint_n_batch", params["n_batch"])
                setattr(llm, "_pak_osint_n_gpu_layers", n_gpu_layers)
                log(
                    f"[LLM][DBG] Llama(...) constructed successfully with mode={mode} "
                    f"n_ctx={n_ctx} n_batch={params['n_batch']} n_gpu_layers={n_gpu_layers}"
                )
                return llm
            except Exception as ex:
                last_error = ex
                log(
                    f"[LLM][DBG] Llama init failed for mode={mode} "
                    f"n_ctx={n_ctx} n_gpu_layers={n_gpu_layers}: {type(ex).__name__}: {ex}"
                )

    if last_error is not None:
        raise last_error
    raise RuntimeError("Unable to initialize llama model.")


def _apply_llm_fallback(a: Article, note: str) -> None:
    _ensure_article_analysis_defaults(a)

    a.threat_score = float(a.threat_score or 0.0)
    a.threat_level = a.threat_level or _threat_level_from_score(float(a.threat_score or 0.0))
    a.threat_vector = a.threat_vector or "OTHER"
    a.one_liner_threat = a.one_liner_threat or ""
    a.reasons = _dedupe_strs([str(x) for x in (a.reasons or [])])
    a.extraction_notes.append(note)


def run_layer3_llm_scoring(
    articles: List[Article],
    model_path: str,
    *,
    progress_cb: Optional[Callable[[str], None]] = None,
) -> None:
    """
    Runs LLM scoring in-place on the given list of articles.
    """
    model_path = (model_path or "").strip()
    if not model_path or not os.path.isfile(model_path):
        raise RuntimeError(f"Model file not found: {model_path}")

    if progress_cb:
        progress_cb("[LLM] Loading model...")

    try:
        llm = _load_llama(model_path, progress_cb=progress_cb)
    except Exception as ex:
        if progress_cb:
            progress_cb(f"[LLM][DBG] Model load exception: {type(ex).__name__}: {ex}")
            progress_cb(traceback.format_exc())
        raise

    if progress_cb:
        progress_cb("[LLM] Model loaded OK.")

    effective_ctx = int(getattr(llm, "_pak_osint_n_ctx", 8192) or 8192)
    effective_gpu_layers = int(getattr(llm, "_pak_osint_n_gpu_layers", 0) or 0)
    max_prompt_tokens = _prompt_budget_for_ctx(effective_ctx)
    if progress_cb:
        mode = "GPU" if effective_gpu_layers != 0 else "CPU"
        progress_cb(
            f"[LLM] Using {mode} mode with context window {effective_ctx}, "
            f"gpu_layers={effective_gpu_layers}, prompt budget {max_prompt_tokens}."
        )

    for idx, a in enumerate(articles, start=1):
        _ensure_article_analysis_defaults(a)

        if progress_cb:
            progress_cb(f"LLM scoring {idx}/{len(articles)}")

        try:
            prompt = _build_llm_prompt_with_budget(a, llm, max_prompt_tokens=max_prompt_tokens)
            out = llm(
                prompt,
                max_tokens=128,
                temperature=0.2,
                top_p=0.9,
                stop=["\n\n\n"],
            )
        except OSError as ex:
            _apply_llm_fallback(a, f"LLM_ERROR: {type(ex).__name__}: {ex}")
            continue
        except Exception as ex:
            _apply_llm_fallback(a, f"LLM_ERROR: {type(ex).__name__}: {ex}")
            continue

        text = ""
        try:
            text = out["choices"][0]["text"]
        except Exception:
            text = str(out)

        obj = _extract_json_object(text)
        if not obj:
            _apply_llm_fallback(a, "LLM_PARSE_ERROR: could not extract JSON")
            continue

        t = _clamp(_coerce_float(obj.get("threat_score", 0.0), 0.0), 0.0, 100.0)
        vec = _clean_vector(str(obj.get("threat_vector", "") or "OTHER"))
        one = _safe_text(obj.get("one_liner_threat", "") or "")

        rs = obj.get("reasons", [])
        if not isinstance(rs, list):
            rs = []
        reasons = [str(x).strip() for x in rs if str(x).strip()]
        reasons = _dedupe_strs(reasons[:4])

        a.threat_score = float(t)
        a.threat_level = _threat_level_from_score(float(t))
        a.threat_vector = vec
        a.one_liner_threat = one
        a.reasons = reasons


# =============================================================================
# FINAL RISK INDEX
# =============================================================================
def compute_risk_index(articles: List[Article]) -> None:
    """
    RiskIndex = 0.45*T + 0.35*R + 0.10*U + 0.10*E
    """
    for a in articles:
        _ensure_article_analysis_defaults(a)

        t = float(a.threat_score or 0.0)
        r = float(a.relevance_score or 0.0)
        u = float(a.urgency_score or 20.0)
        e = float(a.evidence_numeric or 25.0)

        risk = 0.45 * t + 0.35 * r + 0.10 * u + 0.10 * e
        a.risk_index = float(_clamp(risk, 0.0, 100.0))


# =============================================================================
# Legacy stubs retained for compatibility
# =============================================================================
def run_truth_layer_stub(articles: List[Article]) -> List[Article]:
    for a in articles:
        a.truth_score = a.truth_score
        a.truth_label = a.truth_label
    return articles


def run_threat_layer_stub(articles: List[Article]) -> List[Article]:
    for a in articles:
        a.threat_score = a.threat_score
        a.threat_level = a.threat_level
    return articles


def run_layer3(articles: List[Article], model_path: str, *, progress_cb: Optional[Callable[[str], None]] = None) -> List[Article]:
    run_layer3_llm_scoring(articles, model_path, progress_cb=progress_cb)
    compute_risk_index(articles)
    return articles


def generate_operational_brief_data(
    articles: List[Article],
    *,
    model_path: str = "",
    use_llm: bool = False,
) -> Dict[str, Any]:
    def clean_brief_text(text: Any, fallback: str = "") -> str:
        raw = html.unescape(_safe_text(text))
        if any(token in raw for token in ("â€™", "â€œ", "â€", "Ã")):
            try:
                raw = raw.encode("latin-1", errors="ignore").decode("utf-8", errors="ignore")
            except Exception:
                pass
        raw = re.sub(r"\s+", " ", raw).strip()
        return raw or fallback

    def confidence_for(article: Article) -> str:
        evidence = float(getattr(article, "evidence_numeric", None) or 0.0)
        has_text = bool(article.content_text and len(article.content_text) >= 200)
        reasons = len(getattr(article, "reasons", None) or [])
        if evidence >= 65 and has_text and reasons >= 2:
            return "HIGH"
        if evidence >= 35 and has_text:
            return "MEDIUM"
        return "LOW"

    def operational_impact_for(article: Article) -> str:
        vector = str(getattr(article, "threat_vector", None) or "OTHER").upper()
        mapping = {
            "MILITARY": "Potential implications for military readiness, border posture, or regional force protection.",
            "TERROR": "Potential implications for internal security, counterterror operations, and force protection.",
            "CYBER": "Potential implications for cyber resilience and critical infrastructure security.",
            "DIPLO": "Potential implications for diplomatic positioning, crisis signaling, and external coordination.",
            "ECON": "Potential implications for economic stability, logistics, and energy security.",
            "INTERNAL": "Potential implications for internal stability, civil order, and political temperature.",
            "OTHER": "Potential implications require analyst validation before operational escalation.",
        }
        return mapping.get(vector, mapping["OTHER"])

    def pakistan_relevance_for(article: Article) -> str:
        source = (article.source_name or "").strip()
        country = (article.country or "").strip() or "regional reporting"
        title = clean_brief_text(article.best_title())
        if country.upper() == "PAKISTAN":
            return "Directly relevant because the reporting is centered on Pakistan and may affect national security, internal stability, or strategic decision-making."
        if "hormuz" in title.lower() or "iran" in title.lower():
            return "Relevant because Iran- or Hormuz-related escalation can affect Pakistan's energy security, sea lines, trade routing, and military planning."
        if "india" in title.lower() or "afghanistan" in title.lower():
            return "Relevant because neighboring-state developments can quickly alter Pakistan's border posture, diplomatic signaling, or internal security conditions."
        return f"Potentially relevant because {source or country} reporting may shape the regional operating picture, but it still requires analyst validation."

    def recommended_action_for(article: Article) -> str:
        level = str(getattr(article, "threat_level", None) or "LOW").upper()
        vector = str(getattr(article, "threat_vector", None) or "OTHER").upper()
        country = clean_brief_text(article.country).upper()
        title = clean_brief_text(article.best_title()).lower()
        if level in {"HIGH", "CRITICAL"} and vector == "MILITARY":
            return "Raise military watch posture, review border and maritime contingency reporting, and flag any trigger that changes force-protection requirements."
        if level in {"HIGH", "CRITICAL"} and vector == "CYBER":
            return "Alert cyber defenders and critical-infrastructure stakeholders, and validate whether the activity changes Pakistan-facing cyber risk in the next 24 hours."
        if level in {"HIGH", "CRITICAL"} and vector in {"TERROR", "INTERNAL"}:
            return "Push to internal-security watch officers, validate whether the reporting changes domestic threat posture, and review any near-term protection requirement."
        if level in {"HIGH", "CRITICAL"} and vector == "ECON":
            return "Alert energy and logistics planners if the reporting implies disruption to sea lines, fuel flows, or supply continuity."
        if level in {"HIGH", "CRITICAL"} and (country in {"IRAN", "AFGHANISTAN", "INDIA"} or any(term in title for term in ("hormuz", "border", "kashmir"))):
            return "Maintain elevated watch and prepare a short update if the situation crosses a clear trigger threshold affecting Pakistan within 24 hours."
        if level == "MED":
            return "No immediate action required; retain on priority watch and update only if corroboration or a sharper Pakistan impact emerges."
        return "No action required beyond background monitoring."

    def gaps_for(article: Article) -> str:
        confidence = confidence_for(article)
        if confidence == "LOW":
            return "Low confidence. Do not escalate without corroboration, source review, and a clearer Pakistan-specific consequence."
        if not (getattr(article, "reasons", None) or []):
            return "Rationale is thin. Treat as provisional until the trigger, time horizon, and Pakistan impact are clearer."
        return "No major gap beyond routine corroboration and trigger monitoring."

    def pakistan_impact_score(article: Article) -> float:
        title = clean_brief_text(article.best_title()).lower()
        text = clean_brief_text(article.analysis_text()).lower()
        country = clean_brief_text(article.country).upper()
        vector = str(getattr(article, "threat_vector", None) or "OTHER").upper()
        risk = float(getattr(article, "risk_index", None) or getattr(article, "threat_score", None) or getattr(article, "prepriority_score", None) or 0.0)
        score = 0.0
        if country == "PAKISTAN":
            score += 55
        if any(term in title or term in text for term in ("pakistan", "pakistani", "islamabad", "karachi", "lahore", "quetta", "balochistan", "khyber", "rawalpindi", "gwadar")):
            score += 30
        if any(term in title or term in text for term in ("india", "kashmir", "line of control", "afghanistan", "torkham", "chaman", "iran", "hormuz", "arabian sea", "maritime", "energy", "border")):
            score += 18
        if vector in {"MILITARY", "TERROR", "CYBER"}:
            score += 14
        elif vector in {"ECON", "DIPLO", "INTERNAL"}:
            score += 8
        score += 0.2 * risk
        return _clamp(score, 0.0, 100.0)

    def is_noise_article(article: Article) -> bool:
        title = clean_brief_text(article.best_title()).lower()
        text = clean_brief_text(article.analysis_text()).lower()
        country = clean_brief_text(article.country).upper()
        if any(term in title for term in ("murder trial", "cold case", "celebrity", "academy cadet", "mafia arrest", "wife released", "photo of the day")):
            return True
        if country not in {"PAKISTAN", "INDIA", "AFGHANISTAN", "IRAN", "CHINA", "UNITED ARAB EMIRATES", "SAUDI ARABIA", "QATAR", "UNITED STATES", "UNITED KINGDOM"}:
            if not any(term in title or term in text for term in ("pakistan", "hormuz", "india", "afghanistan", "iran", "china", "arabian sea", "gulf", "kashmir", "border", "terror", "cyber")):
                return True
        return False

    def watch_level_for(article: Article, impact_score: Optional[float] = None) -> str:
        level = str(getattr(article, "threat_level", None) or "LOW").upper()
        vector = str(getattr(article, "threat_vector", None) or "OTHER").upper()
        confidence = confidence_for(article)
        impact = float(impact_score if impact_score is not None else pakistan_impact_score(article))
        if level == "CRITICAL" and confidence != "LOW" and impact >= 78:
            return "IMMEDIATE"
        if level == "HIGH" and vector in {"MILITARY", "TERROR", "CYBER"} and confidence == "HIGH" and impact >= 72:
            return "IMMEDIATE"
        if level in {"HIGH", "CRITICAL"} and impact >= 60:
            return "ELEVATED"
        if level == "MED" and impact >= 52 and confidence != "LOW":
            return "ELEVATED"
        return "MONITOR"

    def operational_relevance_score(article: Article) -> float:
        title = clean_brief_text(article.best_title()).lower()
        source = clean_brief_text(article.source_name).lower()
        country = clean_brief_text(article.country).upper()
        vector = str(getattr(article, "threat_vector", None) or "OTHER").upper()
        level = str(getattr(article, "threat_level", None) or "LOW").upper()
        risk = float(getattr(article, "risk_index", None) or getattr(article, "threat_score", None) or getattr(article, "prepriority_score", None) or 0.0)
        score = risk
        if country == "PAKISTAN":
            score += 35
        if any(term in title for term in ("pakistan", "islamabad", "balochistan", "khyber", "karachi", "lahore", "quetta")):
            score += 30
        if any(term in title for term in ("iran", "hormuz", "india", "afghanistan", "china", "border", "missile", "naval", "military", "attack", "cyber", "energy")):
            score += 18
        if vector in {"MILITARY", "TERROR", "CYBER"}:
            score += 16
        elif vector in {"DIPLO", "ECON", "INTERNAL"}:
            score += 8
        if level in {"HIGH", "CRITICAL"}:
            score += 18
        elif level == "MED":
            score += 8
        if "reuters" in clean_brief_text(article.author).lower() or "reuters" in source:
            score += 5
        if vector == "OTHER" and level == "LOW":
            score -= 18
        if any(term in title for term in ("epstein", "artemis", "moon", "photo", "immigration", "wife released", "bill gates", "celebrity")):
            score -= 32
        return score

    def domain_for(article: Article) -> str:
        title = clean_brief_text(article.best_title()).lower()
        text = clean_brief_text(article.analysis_text()).lower()
        country = clean_brief_text(article.country).upper()
        vector = str(getattr(article, "threat_vector", None) or "OTHER").upper()
        if vector == "CYBER":
            return "Cyber"
        if country == "INDIA" or any(term in title or term in text for term in ("india", "line of control", "kashmir", "eastern border")):
            return "Eastern Border / India"
        if country == "AFGHANISTAN" or any(term in title or term in text for term in ("afghanistan", "western border", "torkham", "chaman")):
            return "Western Border / Afghanistan"
        if country in {"IRAN", "UNITED ARAB EMIRATES", "SAUDI ARABIA", "QATAR"} or any(term in title or term in text for term in ("iran", "hormuz", "gulf", "arabian sea", "maritime", "oil", "energy", "shipping")):
            return "Iran / Gulf / Maritime / Energy"
        if vector == "MILITARY" and country == "PAKISTAN":
            return "Internal Security / Domestic Stability"
        if vector == "MILITARY":
            return "Military / External Posture"
        if vector == "DIPLO":
            return "Diplomatic / External Posture"
        if vector == "ECON":
            return "Economic / Energy"
        if vector in {"TERROR", "INTERNAL"} or country == "PAKISTAN":
            return "Internal Security / Domestic Stability"
        return "Regional Developments"

    def theme_label_for(article: Article) -> str:
        title = clean_brief_text(article.best_title()).lower()
        domain = domain_for(article)
        if domain == "Iran / Gulf / Maritime / Energy":
            if "hormuz" in title:
                return "Hormuz / Maritime Disruption"
            if "energy" in title or "oil" in title or "shipping" in title:
                return "Regional Energy And Shipping Risk"
            return "Iran / Gulf Escalation"
        if domain == "Eastern Border / India":
            if "kashmir" in title or "line of control" in title:
                return "India Border / Kashmir Signaling"
            return "India-Related Security Pressure"
        if domain == "Western Border / Afghanistan":
            return "Afghanistan Border Stability"
        if domain == "Cyber":
            return "Cyber Threat Activity"
        if domain == "Internal Security / Domestic Stability":
            if "balochistan" in title:
                return "Domestic Militant Activity In Balochistan"
            return "Domestic Security Pressure"
        return domain

    def item_snapshot(article: Article) -> Dict[str, Any]:
        impact_score = pakistan_impact_score(article)
        return {
            "title": clean_brief_text(article.best_title(), "Untitled"),
            "source": clean_brief_text(article.source_name),
            "country": clean_brief_text(article.country),
            "published_at": clean_brief_text(article.published_at),
            "risk_index": round(float(getattr(article, "risk_index", None) or 0.0), 1),
            "threat_level": str(getattr(article, "threat_level", None) or "LOW").upper(),
            "threat_vector": str(getattr(article, "threat_vector", None) or "OTHER").upper(),
            "confidence": confidence_for(article),
            "watch_level": watch_level_for(article, impact_score),
            "summary": clean_brief_text(getattr(article, "one_liner_threat", None) or article.summary or "", "No analyst summary available.")[:260],
            "reasons": [clean_brief_text(reason) for reason in (getattr(article, "reasons", None) or [])[:4] if clean_brief_text(reason)],
            "pakistan_relevance": pakistan_relevance_for(article),
            "recommended_action": recommended_action_for(article),
            "operational_impact": operational_impact_for(article),
            "gaps": gaps_for(article),
            "domain": domain_for(article),
            "theme": theme_label_for(article),
            "pakistan_impact_score": round(impact_score, 1),
            "is_noise": is_noise_article(article),
            "operational_score": round(operational_relevance_score(article), 1),
        }

    def synthesize_domain_assessment(domain: str, items: List[Dict[str, Any]]) -> str:
        high = sum(1 for item in items if item["threat_level"] in {"HIGH", "CRITICAL"})
        immediate = sum(1 for item in items if item["watch_level"] == "IMMEDIATE")
        if high:
            return (
                f"{domain} remains active in the current review window, with {high} high-grade item(s) and "
                f"{immediate} item(s) requiring immediate command awareness."
            )
        if items:
            return (
                f"{domain} remains present in reporting, but current indicators are better suited for active monitoring "
                f"than immediate escalation."
            )
        return f"No reviewed items materially shaped the {domain.lower()} picture in this batch."

    def synthesize_domain_significance(items: List[Dict[str, Any]]) -> str:
        confidence_counts: Dict[str, int] = {}
        for item in items:
            confidence_counts[item["confidence"]] = confidence_counts.get(item["confidence"], 0) + 1
        lead_conf = sorted(confidence_counts.items(), key=lambda kv: kv[1], reverse=True)
        lead_label = lead_conf[0][0] if lead_conf else "LOW"
        return (
            f"Assessment rests on {len(items)} reviewed item(s), with evidence quality centered around {lead_label.lower()} confidence "
            f"and reinforced by recurring Layer 3 threat rationales."
        )

    def evidence_lines(items: List[Dict[str, Any]], *, limit: int = 4) -> List[str]:
        lines: List[str] = []
        for item in items[:limit]:
            reasons = list(item.get("reasons") or [])
            reason_text = f" Indicators: {', '.join(reasons[:2])}." if reasons else ""
            lines.append(
                f"{item['watch_level']} | {item['threat_level']} {item['threat_vector']} | "
                f"{item['summary']}{reason_text}"
            )
        return lines

    def command_assessment_for(items: List[Dict[str, Any]], high_count: int, immediate_count: int) -> str:
        if not items:
            return "No Layer 3-reviewed reporting is available for the current threat brief."
        dominant_domain = items[0].get("domain") or "regional picture"
        if immediate_count:
            return (
                f"The reviewed reporting shows an active threat picture this morning, led by {dominant_domain.lower()} developments. "
                f"{immediate_count} issue(s) require immediate attention and {high_count} item(s) sit at high or critical threat levels."
            )
        if high_count:
            return (
                f"The reviewed reporting does not yet indicate a single crisis trigger, but {high_count} high-grade item(s) require "
                f"elevated attention, led by {dominant_domain.lower()} developments."
            )
        return (
            f"The current morning picture is dominated by monitoring requirements rather than immediate escalation, with "
            f"{dominant_domain.lower()} remaining the lead theme for continued watch."
        )

    reviewed_articles = [article for article in articles if getattr(article, "threat_score", None) is not None]
    ranked = sorted(
        reviewed_articles,
        key=lambda a: (
            pakistan_impact_score(a),
            operational_relevance_score(a),
            float(getattr(a, "risk_index", None) or getattr(a, "threat_score", None) or getattr(a, "prepriority_score", None) or -1.0),
        ),
        reverse=True,
    )
    all_reviewed_items = [item_snapshot(article) for article in ranked]
    reviewed_items = [
        item for item in all_reviewed_items
        if not item["is_noise"]
        and (
            item["pakistan_impact_score"] >= 52
            or (item["threat_level"] in {"HIGH", "CRITICAL"} and item["confidence"] != "LOW" and item["pakistan_impact_score"] >= 45)
        )
    ]
    threat_distribution: Dict[str, int] = {}
    vector_distribution: Dict[str, int] = {}
    confidence_distribution: Dict[str, int] = {}
    for item in reviewed_items:
        key = f"{item['threat_vector']} / {item['threat_level']}"
        threat_distribution[key] = threat_distribution.get(key, 0) + 1
        vector_distribution[item["threat_vector"]] = vector_distribution.get(item["threat_vector"], 0) + 1
        confidence_distribution[item["confidence"]] = confidence_distribution.get(item["confidence"], 0) + 1

    high_count = sum(1 for item in reviewed_items if item["threat_level"] in {"HIGH", "CRITICAL"})
    domain_map: Dict[str, List[Dict[str, Any]]] = {}
    for item in reviewed_items:
        domain_map.setdefault(item["domain"], []).append(item)

    theme_groups: Dict[str, Dict[str, Any]] = {}
    for item in reviewed_items:
        key = f"{item['domain']}::{item['theme']}"
        group = theme_groups.setdefault(
            key,
            {
                "domain": item["domain"],
                "theme": item["theme"],
                "items": [],
                "max_impact": 0.0,
                "max_risk": 0.0,
                "watch_level": "MONITOR",
            },
        )
        group["items"].append(item)
        group["max_impact"] = max(float(group["max_impact"]), float(item["pakistan_impact_score"]))
        group["max_risk"] = max(float(group["max_risk"]), float(item["risk_index"]))
        if item["watch_level"] == "IMMEDIATE":
            group["watch_level"] = "IMMEDIATE"
        elif item["watch_level"] == "ELEVATED" and group["watch_level"] != "IMMEDIATE":
            group["watch_level"] = "ELEVATED"

    theme_list = sorted(
        theme_groups.values(),
        key=lambda group: (
            2 if group["watch_level"] == "IMMEDIATE" else 1 if group["watch_level"] == "ELEVATED" else 0,
            float(group["max_impact"]),
            float(group["max_risk"]),
        ),
        reverse=True,
    )
    for group in theme_list:
        items = sorted(
            group["items"],
            key=lambda item: (float(item["pakistan_impact_score"]), float(item["risk_index"]), float(item["operational_score"])),
            reverse=True,
        )
        group["items"] = items
        group["summary"] = items[0]["summary"]
        group["confidence"] = items[0]["confidence"]
        group["recommended_action"] = items[0]["recommended_action"]
        group["reasons"] = _dedupe_strs([reason for item in items for reason in list(item.get("reasons") or [])])[:4]

    immediate_themes = [group for group in theme_list if group["watch_level"] == "IMMEDIATE"][:3]
    elevated_themes = [group for group in theme_list if group["watch_level"] == "ELEVATED"][:4]
    monitor_themes = [group for group in theme_list if group["watch_level"] == "MONITOR"][:3]
    immediate_count = len(immediate_themes)
    elevated_count = len(elevated_themes)

    domain_sections: List[Dict[str, Any]] = []
    for domain, items in sorted(
        domain_map.items(),
        key=lambda kv: max(float(item.get("operational_score") or 0.0) for item in kv[1]),
        reverse=True,
    ):
        top = sorted(items, key=lambda item: (float(item.get("pakistan_impact_score") or 0.0), float(item.get("operational_score") or 0.0)), reverse=True)
        level_counts: Dict[str, int] = {}
        for item in top:
            level_counts[item["threat_level"]] = level_counts.get(item["threat_level"], 0) + 1
        domain_themes = [group for group in theme_list if group["domain"] == domain][:2]
        watch = "IMMEDIATE" if any(group["watch_level"] == "IMMEDIATE" for group in domain_themes) else ("ELEVATED" if any(group["watch_level"] == "ELEVATED" for group in domain_themes) else "MONITOR")
        domain_sections.append(
            {
                "domain": domain,
                "watch_level": watch,
                "assessment": synthesize_domain_assessment(domain, top),
                "significance": synthesize_domain_significance(top),
                "level_counts": level_counts,
                "supporting_indicators": evidence_lines(top, limit=2),
                "recommended_attention": _dedupe_strs([str(group.get("recommended_action") or "") for group in domain_themes])[:2],
            }
        )

    immediate_concerns = [
        f"{group['theme']}: {group['summary']}"
        for group in immediate_themes
    ][:5]
    issues_to_monitor = [
        f"{group['theme']}: {group['summary']}"
        for group in elevated_themes + monitor_themes
    ][:6]
    reporting_gaps = _dedupe_strs([str(item.get("gaps") or "") for item in reviewed_items if item.get("gaps")])[:5]
    priority_actions = _dedupe_strs([str(group.get("recommended_action") or "") for group in immediate_themes + elevated_themes if group.get("recommended_action")])[:5]
    watchpoints = _dedupe_strs([
        f"{group['theme']}: {group['summary']}"
        for group in immediate_themes + elevated_themes
    ])[:6]

    top_domains = [section["domain"] for section in domain_sections[:3]]
    top_vectors = [vector for vector, _ in sorted(vector_distribution.items(), key=lambda kv: kv[1], reverse=True)[:3]]
    pakistan_centered_count = sum(1 for item in reviewed_items if str(item.get("country") or "").upper() == "PAKISTAN")
    external_count = max(0, len(reviewed_items) - pakistan_centered_count)
    suppressed_count = max(0, len(all_reviewed_items) - len(reviewed_items))

    payload: Dict[str, Any] = {
        "generated_at": datetime.utcnow().isoformat() + "Z",
        "article_count": len(articles),
        "shortlisted_count": sum(1 for article in articles if article.is_shortlisted()),
        "llm_scored_count": len(all_reviewed_items),
        "briefed_count": len(reviewed_items),
        "high_count": high_count,
        "immediate_count": immediate_count,
        "elevated_count": elevated_count,
        "suppressed_count": suppressed_count,
        "threat_distribution": threat_distribution,
        "vector_distribution": vector_distribution,
        "confidence_distribution": confidence_distribution,
        "immediate_action_required": "YES" if immediate_count else "NO",
        "review_scope": (
            f"The brief is built from {len(all_reviewed_items)} Layer 3-reviewed item(s); {len(reviewed_items)} passed Pakistan-impact and noise-suppression thresholds and {suppressed_count} were suppressed from the main product."
        ) if all_reviewed_items else "No Layer 3-reviewed items were available for synthesis.",
        "domain_sections": domain_sections,
        "immediate_concerns": immediate_concerns,
        "issues_to_monitor": issues_to_monitor,
        "priority_actions": priority_actions,
        "reporting_gaps": reporting_gaps,
        "command_watchpoints": watchpoints,
        "reviewed_item_briefs": reviewed_items,
    }

    llm_summary: Dict[str, Any] = {}
    if use_llm and model_path and os.path.isfile(model_path):
        try:
            llm = _load_llama(model_path)
            effective_ctx = int(getattr(llm, "_pak_osint_n_ctx", 8192) or 8192)
            completion_tokens = _brief_completion_tokens_for_ctx(effective_ctx)
            prompt_budget = max(2048, _prompt_budget_for_ctx(effective_ctx) - completion_tokens)
            compact_items = [
                {
                    "domain": item["domain"],
                    "watch_level": item["watch_level"],
                    "threat_level": item["threat_level"],
                    "threat_vector": item["threat_vector"],
                    "confidence": item["confidence"],
                    "summary": item["summary"],
                    "reasons": item["reasons"][:2],
                }
                for item in reviewed_items
            ]
            prompt = (
                "You are producing a military command brief for Pakistani decision-makers.\n"
                "Return exactly one JSON object with keys: headline, summary, key_judgments, changes_since_last_brief, command_watchpoints, immediate_concerns, issues_to_monitor, priority_actions, reporting_gaps.\n"
                "summary must be 2 short sentences max and decision-focused.\n"
                "key_judgments must be an array of 3-5 short strings.\n"
                "changes_since_last_brief must be an array of 2-4 short strings.\n"
                "command_watchpoints must be an array of 3-6 short strings.\n"
                "immediate_concerns, issues_to_monitor, priority_actions, and reporting_gaps must each be arrays of 2-5 short strings.\n"
                "Synthesize the filtered reviewed batch into a morning threat brief. Do not write article-by-article prose.\n"
                f"Dataset:\n{json.dumps(payload, ensure_ascii=False)}\n\n"
                f"ReviewedItems:\n{json.dumps(compact_items, ensure_ascii=False)}"
            )
            try:
                prompt_tokens = len(llm.tokenize(prompt.encode("utf-8", errors="ignore")))
            except Exception:
                prompt_tokens = max(1, len(prompt) // 3)
            while prompt_tokens > prompt_budget and len(compact_items) > 8:
                compact_items = compact_items[:-4]
                prompt = (
                    "You are producing a military command brief for Pakistani decision-makers.\n"
                    "Return exactly one JSON object with keys: headline, summary, key_judgments, changes_since_last_brief, command_watchpoints, immediate_concerns, issues_to_monitor, priority_actions, reporting_gaps.\n"
                    "summary must be 2 short sentences max and decision-focused.\n"
                    "key_judgments must be an array of 3-5 short strings.\n"
                    "changes_since_last_brief must be an array of 2-4 short strings.\n"
                    "command_watchpoints must be an array of 3-6 short strings.\n"
                    "immediate_concerns, issues_to_monitor, priority_actions, and reporting_gaps must each be arrays of 2-5 short strings.\n"
                    "Synthesize the filtered reviewed batch into a morning threat brief. Do not write article-by-article prose.\n"
                    f"Dataset:\n{json.dumps(payload, ensure_ascii=False)}\n\n"
                    f"ReviewedItems:\n{json.dumps(compact_items, ensure_ascii=False)}"
                )
                try:
                    prompt_tokens = len(llm.tokenize(prompt.encode("utf-8", errors="ignore")))
                except Exception:
                    prompt_tokens = max(1, len(prompt) // 3)
            result = llm.create_completion(prompt=prompt, max_tokens=completion_tokens, temperature=0.2, stop=["\n\n\n"])
            text = (((result or {}).get("choices") or [{}])[0].get("text") or "").strip()
            obj = _extract_json_object(text)
            if isinstance(obj, dict):
                llm_summary = obj
        except Exception:
            llm_summary = {}

    payload["headline"] = str(llm_summary.get("headline") or "Threat Brief")
    payload["summary"] = str(llm_summary.get("summary") or command_assessment_for(reviewed_items, high_count, immediate_count))
    payload["key_judgments"] = list(llm_summary.get("key_judgments") or [
        f"The brief synthesizes {len(reviewed_items)} filtered item(s) across {len(domain_sections)} threat domain(s).",
        f"{high_count} item(s) are assessed at high or critical threat level, with {immediate_count} requiring immediate attention.",
        f"The dominant morning themes are {', '.join(top_domains) if top_domains else 'general regional monitoring'}, led by vectors in {', '.join(top_vectors) if top_vectors else 'OTHER'}.",
        f"{external_count} item(s) are externally sourced regional indicators and {pakistan_centered_count} are directly Pakistan-centered after noise suppression and Pakistan-impact filtering.",
    ])[:5]
    payload["changes_since_last_brief"] = list(llm_summary.get("changes_since_last_brief") or [
        "This version suppresses low-impact and weakly relevant reporting before the main brief is built.",
        "The brief now organizes the picture by operational domain, immediate issues, and watch items rather than by repeated article summaries.",
    ])[:4]
    payload["command_watchpoints"] = list(llm_summary.get("command_watchpoints") or watchpoints)[:6]
    payload["immediate_concerns"] = list(llm_summary.get("immediate_concerns") or immediate_concerns)[:5]
    payload["issues_to_monitor"] = list(llm_summary.get("issues_to_monitor") or issues_to_monitor)[:6]
    payload["priority_actions"] = list(llm_summary.get("priority_actions") or priority_actions)[:5]
    payload["reporting_gaps"] = list(llm_summary.get("reporting_gaps") or reporting_gaps)[:5]
    return payload


def render_operational_brief_markdown(payload: Dict[str, Any]) -> str:
    def clean(text: Any, fallback: str = "Not available.") -> str:
        raw = html.unescape(_safe_text(text))
        if any(token in raw for token in ("â€™", "â€œ", "â€", "Ã")):
            try:
                raw = raw.encode("latin-1", errors="ignore").decode("utf-8", errors="ignore")
            except Exception:
                pass
        cleaned = re.sub(r"\s+", " ", raw).strip()
        return cleaned or fallback

    def bullet_lines(items: List[str], fallback: str) -> str:
        values = [clean(item, "") for item in items if clean(item, "")]
        if not values:
            values = [fallback]
        return "\n".join(f"- {item}" for item in values)

    headline = clean(payload.get("headline"), "Threat Brief")
    summary = clean(payload.get("summary"), "No summary available.")
    reviewed = int(payload.get("llm_scored_count") or 0)
    high_count = int(payload.get("high_count") or 0)
    shortlisted = int(payload.get("shortlisted_count") or 0)
    immediate_count = int(payload.get("immediate_count") or 0)
    elevated_count = int(payload.get("elevated_count") or 0)
    immediate_action_required = clean(payload.get("immediate_action_required"), "NO")
    review_scope = clean(payload.get("review_scope"), "No review scope note available.")
    distribution = list((payload.get("threat_distribution") or {}).items())
    vectors = list((payload.get("vector_distribution") or {}).items())
    confidence_mix = list((payload.get("confidence_distribution") or {}).items())
    domain_sections = list(payload.get("domain_sections") or [])
    judgments = list(payload.get("key_judgments") or [])[:5]
    changes = list(payload.get("changes_since_last_brief") or [])[:4]
    watchpoints = list(payload.get("command_watchpoints") or [])[:6]
    actions = list(payload.get("priority_actions") or [])[:5]
    gaps = list(payload.get("reporting_gaps") or [])[:5]
    immediate = list(payload.get("immediate_concerns") or [])[:5]
    monitor = list(payload.get("issues_to_monitor") or [])[:6]

    distribution_md = bullet_lines([f"**{clean(label)}**: {int(count)}" for label, count in distribution], "No threat distribution available.")
    vector_md = bullet_lines([f"**{clean(label)}**: {int(count)}" for label, count in vectors], "No vector distribution available.")
    confidence_md = bullet_lines([f"**{clean(label)}**: {int(count)}" for label, count in confidence_mix], "No confidence distribution available.")

    domain_blocks: List[str] = []
    for section in domain_sections:
        domain = clean(section.get("domain"), "Domain")
        watch = clean(section.get("watch_level"), "MONITOR")
        assessment = clean(section.get("assessment"), "No assessment available.")
        significance = clean(section.get("significance"), "No significance note available.")
        level_counts = section.get("level_counts") or {}
        level_line = ", ".join(f"{key}: {int(value)}" for key, value in level_counts.items()) or "No level counts available."
        indicators = bullet_lines([str(item) for item in (section.get("supporting_indicators") or [])], "No supporting indicators available.")
        attention = bullet_lines([str(item) for item in (section.get("recommended_attention") or [])], "No recommended attention note available.")
        domain_blocks.append(
            f"## {domain}\n\n"
            f"> **Watch Level:** {watch}  \n"
            f"> **Threat Level Mix:** {level_line}\n\n"
            f"{assessment}\n\n"
            f"{significance}\n\n"
            f"### Supporting Indicators\n"
            f"{indicators}\n\n"
            f"### Recommended Attention\n"
            f"{attention}"
        )
    domain_md = "\n\n---\n\n".join(domain_blocks) if domain_blocks else "No domain-level assessment is available."

    return (
        f"# {headline}\n\n"
        f"> Morning threat summary generated from filtered Layer 3-reviewed reporting.\n\n"
        f"## Threat Assessment\n\n"
        f"{summary}\n\n"
        f"> **Immediate Action Required:** {immediate_action_required}\n\n"
        f"---\n\n"
        f"## At A Glance\n\n"
        f"- **Reviewed By Layer 3:** {reviewed}\n"
        f"- **Included In Main Brief:** {int(payload.get('briefed_count') or 0)}\n"
        f"- **High / Critical:** {high_count}\n"
        f"- **Immediate:** {immediate_count}\n"
        f"- **Elevated:** {elevated_count}\n"
        f"- **Shortlisted:** {shortlisted}\n\n"
        f"{review_scope}\n\n"
        f"## Key Judgments\n\n"
        f"{bullet_lines([str(item) for item in judgments], 'No key judgments available.')}\n\n"
        f"## Threat Mix\n\n"
        f"{distribution_md}\n\n"
        f"## Threat Vectors\n\n"
        f"{vector_md}\n\n"
        f"## Confidence Picture\n\n"
        f"{confidence_md}\n\n"
        f"## Immediate Concerns\n\n"
        f"{bullet_lines([str(item) for item in immediate], 'No immediate concerns currently require command action.')}\n\n"
        f"## Issues To Monitor\n\n"
        f"{bullet_lines([str(item) for item in monitor], 'No additional monitoring items are recorded.')}\n\n"
        f"---\n\n"
        f"## Threat Picture By Domain\n\n"
        f"{domain_md}\n\n"
        f"---\n\n"
        f"## Priority Actions\n\n"
        f"{bullet_lines([str(item) for item in actions], 'No priority actions available.')}\n\n"
        f"## Reporting Gaps\n\n"
        f"{bullet_lines([str(item) for item in gaps], 'No major reporting gaps recorded.')}\n\n"
        f"## Changes Since Last Brief\n\n"
        f"{bullet_lines([str(item) for item in changes], 'No major changes recorded.')}\n\n"
        f"## Immediate Watchpoints\n\n"
        f"{bullet_lines([str(item) for item in watchpoints], 'No immediate watchpoints available.')}\n"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="layer3_llm")
    parser.add_argument("--model-path", required=True)
    parser.add_argument("--input", required=True, help="Path to a JSON file containing a list of article dicts.")
    parser.add_argument("--output", default="", help="Optional output JSON path.")
    args = parser.parse_args(argv)

    with open(args.input, "r", encoding="utf-8") as f:
        raw = json.load(f)
    articles = [Article.from_dict(x) for x in raw if isinstance(x, dict)]
    run_layer3(articles, args.model_path)
    payload = [a.to_dict() for a in articles]
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, indent=2)
    else:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
