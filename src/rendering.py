from __future__ import annotations

import html
import re
from typing import Any, Dict, List, Optional

from .models import Article


def clean_preview_text(text: Optional[str]) -> str:
    value = html.unescape(text or "")
    if not value:
        return ""
    value = re.sub(r"(?is)<script[^>]*>.*?</script>", " ", value)
    value = re.sub(r"(?is)<style[^>]*>.*?</style>", " ", value)
    value = re.sub(r"(?i)<br\s*/?>", "\n", value)
    value = re.sub(r"(?i)</p\s*>", "\n\n", value)
    value = re.sub(r"(?i)</div\s*>", "\n", value)
    value = re.sub(r"(?i)</li\s*>", "\n", value)
    value = re.sub(r"(?is)<[^>]+>", " ", value)
    value = value.replace("\r\n", "\n").replace("\r", "\n")
    value = re.sub(r"\n{3,}", "\n\n", value)
    value = re.sub(r"[ \t]+", " ", value)
    value = re.sub(r" *\n *", "\n", value)
    return value.strip()


def paragraphize(text: str) -> str:
    cleaned = clean_preview_text(text)
    if not cleaned:
        return ""
    blocks = [block.strip() for block in cleaned.split("\n\n") if block.strip()]
    return "".join(f"<p>{html.escape(block)}</p>" for block in blocks)


def display_text(text: Optional[str], *, fallback: str = "", limit: Optional[int] = None) -> str:
    cleaned = clean_preview_text(text)
    if limit and len(cleaned) > limit:
        cleaned = cleaned[:limit].rstrip() + "..."
    if not cleaned:
        cleaned = fallback
    return paragraphize(cleaned)


def _fmt_number(value: Any) -> str:
    if value is None or value == "":
        return ""
    try:
        return f"{float(value):.1f}"
    except Exception:
        return str(value)


def _article_shortlisted(article: Article) -> bool:
    try:
        return article.is_shortlisted()
    except Exception:
        return getattr(article, "shortlisted", None) is True or bool((article.raw or {}).get("kw_shortlisted") is True)


def render_article_detail_markdown(article: Article) -> str:
    def confidence_label() -> str:
        evidence = float(getattr(article, "evidence_numeric", None) or 0.0)
        has_text = bool(article.content_text and len(article.content_text) >= 200)
        reasons_count = len(reasons)
        if evidence >= 65 and has_text and reasons_count >= 2:
            return "HIGH"
        if evidence >= 35 and has_text:
            return "MEDIUM"
        return "LOW"

    def md_list(items: List[str], fallback: str) -> str:
        cleaned = [clean_preview_text(str(item)) for item in items if clean_preview_text(str(item))]
        if not cleaned:
            cleaned = [fallback]
        return "\n".join(f"- {item}" for item in cleaned)

    def para(text: Optional[str], fallback: str, limit: Optional[int] = None) -> str:
        cleaned = clean_preview_text(text or "")
        if limit and len(cleaned) > limit:
            cleaned = cleaned[:limit].rstrip() + "..."
        return cleaned or fallback

    nat_hits = article.national_hits()
    threat_hits = article.threat_hits()
    reasons = list(getattr(article, "reasons", None) or [])
    notes = list(article.extraction_notes or [])
    summary = para(article.summary, "No summary available.", limit=1200)
    analyst_text = para(article.analysis_text(), "No analyst text available.", limit=2200)
    title = article.best_title()
    source = article.source_name or "-"
    country = article.country or "-"
    published = article.published_at or "-"
    author = clean_preview_text(article.author or "") or "-"
    language = article.detected_language or article.source_primary_language or "-"
    risk = _fmt_number(getattr(article, "risk_index", None)) or "-"
    threat_score = _fmt_number(getattr(article, "threat_score", None)) or "-"
    prepriority = _fmt_number(getattr(article, "prepriority_score", None)) or "-"
    level = str(getattr(article, "threat_level", None) or "-")
    vector = str(getattr(article, "threat_vector", None) or "-")
    bucket = str(getattr(article, "prepriority_bucket", None) or "-")
    shortlisted = "Yes" if _article_shortlisted(article) else "No"
    full_text = "Yes" if article.has_full_text() else "No"
    reliability = article.source_reliability_tier or "-"
    one_liner_text = clean_preview_text(getattr(article, "one_liner_threat", None) or "")
    return (
        f"# {title}\n\n"
        f"**Source:** {source}  \n"
        f"**Country:** {country}  \n"
        f"**Published:** {published}\n\n"
        f"## Judgment\n\n"
        f"- Threat Level: {level}\n"
        f"- Risk Index: {risk}\n"
        f"- Threat Vector: {vector}\n"
        f"- Confidence: {confidence_label()}\n"
        f"- Threat Score: {threat_score}\n"
        f"- PrePriority: {prepriority}\n"
        f"- Bucket: {bucket}\n\n"
        f"## Why It Matters\n\n"
        f"{one_liner_text or 'No one-line threat summary available.'}\n\n"
        f"## Layer 3 Reasons\n\n"
        f"{md_list(reasons[:6], 'No Layer 3 reasons available.')}\n\n"
        f"## Evidence\n\n"
        f"- Shortlisted: {shortlisted}\n"
        f"- Source Tier: {reliability}\n"
        f"- Language: {language}\n"
        f"- Author: {author}\n"
        f"- Duplicate: {'Yes' if article.is_duplicate else 'No'}\n"
        f"- Full Text: {full_text}\n\n"
        f"### Threat Signals\n\n"
        f"{md_list(threat_hits[:18], 'No threat hits.')}\n\n"
        f"### National Signals\n\n"
        f"{md_list(nat_hits[:18], 'No national hits.')}\n\n"
        f"## Summary\n\n"
        f"{summary}\n\n"
        f"## Analyst Text\n\n"
        f"{analyst_text}\n\n"
        f"## Notes\n\n"
        f"{md_list(notes[:6], 'No extraction notes recorded.')}\n\n"
        f"## Link\n\n"
        f"{article.url or 'No article URL available.'}\n"
    )


def _brief_chip(text: str, kind: str = "") -> str:
    klass = f"brief-chip {kind}".strip()
    return f"<span class='{klass}'>{html.escape(text)}</span>"


def _brief_style_block() -> str:
    return """
    <style>
      body { background:#0d1526; color:#e8effc; font-family:'Segoe UI','Nirmala UI','Yu Gothic UI','Microsoft YaHei UI','Malgun Gothic','Leelawadee UI','Segoe UI Symbol',sans-serif; }
      code, pre { font-family:'Consolas','Cascadia Mono','Cascadia Code','Courier New',monospace; }
      .brief-root { padding:8px 10px 22px 10px; }
      .brief-header { margin-bottom:16px; }
      .brief-kicker { color:#7fa9ff; font-size:12px; font-weight:700; text-transform:uppercase; letter-spacing:0.08em; margin-bottom:6px; }
      .brief-title { color:#f7fbff; font-size:28px; font-weight:800; margin-bottom:8px; }
      .brief-summary { color:#bfd0ea; font-size:14px; line-height:1.6; }
      .brief-action-banner { display:inline-block; margin-top:12px; padding:8px 14px; background:#1f2844; border:1px solid #415d8d; border-radius:999px; color:#f3f8ff; font-size:12px; font-weight:800; text-transform:uppercase; letter-spacing:0.04em; }
      .brief-stats { margin-bottom:16px; }
      .brief-stat { display:inline-block; min-width:120px; margin:0 10px 10px 0; padding:10px 12px; background:#111c31; border:1px solid #243651; border-radius:16px; }
      .brief-stat span { display:block; color:#8ea4c7; font-size:11px; text-transform:uppercase; margin-bottom:4px; }
      .brief-stat strong { color:#f8fbff; font-size:18px; }
      .brief-section { margin:0 0 14px 0; padding:14px 16px; background:#10192c; border:1px solid #22324a; border-radius:18px; }
      .brief-section-title { color:#f6fbff; font-size:15px; font-weight:700; margin-bottom:10px; }
      .brief-chip-row { line-height:2.2; }
      .brief-chip { display:inline-flex; align-items:center; margin:0 10px 10px 0; padding:7px 12px; background:#15233b; border:1px solid #29405f; border-radius:999px; color:#d8e7ff; font-size:12px; font-weight:600; }
      .brief-chip.danger { background:#2a1d28; border-color:#6b3550; color:#ffd8e3; }
      .brief-chip.neutral { background:#13213b; border-color:#31517d; }
      .brief-incident { margin-bottom:14px; padding:14px 16px; background:#0f172a; border:1px solid #1f304a; border-radius:16px; }
      .brief-incident-title { color:#f7fbff; font-size:16px; font-weight:800; margin-bottom:6px; }
      .brief-incident-chips { margin-bottom:10px; }
      .brief-incident-summary { color:#dbe7fa; font-size:13px; line-height:1.6; margin-top:8px; }
      ul { margin:0; padding-left:20px; }
      li { margin-bottom:10px; line-height:1.6; }
      .brief-empty { color:#91a5c4; font-size:13px; }
    </style>
    """


def render_operational_brief_html(payload: Dict[str, Any]) -> str:
    distribution = list((payload.get("threat_distribution") or {}).items())[:8]
    vectors = list((payload.get("vector_distribution") or {}).items())[:8]
    confidence_mix = list((payload.get("confidence_distribution") or {}).items())[:6]
    judgments = list(payload.get("key_judgments") or [])[:5]
    judgments_html = "".join(f"<li>{html.escape(clean_preview_text(str(item)) or str(item))}</li>" for item in judgments)
    actions = list(payload.get("priority_actions") or [])[:5]
    actions_html = "".join(f"<li>{html.escape(clean_preview_text(str(item)) or str(item))}</li>" for item in actions)
    gaps = list(payload.get("reporting_gaps") or [])[:5]
    gaps_html = "".join(f"<li>{html.escape(clean_preview_text(str(item)) or str(item))}</li>" for item in gaps)
    changes = list(payload.get("changes_since_last_brief") or [])[:4]
    changes_html = "".join(f"<li>{html.escape(clean_preview_text(str(item)) or str(item))}</li>" for item in changes)
    watchpoints = list(payload.get("command_watchpoints") or [])[:6]
    watchpoints_html = "".join(f"<li>{html.escape(clean_preview_text(str(item)) or str(item))}</li>" for item in watchpoints)
    immediate = list(payload.get("immediate_concerns") or [])[:5]
    immediate_html = "".join(f"<li>{html.escape(clean_preview_text(str(item)) or str(item))}</li>" for item in immediate)
    monitor = list(payload.get("issues_to_monitor") or [])[:6]
    monitor_html = "".join(f"<li>{html.escape(clean_preview_text(str(item)) or str(item))}</li>" for item in monitor)
    review_scope = html.escape(clean_preview_text(str(payload.get("review_scope") or "No review scope note available.")) or "No review scope note available.")
    chips_html = " ".join(_brief_chip(f"{label} ({count})", "neutral") for label, count in distribution)
    vector_chips_html = " ".join(_brief_chip(f"{label} ({count})", "neutral") for label, count in vectors)
    confidence_chips_html = " ".join(_brief_chip(f"{label} ({count})", "neutral") for label, count in confidence_mix)
    domain_sections = list(payload.get("domain_sections") or [])
    domain_html = "".join(
        (
            "<div class='brief-incident'>"
            f"<div class='brief-incident-title'>{html.escape(str(section.get('domain') or 'Domain'))}</div>"
            f"<div class='brief-incident-chips'>{' '.join([_brief_chip(str(section.get('watch_level') or 'MONITOR'), 'danger'), _brief_chip(', '.join([f'{k}: {v}' for k, v in (section.get('level_counts') or {}).items()]) or 'No level mix', 'neutral')])}</div>"
            f"<div class='brief-incident-summary'>{html.escape(clean_preview_text(str(section.get('assessment') or 'No assessment available.')) or 'No assessment available.')}</div>"
            f"<div class='brief-incident-summary'>{html.escape(clean_preview_text(str(section.get('significance') or 'No significance note available.')) or 'No significance note available.')}</div>"
            "<div class='brief-incident-summary'><b>Supporting indicators</b></div>"
            f"<ul>{''.join(f'<li>{html.escape(clean_preview_text(str(item)) or str(item))}</li>' for item in (section.get('supporting_indicators') or [])[:4]) or '<li>No supporting indicators available.</li>'}</ul>"
            "<div class='brief-incident-summary'><b>Recommended attention</b></div>"
            f"<ul>{''.join(f'<li>{html.escape(clean_preview_text(str(item)) or str(item))}</li>' for item in (section.get('recommended_attention') or [])[:3]) or '<li>No recommended attention note available.</li>'}</ul>"
            "</div>"
        )
        for section in domain_sections
    )
    return f"""
    {_brief_style_block()}
    <div class='brief-root'>
      <div class='brief-header'>
        <div class='brief-kicker'>Threat Brief</div>
        <div class='brief-title'>{html.escape(str(payload.get('headline') or 'Threat Brief'))}</div>
        <div class='brief-summary'>{html.escape(clean_preview_text(str(payload.get('summary') or 'No summary available.')) or 'No summary available.')}</div>
        <div class='brief-action-banner'>Immediate Action Required: {html.escape(str(payload.get('immediate_action_required') or 'NO'))}</div>
      </div>
      <div class='brief-stats'>
        <div class='brief-stat'><span>Layer 3 Reviewed</span><strong>{int(payload.get('llm_scored_count') or 0)}</strong></div>
        <div class='brief-stat'><span>In Main Brief</span><strong>{int(payload.get('briefed_count') or 0)}</strong></div>
        <div class='brief-stat'><span>High/Critical</span><strong>{int(payload.get('high_count') or 0)}</strong></div>
        <div class='brief-stat'><span>Immediate</span><strong>{int(payload.get('immediate_count') or 0)}</strong></div>
        <div class='brief-stat'><span>Elevated</span><strong>{int(payload.get('elevated_count') or 0)}</strong></div>
        <div class='brief-stat'><span>Suppressed</span><strong>{int(payload.get('suppressed_count') or 0)}</strong></div>
      </div>
      <div class='brief-section'>
        <div class='brief-section-title'>Review Scope</div>
        <div class='brief-summary'>{review_scope}</div>
      </div>
      <div class='brief-section'>
        <div class='brief-section-title'>Key Judgments</div>
        <ul>{judgments_html or '<li>No key judgments available.</li>'}</ul>
      </div>
      <div class='brief-section'>
        <div class='brief-section-title'>Threat Mix</div>
        <div class='brief-chip-row'>{chips_html or _brief_chip('No threat distribution available', 'neutral')}</div>
      </div>
      <div class='brief-section'>
        <div class='brief-section-title'>Threat Vectors</div>
        <div class='brief-chip-row'>{vector_chips_html or _brief_chip('No vector distribution available', 'neutral')}</div>
      </div>
      <div class='brief-section'>
        <div class='brief-section-title'>Confidence Picture</div>
        <div class='brief-chip-row'>{confidence_chips_html or _brief_chip('No confidence distribution available', 'neutral')}</div>
      </div>
      <div class='brief-section'>
        <div class='brief-section-title'>Immediate Concerns</div>
        <ul>{immediate_html or '<li>No immediate concerns currently require command action.</li>'}</ul>
      </div>
      <div class='brief-section'>
        <div class='brief-section-title'>Issues To Monitor</div>
        <ul>{monitor_html or '<li>No additional monitoring items are recorded.</li>'}</ul>
      </div>
      <div class='brief-section'>
        <div class='brief-section-title'>Threat Picture By Domain</div>
        {domain_html or "<div class='brief-empty'>No domain-level assessment is available yet.</div>"}
      </div>
      <div class='brief-section'>
        <div class='brief-section-title'>Priority Actions</div>
        <ul>{actions_html or '<li>No priority actions available.</li>'}</ul>
      </div>
      <div class='brief-section'>
        <div class='brief-section-title'>Reporting Gaps</div>
        <ul>{gaps_html or '<li>No major reporting gaps recorded.</li>'}</ul>
      </div>
      <div class='brief-section'>
        <div class='brief-section-title'>Changes Since Last Brief</div>
        <ul>{changes_html or '<li>No major changes recorded.</li>'}</ul>
      </div>
      <div class='brief-section'>
        <div class='brief-section-title'>Immediate Watchpoints</div>
        <ul>{watchpoints_html or '<li>No immediate watchpoints available.</li>'}</ul>
      </div>
    </div>
    """
