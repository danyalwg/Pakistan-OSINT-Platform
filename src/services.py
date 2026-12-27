from __future__ import annotations

import os
from dataclasses import dataclass
from datetime import date
import json
from typing import Any, Callable, Dict, List, Optional, Tuple

from .core import create_new_run, save_run_brief, save_run_articles
from .layer0_ingestion import (
    FETCH_MODE_DATE_RANGE,
    FETCH_MODE_LATEST_N,
    FETCH_MODE_ON_DATE,
    dedupe_articles,
    enrich_article_language_and_translation,
    extract_article_metadata_and_text,
    fetch_discovery_items,
    get_hybrid_http_client,
)
from .models import Article, Source


@dataclass
class RunConfig:
    mode: str = "latest"
    limit_items_per_source: int = 5
    extract_full_text: bool = True
    on_date: Optional[date] = None
    from_date: Optional[date] = None
    to_date: Optional[date] = None


@dataclass
class BriefBundle:
    payload: Dict[str, Any]
    html_text: str
    markdown_text: str


@dataclass
class DeepSearchResult:
    answer_markdown: str
    references: List[Dict[str, Any]]
    query: str


def _deep_search_blob(article: Article) -> str:
    return " ".join(
        [
            article.title or "",
            article.summary or "",
            article.content_text or "",
            article.translated_text or "",
            article.url or "",
            article.country or "",
            article.source_name or "",
            article.source_region or "",
            article.detected_language or "",
            article.source_primary_language or "",
            getattr(article, "threat_level", None) or "",
            getattr(article, "threat_vector", None) or "",
        ]
    ).casefold()


def _rank_deep_search_articles(articles: List[Article], query: str, *, limit: int = 8) -> List[Article]:
    tokens = [token.strip("\"' ").casefold() for token in query.split() if token.strip("\"' ")]
    if not tokens:
        return []
    scored: List[Tuple[float, Article]] = []
    for article in articles:
        title = (article.title or article.url or "Untitled").casefold()
        source = (article.source_name or "").casefold()
        country = (article.country or "").casefold()
        blob = _deep_search_blob(article)
        score = 0.0
        for token in tokens:
            if token in title:
                score += 8.0
            if token in source or token in country:
                score += 5.0
            if token in blob:
                score += 2.0
        score += float(getattr(article, "risk_index", None) or 0.0) * 0.03
        score += float(getattr(article, "prepriority_score", None) or 0.0) * 0.02
        if getattr(article, "shortlisted", None) is True or bool((article.raw or {}).get("kw_shortlisted") is True):
            score += 2.0
        if score > 0:
            scored.append((score, article))
    scored.sort(
        key=lambda pair: (
            pair[0],
            float(getattr(pair[1], "risk_index", None) or -1.0),
            float(getattr(pair[1], "threat_score", None) or -1.0),
            float(getattr(pair[1], "prepriority_score", None) or -1.0),
            pair[1].published_at or "",
        ),
        reverse=True,
    )
    return [article for _, article in scored[:limit]]


def deep_search_articles(
    articles: List[Article],
    query: str,
    model_path: str,
    *,
    progress_cb: Optional[Callable[[str], None]] = None,
) -> DeepSearchResult:
    from . import layer3_llm as l3

    trimmed_query = (query or "").strip()
    if not trimmed_query:
        raise RuntimeError("Deep search query is empty.")
    if not articles:
        raise RuntimeError("No loaded articles are available for deep search.")
    if not model_path or not os.path.isfile(model_path):
        raise RuntimeError(f"Model file not found: {model_path}")

    selected = _rank_deep_search_articles(articles, trimmed_query, limit=8)
    if not selected:
        raise RuntimeError("No relevant articles matched the deep search query.")

    if progress_cb:
        progress_cb("Deep search: loading local model...")
    llm = l3._load_llama(model_path, progress_cb=progress_cb)
    n_ctx = int(getattr(llm, "_pak_osint_n_ctx", 8192) or 8192)
    max_prompt_tokens = max(2048, min(n_ctx - 512, int(n_ctx * 0.78)))

    evidence_rows: List[Dict[str, Any]] = []
    for idx, article in enumerate(selected, start=1):
        evidence_rows.append(
            {
                "ref": idx,
                "title": article.title or article.url or "Untitled",
                "source": article.source_name or "",
                "country": article.country or "",
                "published_at": article.published_at or "",
                "threat_level": getattr(article, "threat_level", None) or "",
                "risk_index": getattr(article, "risk_index", None),
                "prepriority_score": getattr(article, "prepriority_score", None),
                "url": article.url or "",
                "summary": (article.translated_text or article.content_text or article.summary or "")[:2200],
            }
        )

    prompt = (
        "You are an OSINT analyst answering a focused research question from a bounded evidence set.\n"
        "Use only the provided evidence. Do not invent facts.\n"
        "Return exactly one JSON object with keys: answer, bullets, references.\n"
        "answer: 1 concise paragraph.\n"
        "bullets: 3-6 short bullet strings.\n"
        "references: array of integer ref ids actually used.\n\n"
        f"Question:\n{trimmed_query}\n\n"
        f"Evidence:\n{json.dumps(evidence_rows, ensure_ascii=False)}\n"
    )

    try:
        output = llm(
            prompt,
            max_tokens=min(700, max(300, int(max_prompt_tokens * 0.16))),
            temperature=0.2,
            top_p=0.9,
            stop=["\n\n\n"],
        )
        text = output["choices"][0]["text"]
    except Exception as ex:
        raise RuntimeError(f"Deep search generation failed: {type(ex).__name__}: {ex}")

    data = l3._extract_json_object(str(text)) or {}
    answer = str(data.get("answer") or "").strip()
    bullets = [str(item).strip() for item in list(data.get("bullets") or []) if str(item).strip()]
    ref_ids = [int(item) for item in list(data.get("references") or []) if str(item).strip().isdigit()]

    if not answer:
        answer = "No concise answer was generated from the selected evidence."
    if not bullets:
        bullets = [
            f"Top evidence includes {selected[0].title or selected[0].url or 'the leading article'}.",
            f"{len(selected)} article(s) were reviewed for this question.",
        ]
    if not ref_ids:
        ref_ids = list(range(1, min(len(selected), 4) + 1))

    ref_set = set(ref_ids)
    references = [
        {
            "ref": row["ref"],
            "title": row["title"],
            "source": row["source"],
            "country": row["country"],
            "published_at": row["published_at"],
            "url": row["url"],
        }
        for row in evidence_rows
        if row["ref"] in ref_set
    ]

    markdown = answer + "\n\n" + "\n".join(f"- {item}" for item in bullets)
    return DeepSearchResult(answer_markdown=markdown.strip(), references=references, query=trimmed_query)


def collect_articles_for_run(
    base_dir: str,
    sources: List[Source],
    config: RunConfig,
    *,
    progress_cb: Optional[Callable[[str], None]] = None,
    should_stop: Optional[Callable[[], bool]] = None,
) -> Tuple[List[Article], List[str], str]:
    logs: List[str] = []
    articles: List[Article] = []
    run_id, run_dir = create_new_run(base_dir)
    logs.append(f"[RUN] {run_dir}")
    client = get_hybrid_http_client(app_base_dir=base_dir)
    try:
        for source in sources:
            if should_stop and should_stop():
                break
            if progress_cb:
                progress_cb(f"Discovering {source.country} / {source.name}")
            mode = FETCH_MODE_LATEST_N
            kwargs: Dict[str, Any] = {"latest_n": config.limit_items_per_source}
            if config.mode == "on_date":
                mode = FETCH_MODE_ON_DATE
                kwargs = {"on_date": config.on_date, "latest_n": config.limit_items_per_source}
            elif config.mode == "range":
                mode = FETCH_MODE_DATE_RANGE
                kwargs = {"date_from": config.from_date, "date_to": config.to_date, "latest_n": config.limit_items_per_source}
            items, source_logs = fetch_discovery_items(
                session=client,
                source=source,
                limit_items=config.limit_items_per_source,
                timeout=30,
                mode=mode,
                **kwargs,
            )
            logs.extend(source_logs)
            for article in items:
                enrich_article_language_and_translation(article, source)
            if config.extract_full_text:
                for idx, article in enumerate(items, start=1):
                    if should_stop and should_stop():
                        break
                    if progress_cb:
                        progress_cb(f"Extracting {source.name} ({idx}/{len(items)})")
                    title, author, published_iso, text, note = extract_article_metadata_and_text(client, article.url, timeout=30)
                    if title and (not article.title or article.title == article.url):
                        article.title = title
                    if author and not article.author:
                        article.author = author
                    if published_iso and not article.published_at:
                        article.published_at = published_iso
                    if text:
                        article.content_text = text
                        article.content_length = len(text)
                    if note:
                        article.extraction_notes.append(note)
                    enrich_article_language_and_translation(article, source)
            articles.extend(items)
        articles = dedupe_articles(articles)
        save_run_articles(base_dir, run_id, articles, shortlisted=False)
        return articles, logs, run_dir
    finally:
        client.close()


def run_layer3_analysis(
    articles: List[Article],
    model_path: str,
    *,
    progress_cb: Optional[Callable[[str], None]] = None,
) -> int:
    from . import layer3_llm as l3

    l3.run_layer3_llm_scoring(articles, model_path, progress_cb=progress_cb)
    l3.compute_risk_index(articles)
    return len(articles)


def generate_brief_bundle(
    articles: List[Article],
    model_path: str,
    *,
    progress_cb: Optional[Callable[[str], None]] = None,
) -> BriefBundle:
    from . import layer3_llm as l3
    from .rendering import render_operational_brief_html

    if progress_cb:
        progress_cb("Generating threat brief...")
    payload = l3.generate_operational_brief_data(articles, model_path=model_path, use_llm=True)
    if progress_cb:
        progress_cb("Rendering threat brief...")
    html_text = render_operational_brief_html(payload) if payload else ""
    markdown_text = l3.render_operational_brief_markdown(payload) if payload else ""
    return BriefBundle(payload=payload, html_text=html_text, markdown_text=markdown_text)


def persist_brief_bundle(base_dir: str, run_dir: str, bundle: BriefBundle) -> None:
    if not run_dir or not os.path.isdir(run_dir) or not bundle.payload:
        return
    save_run_brief(
        base_dir,
        os.path.basename(run_dir),
        bundle.html_text,
        bundle.payload,
        bundle.markdown_text,
    )
