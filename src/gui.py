from __future__ import annotations

import csv
import html
import json
import os
import re
import traceback
from datetime import date, datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple

try:
    from PySide6.QtCore import Qt, QThread, Signal, QUrl, QDate
    from PySide6.QtGui import QAction, QBrush, QColor, QDesktopServices, QFont
    from PySide6.QtWidgets import (
        QAbstractItemView,
        QApplication,
        QCheckBox,
        QComboBox,
        QFileDialog,
        QFormLayout,
        QFrame,
        QGridLayout,
        QGroupBox,
        QHBoxLayout,
        QHeaderView,
        QLabel,
        QDialog,
        QDateEdit,
        QLineEdit,
        QListWidget,
        QListWidgetItem,
        QMainWindow,
        QMessageBox,
        QPushButton,
        QPlainTextEdit,
        QProgressBar,
        QRadioButton,
        QScrollArea,
        QSpinBox,
        QSplitter,
        QStackedWidget,
        QSizePolicy,
        QTableWidget,
        QTableWidgetItem,
        QTextBrowser,
        QTreeWidget,
        QTreeWidgetItem,
        QVBoxLayout,
        QWidget,
    )
except Exception:
    from PyQt6.QtCore import Qt, QThread, pyqtSignal as Signal, QUrl, QDate
    from PyQt6.QtGui import QAction, QBrush, QColor, QDesktopServices, QFont
    from PyQt6.QtWidgets import (
        QAbstractItemView,
        QApplication,
        QCheckBox,
        QComboBox,
        QFileDialog,
        QFormLayout,
        QFrame,
        QGridLayout,
        QGroupBox,
        QHBoxLayout,
        QHeaderView,
        QLabel,
        QDialog,
        QDateEdit,
        QLineEdit,
        QListWidget,
        QListWidgetItem,
        QMainWindow,
        QMessageBox,
        QPushButton,
        QPlainTextEdit,
        QProgressBar,
        QRadioButton,
        QScrollArea,
        QSpinBox,
        QSplitter,
        QStackedWidget,
        QSizePolicy,
        QTableWidget,
        QTableWidgetItem,
        QTextBrowser,
        QTreeWidget,
        QTreeWidgetItem,
        QVBoxLayout,
        QWidget,
    )

from .models import Article, Source
from .core import (
    ensure_default_keyword_files,
    list_run_dirs,
    load_all_articles as load_all_articles_legacy,
    load_keywords_national,
    load_keywords_threat,
    load_run_brief,
    load_run_articles,
    load_source_registry,
    load_sources,
    run_brief_paths,
    save_articles_country_source,
    save_run_articles,
    save_sources,
)
from .layer1_filtering import shortlist_articles_two_layer
from .rendering import render_article_detail_markdown
from .services import (
    BriefBundle,
    DeepSearchResult,
    RunConfig,
    collect_articles_for_run,
    deep_search_articles,
    generate_brief_bundle,
    persist_brief_bundle,
    run_layer3_analysis,
)

try:
    from . import layer2_scoring as l2
    from . import layer3_llm as l3
    HAS_ANALYSIS = True
except Exception:
    l2 = None  # type: ignore[assignment]
    l3 = None  # type: ignore[assignment]
    HAS_ANALYSIS = False

APP_TITLE = 'Pakistan OSINT Threat Console'
USER_ROLE = Qt.ItemDataRole.UserRole if hasattr(Qt, 'ItemDataRole') else Qt.UserRole
CHECKED = Qt.CheckState.Checked if hasattr(Qt, 'CheckState') else Qt.Checked
UNCHECKED = Qt.CheckState.Unchecked if hasattr(Qt, 'CheckState') else Qt.Unchecked
HORIZONTAL = Qt.Orientation.Horizontal if hasattr(Qt, 'Orientation') else Qt.Horizontal


def _safe_point_size(value: int, fallback: int = 10) -> int:
    try:
        numeric = int(value)
    except Exception:
        numeric = fallback
    return max(1, numeric)


def _set_widget_font(widget: QWidget, *, point_size: Optional[int] = None, weight: Optional[int] = None) -> None:
    font = widget.font() if hasattr(widget, 'font') else QFont()
    if point_size is not None:
        font.setPointSize(_safe_point_size(point_size))
    if weight is not None:
        font.setWeight(weight)
    widget.setFont(font)


class MetricCard(QFrame):
    def __init__(self, title: str, tone: str) -> None:
        super().__init__()
        self.setObjectName(f'metric_{tone}')
        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 14, 18, 14)
        layout.setSpacing(6)
        self.title_label = QLabel(title)
        self.title_label.setObjectName('metricTitle')
        _set_widget_font(self.title_label, point_size=9, weight=QFont.Weight.DemiBold if hasattr(QFont, 'Weight') else 600)
        self.value_label = QLabel('0')
        self.value_label.setObjectName('metricValue')
        _set_widget_font(self.value_label, point_size=22, weight=QFont.Weight.Bold if hasattr(QFont, 'Weight') else 700)
        self.note_label = QLabel('')
        self.note_label.setObjectName('metricNote')
        _set_widget_font(self.note_label, point_size=9)
        self.note_label.setWordWrap(True)
        layout.addWidget(self.title_label)
        layout.addWidget(self.value_label)
        layout.addWidget(self.note_label)
        layout.addStretch(1)

    def update_value(self, value: str, note: str) -> None:
        self.value_label.setText(value)
        self.note_label.setText(note)


class SortableTableWidgetItem(QTableWidgetItem):
    def __lt__(self, other: object) -> bool:
        if not isinstance(other, QTableWidgetItem):
            return super().__lt__(other)
        sort_role = Qt.ItemDataRole.UserRole + 1 if hasattr(Qt, 'ItemDataRole') else Qt.UserRole + 1
        left = self.data(sort_role)
        right = other.data(sort_role)
        if left is not None and right is not None:
            try:
                return left < right
            except Exception:
                pass
        return super().__lt__(other)


class FetchWorker(QThread):
    progress = Signal(str)
    finished_ok = Signal(list, list, str)
    finished_fail = Signal(str)

    def __init__(self, base_dir: str, sources: List[Source], config: RunConfig) -> None:
        super().__init__()
        self.base_dir = base_dir
        self.sources = sources
        self.config = config
        self._stop = False

    def request_stop(self) -> None:
        self._stop = True

    def run(self) -> None:
        try:
            articles, logs, run_dir = collect_articles_for_run(
                self.base_dir,
                self.sources,
                self.config,
                progress_cb=self.progress.emit,
                should_stop=lambda: self._stop,
            )
            self.finished_ok.emit(articles, logs, run_dir)
        except Exception as ex:
            self.finished_fail.emit(f'{type(ex).__name__}: {ex}\n{traceback.format_exc()}')


class LlmWorker(QThread):
    progress = Signal(str)
    finished_ok = Signal(int)
    finished_fail = Signal(str)

    def __init__(self, articles: List[Article], model_path: str) -> None:
        super().__init__()
        self.articles = articles
        self.model_path = model_path

    def run(self) -> None:
        try:
            if not HAS_ANALYSIS or l3 is None:
                raise RuntimeError('Layer 3 LLM module is not available.')
            count = run_layer3_analysis(self.articles, self.model_path, progress_cb=self.progress.emit)
            self.finished_ok.emit(count)
        except Exception as ex:
            self.finished_fail.emit(f'{type(ex).__name__}: {ex}\n{traceback.format_exc()}')


class BriefWorker(QThread):
    progress = Signal(str)
    finished_ok = Signal(object, str, str)
    finished_fail = Signal(str)

    def __init__(self, articles: List[Article], model_path: str) -> None:
        super().__init__()
        self.articles = articles
        self.model_path = model_path

    def run(self) -> None:
        try:
            if not HAS_ANALYSIS or l3 is None:
                raise RuntimeError('Layer 3 briefing module is not available.')
            bundle = generate_brief_bundle(self.articles, self.model_path, progress_cb=self.progress.emit)
            self.finished_ok.emit(bundle.payload, bundle.html_text, bundle.markdown_text)
        except Exception as ex:
            self.finished_fail.emit(f'{type(ex).__name__}: {ex}\n{traceback.format_exc()}')


class DeepSearchWorker(QThread):
    progress = Signal(str)
    finished_ok = Signal(object)
    finished_fail = Signal(str)

    def __init__(self, articles: List[Article], query: str, model_path: str) -> None:
        super().__init__()
        self.articles = articles
        self.query = query
        self.model_path = model_path

    def run(self) -> None:
        try:
            result = deep_search_articles(
                self.articles,
                self.query,
                self.model_path,
                progress_cb=self.progress.emit,
            )
            self.finished_ok.emit(result)
        except Exception as ex:
            self.finished_fail.emit(f'{type(ex).__name__}: {ex}\n{traceback.format_exc()}')


class DeepSearchDialog(QDialog):
    def __init__(self, parent: QWidget, *, articles: List[Article], model_path: str) -> None:
        super().__init__(parent)
        self.articles = articles
        self.model_path = model_path
        self.worker: Optional[DeepSearchWorker] = None
        self._build_ui()

    def _build_ui(self) -> None:
        self.setWindowTitle('Deep Search')
        self.resize(980, 760)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(12)

        intro = QLabel(
            'Ask a natural-language question about the currently loaded articles. '
            'Deep Search will use the local model to synthesize an answer and cite the supporting articles.'
        )
        intro.setWordWrap(True)
        layout.addWidget(intro)

        self.query_edit = QPlainTextEdit()
        self.query_edit.setPlaceholderText('Example: What are the most important Pakistan-relevant cyber signals in this run?')
        self.query_edit.setMinimumHeight(110)
        layout.addWidget(self.query_edit)

        controls = QHBoxLayout()
        self.run_button = QPushButton('Run Deep Search')
        self.run_button.setObjectName('secondaryButton')
        self.close_button = QPushButton('Close')
        self.close_button.setObjectName('secondaryButton')
        self.status_label = QLabel('Ready')
        controls.addWidget(self.run_button)
        controls.addWidget(self.close_button)
        controls.addStretch(1)
        controls.addWidget(self.status_label)
        layout.addLayout(controls)

        self.result_browser = QTextBrowser()
        self.result_browser.setOpenExternalLinks(False)
        self.result_browser.anchorClicked.connect(lambda url: QDesktopServices.openUrl(url))
        self.result_browser.setMarkdown('Results will appear here with cited references.')
        layout.addWidget(self.result_browser, 1)

        self.run_button.clicked.connect(self._run_search)
        self.close_button.clicked.connect(self.close)

    def _set_busy(self, busy: bool, status: str) -> None:
        self.run_button.setEnabled(not busy)
        self.query_edit.setReadOnly(busy)
        self.status_label.setText(status)

    def _run_search(self) -> None:
        query = self.query_edit.toPlainText().strip()
        if not query:
            QMessageBox.warning(self, 'No query', 'Enter a question for Deep Search first.')
            return
        if not self.articles:
            QMessageBox.warning(self, 'No data', 'Load articles before running Deep Search.')
            return
        if not self.model_path or not os.path.isfile(self.model_path):
            QMessageBox.warning(self, 'Model missing', 'Select a valid GGUF model file before running Deep Search.')
            return
        self.worker = DeepSearchWorker(self.articles, query, self.model_path)
        self.worker.progress.connect(self._on_progress)
        self.worker.finished_ok.connect(self._on_done)
        self.worker.finished_fail.connect(self._on_fail)
        self._set_busy(True, 'Deep search running...')
        self.result_browser.setMarkdown('Working on your query...')
        self.worker.start()

    def _on_progress(self, message: str) -> None:
        self.status_label.setText(message)

    def _on_done(self, result: object) -> None:
        self._set_busy(False, 'Deep search complete')
        if not isinstance(result, DeepSearchResult):
            self.result_browser.setMarkdown('Deep Search completed, but the result format was invalid.')
            return
        refs = '\n'.join(
            f"- [{ref['ref']}] [{ref['title']}]({ref['url']}) | {ref['source']} | {ref['country']} | {ref['published_at']}"
            for ref in result.references
        ) or '- No references returned.'
        markdown = (
            f"## Query\n\n{result.query}\n\n"
            f"## Answer\n\n{result.answer_markdown}\n\n"
            f"## References\n\n{refs}"
        )
        self.result_browser.setMarkdown(markdown)

    def _on_fail(self, error: str) -> None:
        self._set_busy(False, 'Deep search failed')
        self.result_browser.setMarkdown('Deep Search failed.\n\n' + error)


def _parse_date(value: str) -> Optional[date]:
    text = (value or '').strip()
    if not text:
        return None
    try:
        return datetime.strptime(text, '%Y-%m-%d').date()
    except Exception:
        return None


def _calendar_date_edit(*, placeholder: str) -> QDateEdit:
    widget = QDateEdit()
    widget.setDisplayFormat('yyyy-MM-dd')
    widget.setCalendarPopup(True)
    widget.setMinimumDate(QDate(1900, 1, 1))
    widget.setSpecialValueText(placeholder)
    widget.setDate(widget.minimumDate())
    return widget


def _date_edit_value(widget: QDateEdit) -> Optional[date]:
    value = widget.date()
    if not value.isValid() or value == widget.minimumDate():
        return None
    return date(value.year(), value.month(), value.day())


def _fmt_number(value: Any) -> str:
    if value is None or value == '':
        return ''
    try:
        return f'{float(value):.1f}'
    except Exception:
        return str(value)


def _article_shortlisted(article: Article) -> bool:
    try:
        return article.is_shortlisted()
    except Exception:
        return getattr(article, 'shortlisted', None) is True or bool((article.raw or {}).get('kw_shortlisted') is True)


def _center_table_item(item: QTableWidgetItem) -> None:
    item.setTextAlignment(int(Qt.AlignmentFlag.AlignCenter if hasattr(Qt, 'AlignmentFlag') else Qt.AlignCenter))


def _severity_palette(level: str) -> tuple[Optional[QBrush], Optional[QBrush]]:
    normalized = (level or '').strip().upper()
    if normalized == 'CRITICAL':
        return QBrush(QColor('#ffd9df')), QBrush(QColor('#3a1520'))
    if normalized == 'HIGH':
        return QBrush(QColor('#ffe6bf')), QBrush(QColor('#3b2811'))
    if normalized in {'MED', 'MEDIUM'}:
        return QBrush(QColor('#fff0ba')), QBrush(QColor('#3c3310'))
    if normalized == 'LOW':
        return QBrush(QColor('#cfdcf5')), QBrush(QColor('#18253c'))
    return None, None


def _risk_band(value: Optional[float]) -> str:
    if value is None or value < 0:
        return ''
    if value >= 75:
        return 'CRITICAL'
    if value >= 50:
        return 'HIGH'
    if value >= 25:
        return 'MED'
    return 'LOW'


def _prepriority_band(value: Optional[float]) -> str:
    if value is None or value < 0:
        return ''
    if value >= 80:
        return 'CRITICAL'
    if value >= 60:
        return 'HIGH'
    if value >= 40:
        return 'MED'
    return 'LOW'


def _review_cell_brushes(article: Article, column: int) -> tuple[Optional[QBrush], Optional[QBrush]]:
    threat_level = str(getattr(article, 'threat_level', '') or '').upper()
    is_shortlisted = _article_shortlisted(article)
    is_duplicate = bool(article.is_duplicate)
    risk_value = float(getattr(article, 'risk_index', None) or -1.0)
    prepriority_value = float(getattr(article, 'prepriority_score', None) or -1.0)

    if column == 4:
        return _severity_palette(_prepriority_band(prepriority_value))
    if column == 5:
        return _severity_palette(threat_level)
    if column == 6:
        return _severity_palette(_risk_band(risk_value))
    if column == 8:
        if is_duplicate:
            return QBrush(QColor('#ffd9df')), QBrush(QColor('#3a1520'))
        return QBrush(QColor('#9db0d0')), None
    if column == 9:
        if is_shortlisted:
            return QBrush(QColor('#d8f4e8')), QBrush(QColor('#143328'))
        return QBrush(QColor('#9db0d0')), None
    return None, None


def _apply_review_item_style(item: QTableWidgetItem, article: Article, column: int) -> None:
    _center_table_item(item)
    fg, bg = _review_cell_brushes(article, column)
    if fg is not None:
        item.setForeground(fg)
    if bg is not None:
        item.setBackground(bg)


def _review_column_width_specs() -> dict[int, tuple[int, int, int]]:
    return {
        0: (26, 220, 520),
        1: (12, 100, 180),
        2: (16, 130, 240),
        3: (18, 150, 190),
        4: (10, 110, 150),
        5: (10, 110, 140),
        6: (8, 90, 130),
        7: (10, 90, 130),
        8: (10, 90, 120),
        9: (10, 100, 130),
    }


def _apply_dynamic_review_table_layout(table: QTableWidget) -> None:
    if table.columnCount() == 0:
        return
    metrics = table.fontMetrics()
    specs = _review_column_width_specs()
    for col in range(table.columnCount()):
        base_chars, min_px, max_px = specs.get(col, (12, 100, 200))
        lengths: list[int] = []
        header_item = table.horizontalHeaderItem(col)
        if header_item is not None:
            lengths.append(len(header_item.text() or ''))
        for row in range(table.rowCount()):
            item = table.item(row, col)
            if item is None:
                continue
            text = (item.text() or '').strip()
            if text:
                lengths.append(len(text))
        avg_chars = sum(lengths) / len(lengths) if lengths else float(base_chars)
        target_chars = max(float(base_chars), avg_chars * 1.1)
        width_px = metrics.horizontalAdvance('M' * max(1, int(round(target_chars)))) + 30
        table.setColumnWidth(col, max(min_px, min(max_px, width_px)))
    table.resizeRowsToContents()


def _safe_casefold(value: Any) -> str:
    return str(value or '').casefold().strip()


def _article_field_value(article: Article, field: str) -> str:
    field_name = (field or '').strip().lower()
    mapping = {
        'title': article.title or article.url or 'Untitled',
        'country': article.country or '',
        'source': article.source_name or '',
        'published': article.published_at or '',
        'region': article.source_region or '',
        'lang': article.detected_language or article.source_primary_language or '',
        'language': article.detected_language or article.source_primary_language or '',
        'vector': getattr(article, 'threat_vector', None) or '',
        'threat': getattr(article, 'threat_level', None) or '',
        'text': ' '.join([article.title or '', article.summary or '', article.content_text or '', article.translated_text or '']),
        'summary': article.summary or '',
        'url': article.url or '',
    }
    return str(mapping.get(field_name, ''))


def _article_search_blob(article: Article) -> str:
    return ' '.join([
        article.title or '',
        article.summary or '',
        article.content_text or '',
        article.translated_text or '',
        article.url or '',
        article.source_region or '',
        article.detected_language or '',
        article.source_primary_language or '',
        article.country or '',
        article.source_name or '',
        getattr(article, 'threat_level', None) or '',
        getattr(article, 'threat_vector', None) or '',
    ]).casefold()


def _parse_article_date(value: str) -> Optional[date]:
    text = (value or '').strip()
    if not text:
        return None
    try:
        return datetime.fromisoformat(text.replace('Z', '+00:00')).date()
    except Exception:
        pass
    try:
        return datetime.strptime(text[:10], '%Y-%m-%d').date()
    except Exception:
        return None


def _tokenize_search_query(query: str) -> List[str]:
    return re.findall(r'"[^"]*"|\S+', query or '')


def _normalize_search_token(token: str) -> str:
    text = (token or '').strip()
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        text = text[1:-1]
    return text.strip()


def _parse_bool_token(value: str) -> Optional[bool]:
    normalized = _safe_casefold(value)
    if normalized in {'true', 'yes', '1', 'y'}:
        return True
    if normalized in {'false', 'no', '0', 'n'}:
        return False
    return None


def _expand_search_macros(raw_query: str) -> str:
    text = ' '.join((raw_query or '').split())
    today = datetime.now().date()
    replacements = {
        'last 24h': f'published>={today - timedelta(days=1):%Y-%m-%d}',
        'last 48h': f'published>={today - timedelta(days=2):%Y-%m-%d}',
        'last 72h': f'published>={today - timedelta(days=3):%Y-%m-%d}',
        'today': f'published:{today:%Y-%m-%d}',
        'yesterday': f'published:{today - timedelta(days=1):%Y-%m-%d}',
        'high risk': 'risk>=50',
        'critical risk': 'risk>=75',
        'high priority': 'prepriority>=60',
        'critical priority': 'prepriority>=80',
        'shortlisted': 'shortlisted:true',
        'duplicates': 'duplicate:true',
        'duplicate': 'duplicate:true',
        'full text': 'fulltext:true',
    }
    lowered = text.casefold()
    for needle, replacement in replacements.items():
        lowered = lowered.replace(needle, replacement)
    return lowered


def _build_search_groups(raw_query: str) -> List[List[Dict[str, Any]]]:
    query = _expand_search_macros(raw_query)
    tokens = _tokenize_search_query(query)
    groups: List[List[Dict[str, Any]]] = [[]]
    negate_next = False
    for token in tokens:
        low = token.casefold()
        if low == 'or':
            if groups[-1]:
                groups.append([])
            negate_next = False
            continue
        if low == 'and':
            continue
        if low == 'not':
            negate_next = True
            continue
        term: Dict[str, Any] = {'negated': negate_next}
        negate_next = False
        if token.startswith('-') and len(token) > 1:
            term['negated'] = True
            token = token[1:]

        match = re.match(r'^(risk|prepriority|threat_score|published)(<=|>=|=|<|>)(.+)$', token, flags=re.IGNORECASE)
        if match:
            field, operator, raw_value = match.groups()
            term.update({'kind': 'comparison', 'field': field.lower(), 'operator': operator, 'value': _normalize_search_token(raw_value)})
            groups[-1].append(term)
            continue

        if ':' in token:
            field, raw_value = token.split(':', 1)
            field = field.lower().strip()
            raw_value = _normalize_search_token(raw_value)
            term.update({'kind': 'field', 'field': field, 'value': raw_value})
            groups[-1].append(term)
            continue

        term.update({'kind': 'text', 'value': _normalize_search_token(token)})
        groups[-1].append(term)
    return [group for group in groups if group]


def _match_text_term(haystack: str, needle: str) -> bool:
    value = _safe_casefold(needle)
    if not value:
        return True
    return value in haystack


def _match_field_term(article: Article, field: str, value: str) -> bool:
    normalized_field = (field or '').strip().lower()
    normalized_value = _safe_casefold(value)
    if normalized_field in {'shortlisted', 'duplicate', 'fulltext'}:
        wanted = _parse_bool_token(value)
        if wanted is None:
            return False
        actual = {
            'shortlisted': _article_shortlisted(article),
            'duplicate': bool(article.is_duplicate),
            'fulltext': bool(article.content_text and len(article.content_text) > 200),
        }[normalized_field]
        return actual is wanted
    if normalized_field == 'published' and '..' in value:
        left, right = value.split('..', 1)
        actual = _parse_article_date(article.published_at or '')
        if actual is None:
            return False
        left_date = _parse_article_date(left)
        right_date = _parse_article_date(right)
        if left_date and actual < left_date:
            return False
        if right_date and actual > right_date:
            return False
        return True
    actual_text = _safe_casefold(_article_field_value(article, normalized_field))
    return normalized_value in actual_text


def _match_comparison_term(article: Article, field: str, operator: str, raw_value: str) -> bool:
    field_name = field.lower().strip()
    if field_name == 'published':
        actual = _parse_article_date(article.published_at or '')
        wanted = _parse_article_date(raw_value)
        if actual is None or wanted is None:
            return False
        left = actual.toordinal()
        right = wanted.toordinal()
    else:
        actual_map = {
            'risk': float(getattr(article, 'risk_index', None) or -1.0),
            'prepriority': float(getattr(article, 'prepriority_score', None) or -1.0),
            'threat_score': float(getattr(article, 'threat_score', None) or -1.0),
        }
        if field_name not in actual_map:
            return False
        try:
            right = float(raw_value)
        except Exception:
            return False
        left = actual_map[field_name]
    if operator == '>':
        return left > right
    if operator == '>=':
        return left >= right
    if operator == '<':
        return left < right
    if operator == '<=':
        return left <= right
    return left == right


def _term_matches(article: Article, term: Dict[str, Any]) -> bool:
    kind = term.get('kind')
    if kind == 'comparison':
        matched = _match_comparison_term(article, str(term.get('field') or ''), str(term.get('operator') or ''), str(term.get('value') or ''))
    elif kind == 'field':
        matched = _match_field_term(article, str(term.get('field') or ''), str(term.get('value') or ''))
    else:
        matched = _match_text_term(_article_search_blob(article), str(term.get('value') or ''))
    return not matched if term.get('negated') else matched


def _search_relevance_score(article: Article, raw_query: str) -> float:
    query = _safe_casefold(raw_query)
    if not query:
        return 0.0
    title = _safe_casefold(article.title or article.url or 'Untitled')
    source = _safe_casefold(article.source_name)
    country = _safe_casefold(article.country)
    blob = _article_search_blob(article)
    score = 0.0
    for token in [_normalize_search_token(t) for t in _tokenize_search_query(_expand_search_macros(raw_query))]:
        t = _safe_casefold(token)
        if not t or t in {'and', 'or', 'not'}:
            continue
        if ':' in t or any(op in t for op in ('>=', '<=', '>', '<', '=')):
            continue
        if t in title:
            score += 8.0
        if t in source or t in country:
            score += 5.0
        if t in blob:
            score += 2.0
    score += float(getattr(article, 'risk_index', None) or 0.0) * 0.03
    score += float(getattr(article, 'prepriority_score', None) or 0.0) * 0.02
    if _article_shortlisted(article):
        score += 2.5
    article_date = _parse_article_date(article.published_at or '')
    if article_date is not None:
        age_days = abs((datetime.now().date() - article_date).days)
        score += max(0.0, 4.0 - min(age_days, 4))
    return score


def _filter_and_rank_articles(articles: List[Article], raw_query: str) -> List[Article]:
    groups = _build_search_groups(raw_query)
    if not groups:
        return list(articles)
    matched: List[tuple[float, Article]] = []
    for article in articles:
        if any(all(_term_matches(article, term) for term in group) for group in groups):
            matched.append((_search_relevance_score(article, raw_query), article))
    matched.sort(
        key=lambda pair: (
            pair[0],
            float(getattr(pair[1], 'risk_index', None) or -1.0),
            float(getattr(pair[1], 'threat_score', None) or -1.0),
            float(getattr(pair[1], 'prepriority_score', None) or -1.0),
            pair[1].published_at or '',
        ),
        reverse=True,
    )
    return [article for _, article in matched]


def _google_like_search_articles(articles: List[Article], raw_query: str) -> List[Article]:
    query = (raw_query or '').strip()
    if not query:
        return list(articles)

    positive_terms: List[str] = []
    negative_terms: List[str] = []
    for token in _tokenize_search_query(query):
        value = _normalize_search_token(token)
        if not value:
            continue
        if value.startswith('-') and len(value) > 1:
            negative_terms.append(_safe_casefold(value[1:]))
        else:
            positive_terms.append(_safe_casefold(value))

    matched: List[tuple[float, Article]] = []
    for article in articles:
        blob = _article_search_blob(article)
        if any(term and term in blob for term in negative_terms):
            continue
        if positive_terms and not all(term in blob for term in positive_terms):
            continue
        score = _search_relevance_score(article, query)
        title = _safe_casefold(article.title or article.url or 'Untitled')
        for term in positive_terms:
            if term and term in title:
                score += 6.0
        matched.append((score, article))

    matched.sort(
        key=lambda pair: (
            pair[0],
            float(getattr(pair[1], 'risk_index', None) or -1.0),
            float(getattr(pair[1], 'threat_score', None) or -1.0),
            float(getattr(pair[1], 'prepriority_score', None) or -1.0),
            pair[1].published_at or '',
        ),
        reverse=True,
    )
    return [article for _, article in matched]


def _source_status(source: Source) -> str:
    status = (source.last_status or 'UNKNOWN').upper()
    count = int(source.last_article_count or 0)
    return f'{status} ({count})' if count > 0 else status


def _detail_style_block() -> str:
    return """
    <style>
      body { background:#0d1526; color:#e8effc; font-family:'Segoe UI','Nirmala UI','Yu Gothic UI','Microsoft YaHei UI','Malgun Gothic','Leelawadee UI','Segoe UI Symbol',sans-serif; }
      code, pre { font-family:'Consolas','Cascadia Mono','Cascadia Code','Courier New',monospace; }
      .detail-root { padding:10px 12px 24px 12px; }
      .detail-header { margin-bottom:14px; }
      .detail-title { font-size:24px; font-weight:700; color:#f7fbff; margin-bottom:6px; }
      .detail-meta { color:#9eb1cf; font-size:13px; }
      .detail-grid { margin:12px 0 16px 0; }
      .metric-pill { display:inline-block; min-width:120px; margin:0 10px 10px 0; padding:10px 12px; background:#111c31; border:1px solid #243651; border-radius:16px; }
      .metric-pill span { display:block; color:#8ea4c7; font-size:11px; text-transform:uppercase; margin-bottom:4px; }
      .metric-pill strong { color:#f7fbff; font-size:16px; }
      .section-card { margin:0 0 14px 0; padding:14px 16px; background:#10192c; border:1px solid #22324a; border-radius:18px; }
      .section-heading { color:#f6fbff; font-size:15px; font-weight:700; margin-bottom:10px; }
      .info-grid div { margin-bottom:8px; }
      .k { display:inline-block; width:120px; color:#8ea4c7; font-size:12px; font-weight:600; }
      .v { color:#eef5ff; font-size:13px; }
      .callout { margin:0 0 14px 0; padding:12px 14px; background:#13213b; border:1px solid #31517d; border-radius:16px; color:#eef5ff; font-size:14px; }
      .chip-row { line-height:2.2; }
      .chip { display:inline-block; margin:0 8px 8px 0; padding:6px 10px; background:#15233b; border:1px solid #29405f; border-radius:999px; color:#d7e7ff; font-size:12px; }
      .chip.alert { background:#2a1b25; border-color:#6c304a; color:#ffd7e4; }
      .muted { color:#8da4c7; font-size:13px; }
      p { margin:0 0 10px 0; line-height:1.6; }
      ul { margin:0; padding-left:18px; }
      li { margin-bottom:8px; line-height:1.5; }
      .detail-footer { margin-top:16px; }
      .article-link { color:#83bbff; text-decoration:none; font-weight:600; }
    </style>
    """


class MainWindow(QMainWindow):
    def __init__(self, base_dir: str) -> None:
        super().__init__()
        self.base_dir = base_dir
        self.source_registry: Dict[str, Any] = load_source_registry(base_dir)
        self.sources: List[Source] = load_sources(base_dir)
        self.country_groups_map: Dict[str, List[str]] = {}
        self.country_meta_map: Dict[str, Dict[str, Any]] = {}
        self.source_selection_keys: set[Tuple[str, str]] = set()
        self.articles_cache: List[Article] = []
        self.current_run_dir: Optional[str] = None
        self.current_view_subfolder = 'fetched'
        self.current_brief_html: str = ''
        self.current_brief_markdown: str = ''
        self.current_llm_batch: List[Article] = []
        self.layer3_completed: bool = False
        self._syncing_source_tree = False
        self._refresh_registry_metadata()
        self._build_ui()
        self._apply_styles()
        _set_widget_font(self, point_size=10)
        self._apply_responsive_metrics()
        self.refresh_all(initial=True)
    def _make_nav_item(self, label: str) -> None:
        item = QListWidgetItem(label)
        item.setSizeHint(item.sizeHint().expandedTo(item.sizeHint()))
        self.sidebar.addItem(item)

    def _polish_table(self, table: QTableWidget, *, compact: bool = False) -> None:
        table.setAlternatingRowColors(True)
        table.setShowGrid(False)
        table.setWordWrap(True)
        table.setCornerButtonEnabled(False)
        table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        table.verticalHeader().setVisible(False)
        table.verticalHeader().setDefaultSectionSize(40 if compact else 46)
        table.horizontalHeader().setFixedHeight(52)
        table.horizontalHeader().setHighlightSections(False)
        table.setHorizontalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        table.setVerticalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        table.setFocusPolicy(Qt.FocusPolicy.NoFocus if hasattr(Qt, 'FocusPolicy') else Qt.NoFocus)
        table.horizontalHeader().setDefaultAlignment(Qt.AlignmentFlag.AlignCenter if hasattr(Qt, 'AlignmentFlag') else Qt.AlignCenter)
        table.horizontalHeader().setSortIndicatorShown(True)
        table.horizontalHeader().setSectionsClickable(True)

    def _polish_tree(self, tree: QTreeWidget) -> None:
        tree.setAlternatingRowColors(True)
        tree.setRootIsDecorated(True)
        tree.setIndentation(22)
        tree.setUniformRowHeights(True)
        tree.setAnimated(True)
        tree.setSelectionMode(QAbstractItemView.SelectionMode.NoSelection)
        tree.setVerticalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        tree.setHorizontalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        tree.setFocusPolicy(Qt.FocusPolicy.NoFocus if hasattr(Qt, 'FocusPolicy') else Qt.NoFocus)
        tree.header().setFixedHeight(50)

    def _set_control_heights(self) -> None:
        controls = [
            self.run_combo, self.limit_spin, self.on_date_edit, self.from_edit, self.to_edit,
            self.llm_mode, self.llm_topn, self.llm_threshold, self.model_path,
            self.country_filter, self.source_filter, self.search_edit,
            self.fetch_button, self.stop_button, self.shortlist_button, self.layer2_button, self.layer3_button,
        ]
        for control in controls:
            control.setMinimumHeight(42)

    def _build_field_row(self, label_text: str, field: QWidget) -> QWidget:
        row = QWidget()
        layout = QHBoxLayout(row)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(10)
        label = QLabel(label_text)
        label.setObjectName('fieldLabel')
        _set_widget_font(label, point_size=9, weight=QFont.Weight.DemiBold if hasattr(QFont, 'Weight') else 600)
        label.setMinimumWidth(92)
        label.setMaximumWidth(92)
        field.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        layout.addWidget(label, 0)
        layout.addWidget(field, 1)
        return row

    def _build_section_card(self, title_text: str) -> tuple[QFrame, QVBoxLayout]:
        card = QFrame()
        card.setObjectName('sectionCard')
        outer = QVBoxLayout(card)
        outer.setContentsMargins(18, 16, 18, 16)
        outer.setSpacing(12)
        title = QLabel(title_text)
        title.setObjectName('sectionTitle')
        _set_widget_font(title, point_size=11, weight=QFont.Weight.Bold if hasattr(QFont, 'Weight') else 700)
        outer.addWidget(title)
        body = QVBoxLayout()
        body.setSpacing(10)
        outer.addLayout(body)
        return card, body

    def _set_mode_row_visibility(self) -> None:
        show_latest = self.radio_latest.isChecked()
        show_on_date = self.radio_on_date.isChecked()
        show_range = self.radio_range.isChecked()
        self.fetch_items_row.setVisible(show_latest)
        self.fetch_on_date_row.setVisible(show_on_date)
        self.fetch_range_row.setVisible(show_range)

    def _build_ui(self) -> None:
        self.setWindowTitle(APP_TITLE)
        self.setMinimumSize(1280, 820)
        root = QWidget()
        self.setCentralWidget(root)
        shell = QHBoxLayout(root)
        shell.setContentsMargins(0, 0, 0, 0)
        shell.setSpacing(0)

        self.sidebar = QListWidget()
        self.sidebar.setObjectName('sidebar')
        self.sidebar.setFrameShape(QFrame.Shape.NoFrame if hasattr(QFrame, 'Shape') else QFrame.NoFrame)
        self.sidebar.setSpacing(12)
        self.sidebar.setUniformItemSizes(True)
        self.sidebar.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff if hasattr(Qt, 'ScrollBarPolicy') else Qt.ScrollBarAlwaysOff)
        self.sidebar.setFixedWidth(264)
        for label in ['Overview', 'Operations', 'Review', 'Sources', 'Logs']:
            self._make_nav_item(label)
        self.sidebar.currentRowChanged.connect(self._on_nav_changed)
        shell.addWidget(self.sidebar)

        content = QWidget()
        content_layout = QVBoxLayout(content)
        content_layout.setContentsMargins(28, 28, 28, 28)
        content_layout.setSpacing(20)
        shell.addWidget(content, 1)

        header = QFrame()
        header.setObjectName('topHeader')
        header_layout = QVBoxLayout(header)
        header_layout.setContentsMargins(24, 18, 24, 18)
        header_layout.setSpacing(12)
        title_box = QVBoxLayout()
        title_box.setSpacing(2)
        self.hero_title = QLabel('Pakistan OSINT Threat Console')
        self.hero_title.setObjectName('heroTitle')
        self.hero_title.setWordWrap(True)
        _set_widget_font(self.hero_title, point_size=24, weight=QFont.Weight.Bold if hasattr(QFont, 'Weight') else 700)
        self.hero_subtitle = QLabel('')
        self.hero_subtitle.setObjectName('heroSubtitle')
        self.hero_subtitle.setWordWrap(True)
        _set_widget_font(self.hero_subtitle, point_size=10)
        title_box.addWidget(self.hero_title)
        self.hero_subtitle.hide()
        header_layout.addLayout(title_box)

        self.run_combo = QComboBox()
        self.run_combo.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.run_combo.setMaxVisibleItems(20)
        self.btn_load_fetched = QPushButton('Load Fetched')
        self.btn_load_shortlisted = QPushButton('Load Shortlisted')
        self.btn_open_storage = QPushButton('Open Storage')
        self.btn_load_fetched.setObjectName('secondaryButton')
        self.btn_load_shortlisted.setObjectName('secondaryButton')
        self.btn_open_storage.setObjectName('secondaryButton')
        self.btn_load_fetched.clicked.connect(lambda: self._load_selected_run('fetched'))
        self.btn_load_shortlisted.clicked.connect(lambda: self._load_selected_run('shortlisted'))
        self.btn_open_storage.clicked.connect(self._open_current_storage)

        actions_row = QHBoxLayout()
        actions_row.setSpacing(10)
        actions_row.addWidget(self.run_combo, 1)
        for widget in [self.btn_load_fetched, self.btn_load_shortlisted, self.btn_open_storage]:
            widget.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Fixed)
            actions_row.addWidget(widget)
        header_layout.addLayout(actions_row)
        content_layout.addWidget(header)

        self.stack = QStackedWidget()
        content_layout.addWidget(self.stack, 1)
        self.stack.addWidget(self._build_overview_page())
        self.stack.addWidget(self._build_operations_page())
        self.stack.addWidget(self._build_review_page())
        self.stack.addWidget(self._build_sources_page())
        self.stack.addWidget(self._build_logs_page())
        self._set_control_heights()

        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.setVisible(False)
        self.status_label = QLabel('Ready')
        self.statusBar().addWidget(self.status_label, 1)
        self.statusBar().addPermanentWidget(self.progress)

        menu = self.menuBar().addMenu('File')
        reload_action = QAction('Reload registry', self)
        reload_action.triggered.connect(self._reload_sources)
        menu.addAction(reload_action)
        open_action = QAction('Open data folder', self)
        open_action.triggered.connect(lambda: self._open_path(os.path.join(self.base_dir, 'data')))
        menu.addAction(open_action)
        quit_action = QAction('Quit', self)
        quit_action.triggered.connect(self.close)
        menu.addAction(quit_action)
        self.sidebar.setCurrentRow(0)

    def _build_overview_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setSpacing(16)
        cards = QGridLayout()
        cards.setHorizontalSpacing(14)
        cards.setVerticalSpacing(14)
        self.card_loaded = MetricCard('Loaded Articles', 'blue')
        self.card_shortlisted = MetricCard('Shortlisted', 'amber')
        self.card_high = MetricCard('High / Critical', 'red')
        self.card_sources = MetricCard('Healthy Sources', 'green')
        cards.addWidget(self.card_loaded, 0, 0)
        cards.addWidget(self.card_shortlisted, 0, 1)
        cards.addWidget(self.card_high, 0, 2)
        cards.addWidget(self.card_sources, 0, 3)
        layout.addLayout(cards)

        split = QSplitter(HORIZONTAL)
        brief_box = QGroupBox('Executive Brief')
        brief_layout = QVBoxLayout(brief_box)
        brief_layout.setContentsMargins(14, 18, 14, 14)
        brief_bar = QHBoxLayout()
        brief_bar.addStretch(1)
        self.btn_generate_brief = QPushButton('Generate Brief')
        self.btn_generate_brief.setObjectName('secondaryButton')
        self.btn_generate_brief.setMinimumHeight(42)
        self.btn_generate_brief.setStyleSheet(
            "QPushButton { background:#162640; border:1px solid #35537a; border-radius:20px; padding:10px 18px; }"
            "QPushButton:hover { background:#1b2f4d; border-color:#4a6b98; }"
            "QPushButton:pressed { background:#203556; }"
            "QPushButton:disabled { background:#101826; color:#6f7f97; border-color:#1b273b; }"
        )
        self.btn_generate_brief.clicked.connect(self._on_generate_brief)
        brief_bar.addWidget(self.btn_generate_brief)
        self.btn_open_brief_md = QPushButton('Open Brief (.md)')
        self.btn_open_brief_md.setObjectName('secondaryButton')
        self.btn_open_brief_md.setMinimumHeight(42)
        self.btn_open_brief_md.clicked.connect(self._open_brief_markdown)
        brief_bar.addWidget(self.btn_open_brief_md)
        brief_layout.addLayout(brief_bar)
        self.brief_browser = QTextBrowser()
        self.brief_browser.setOpenExternalLinks(False)
        self.brief_browser.anchorClicked.connect(lambda url: self._open_url(url.toString()))
        brief_layout.addWidget(self.brief_browser)
        split.addWidget(brief_box)

        top_box = QGroupBox('Top Incidents')
        top_layout = QVBoxLayout(top_box)
        top_layout.setContentsMargins(14, 18, 14, 14)
        self.top_table = QTableWidget(0, 5)
        self.top_table.setHorizontalHeaderLabels(['Title', 'Source', 'Published', 'Threat', 'Risk'])
        self.top_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.top_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.top_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for col in range(1, 5):
            self.top_table.horizontalHeader().setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        self._polish_table(self.top_table, compact=True)
        self.top_table.itemDoubleClicked.connect(self._open_table_article)
        top_layout.addWidget(self.top_table)
        split.addWidget(top_box)
        split.setHandleWidth(14)
        split.setChildrenCollapsible(False)
        split.setSizes([860, 600])
        layout.addWidget(split, 1)
        return page

    def _build_operations_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setSpacing(14)

        scope_box = QGroupBox('Collection Scope')
        scope_layout = QVBoxLayout(scope_box)
        scope_layout.setContentsMargins(14, 18, 14, 14)
        scope_layout.setSpacing(12)
        scope_filter_row = QHBoxLayout()
        scope_filter_row.setSpacing(10)
        self.group_filter = QComboBox()
        self.group_filter.setMinimumWidth(250)
        self.group_filter.currentIndexChanged.connect(self._refresh_source_tree)
        self.group_summary_label = QLabel('')
        self.group_summary_label.setObjectName('fieldLabel')
        scope_filter_row.addWidget(QLabel('Country Set'))
        scope_filter_row.addWidget(self.group_filter, 1)
        scope_filter_row.addWidget(self.group_summary_label)
        scope_layout.addLayout(scope_filter_row)
        self.source_tree = QTreeWidget()
        self.source_tree.setHeaderLabels(['Source', 'Status', 'Language', 'Tier'])
        self.source_tree.header().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for col in (1, 2, 3):
            self.source_tree.header().setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        self._polish_tree(self.source_tree)
        self.source_tree.itemChanged.connect(self._on_source_tree_item_changed)
        scope_layout.addWidget(self.source_tree, 1)
        scope_row = QHBoxLayout()
        scope_row.setSpacing(10)
        btn_select_all = QPushButton('Select All Countries')
        btn_clear = QPushButton('Clear Selection')
        btn_select_group = QPushButton('Select Current Set')
        btn_select_all.setObjectName('secondaryButton')
        btn_clear.setObjectName('secondaryButton')
        btn_select_group.setObjectName('secondaryButton')
        btn_select_all.clicked.connect(self._select_all_sources)
        btn_clear.clicked.connect(self._clear_all_sources)
        btn_select_group.clicked.connect(self._select_current_group_sources)
        scope_row.addWidget(btn_select_all)
        scope_row.addWidget(btn_select_group)
        scope_row.addWidget(btn_clear)
        scope_row.addStretch(1)
        scope_layout.addLayout(scope_row)
        scope_box.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)

        controls_box = QGroupBox('Mission Controls')
        controls_layout = QVBoxLayout(controls_box)
        controls_layout.setContentsMargins(14, 18, 14, 14)
        controls_layout.setSpacing(0)
        controls_scroll = QScrollArea()
        controls_scroll.setObjectName('controlsScroll')
        controls_scroll.setWidgetResizable(True)
        controls_scroll.setFrameShape(QFrame.Shape.NoFrame if hasattr(QFrame, 'Shape') else QFrame.NoFrame)
        controls_host = QWidget()
        controls_host_layout = QVBoxLayout(controls_host)
        controls_host_layout.setContentsMargins(0, 0, 0, 0)
        controls_host_layout.setSpacing(14)

        fetch_box, fetch_layout = self._build_section_card('Fetch Profile')
        self.radio_latest = QRadioButton('Latest N per source')
        self.radio_on_date = QRadioButton('Single day')
        self.radio_range = QRadioButton('Date range')
        self.radio_latest.setChecked(True)
        mode_widget = QWidget()
        mode_layout = QVBoxLayout(mode_widget)
        mode_layout.setContentsMargins(0, 0, 0, 0)
        mode_layout.setSpacing(8)
        mode_layout.addWidget(self.radio_latest)
        mode_layout.addWidget(self.radio_on_date)
        mode_layout.addWidget(self.radio_range)
        self.limit_spin = QSpinBox()
        self.limit_spin.setRange(1, 2000)
        self.limit_spin.setValue(5)
        self.on_date_edit = _calendar_date_edit(placeholder='Select date')
        range_widget = QWidget()
        range_layout = QHBoxLayout(range_widget)
        range_layout.setContentsMargins(0, 0, 0, 0)
        range_layout.setSpacing(12)
        self.from_edit = _calendar_date_edit(placeholder='From date')
        self.to_edit = _calendar_date_edit(placeholder='To date')
        range_layout.addWidget(self.from_edit)
        range_layout.addWidget(self.to_edit)
        self.full_text_check = QCheckBox('Extract full article text')
        self.full_text_check.setChecked(True)
        fetch_layout.addWidget(self._build_field_row('Mode', mode_widget))
        self.fetch_items_row = self._build_field_row('Items', self.limit_spin)
        self.fetch_on_date_row = self._build_field_row('Single day', self.on_date_edit)
        self.fetch_range_row = self._build_field_row('Date range', range_widget)
        fetch_layout.addWidget(self.fetch_items_row)
        fetch_layout.addWidget(self.fetch_on_date_row)
        fetch_layout.addWidget(self.fetch_range_row)
        fetch_layout.addWidget(self.full_text_check)
        self.radio_latest.toggled.connect(self._set_mode_row_visibility)
        self.radio_on_date.toggled.connect(self._set_mode_row_visibility)
        self.radio_range.toggled.connect(self._set_mode_row_visibility)
        self._set_mode_row_visibility()

        pipeline_box, pipeline_layout = self._build_section_card('Pipeline')
        self.fetch_button = QPushButton('Run Collection')
        self.stop_button = QPushButton('Stop')
        self.shortlist_button = QPushButton('Apply Layer 1 Filtering')
        self.layer2_button = QPushButton('Compute Layer 2 Scoring')
        self.layer3_button = QPushButton('Run Layer 3 LLM')
        self.fetch_button.setObjectName('primaryButton')
        self.stop_button.setObjectName('secondaryButton')
        self.shortlist_button.setObjectName('secondaryButton')
        self.layer2_button.setObjectName('secondaryButton')
        self.stop_button.setEnabled(False)
        self.fetch_button.clicked.connect(self._on_fetch)
        self.stop_button.clicked.connect(self._on_stop_fetch)
        self.shortlist_button.clicked.connect(self._on_shortlist)
        self.layer2_button.clicked.connect(self._on_compute_layer2)
        for btn in [self.fetch_button, self.stop_button, self.shortlist_button, self.layer2_button]:
            btn.setMinimumHeight(46)
            pipeline_layout.addWidget(btn)

        llm_box, llm_layout = self._build_section_card('LLM Targeting')
        self.llm_mode = QComboBox()
        self.llm_mode.addItems(['Shortlisted only', 'Top N by PrePriority', 'PrePriority >= threshold', 'All loaded articles'])
        self.llm_topn = QSpinBox(); self.llm_topn.setRange(1, 5000); self.llm_topn.setValue(50)
        self.llm_threshold = QSpinBox(); self.llm_threshold.setRange(0, 100); self.llm_threshold.setValue(60)
        self.model_path = QLineEdit()
        self.model_path.setPlaceholderText('Path to GGUF model')
        default_model = os.path.join(self.base_dir, 'data', 'models', 'qwen2.5-7b-instruct-q4_k_m.gguf')
        if os.path.isfile(default_model): self.model_path.setText(default_model)
        browse_model = QPushButton('Browse')
        browse_model.setObjectName('secondaryButton')
        browse_model.clicked.connect(self._pick_model)
        model_widget = QWidget()
        model_layout = QHBoxLayout(model_widget)
        model_layout.setContentsMargins(0, 0, 0, 0)
        model_layout.setSpacing(8)
        model_layout.addWidget(self.model_path, 1)
        model_layout.addWidget(browse_model)
        self.llm_mode_row = self._build_field_row('Mode', self.llm_mode)
        self.llm_topn_row = self._build_field_row('Top N', self.llm_topn)
        self.llm_threshold_row = self._build_field_row('Threshold', self.llm_threshold)
        self.llm_model_row = self._build_field_row('Model', model_widget)
        llm_layout.addWidget(self.llm_mode_row)
        llm_layout.addWidget(self.llm_topn_row)
        llm_layout.addWidget(self.llm_threshold_row)
        llm_layout.addWidget(self.llm_model_row)
        self.layer3_button.clicked.connect(self._on_run_llm)
        self.layer3_button.setObjectName('primaryButton')
        self.layer3_button.setText('Run Layer 3 Analysis')
        self.layer3_button.setMinimumHeight(46)
        llm_layout.addWidget(self.layer3_button)
        self.llm_mode.currentIndexChanged.connect(self._refresh_llm_controls)
        self._refresh_llm_controls()

        action_row = QHBoxLayout()
        btn_export = QPushButton('Export CSV')
        btn_open = QPushButton('Open Storage')
        btn_export.setObjectName('secondaryButton')
        btn_open.setObjectName('secondaryButton')
        btn_export.clicked.connect(self._export_csv)
        btn_open.clicked.connect(self._open_current_storage)
        action_row.addWidget(btn_export); action_row.addWidget(btn_open); action_row.addStretch(1)

        controls_host_layout.addWidget(fetch_box)
        controls_host_layout.addWidget(pipeline_box)
        controls_host_layout.addWidget(llm_box)
        controls_host_layout.addLayout(action_row)
        controls_host_layout.addStretch(1)
        controls_scroll.setWidget(controls_host)
        controls_layout.addWidget(controls_scroll, 1)
        controls_box.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)

        operations_split = QSplitter(HORIZONTAL)
        operations_split.setObjectName('operationsSplit')
        operations_split.setHandleWidth(14)
        operations_split.setChildrenCollapsible(False)
        operations_split.addWidget(scope_box)
        operations_split.addWidget(controls_box)
        operations_split.setStretchFactor(0, 11)
        operations_split.setStretchFactor(1, 8)
        operations_split.setSizes([980, 640])
        self.operations_split = operations_split
        layout.addWidget(operations_split, 1)
        return page
    def _build_review_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setSpacing(12)
        filter_row = QHBoxLayout()
        filter_row.setSpacing(10)
        self.country_filter = QComboBox(); self.source_filter = QComboBox(); self.search_edit = QLineEdit()
        self.country_filter.setMinimumWidth(110)
        self.country_filter.setMaximumWidth(180)
        self.source_filter.setMinimumWidth(140)
        self.source_filter.setMaximumWidth(240)
        self.search_edit.setMinimumWidth(300)
        self.search_edit.setPlaceholderText('Search articles, countries, sources, regions, languages...')
        self.search_edit.setToolTip(
            "Google-like search:\n"
            "Use plain words like: drone attack karachi\n"
            "Use quotes for exact phrases: \"border clash\"\n"
            "Use minus to exclude terms: drone -sports"
        )
        self.shortlisted_filter = QCheckBox('Shortlisted only'); self.fulltext_filter = QCheckBox('Full text only')
        self.country_filter.currentIndexChanged.connect(self.refresh_review_table)
        self.source_filter.currentIndexChanged.connect(self.refresh_review_table)
        self.search_edit.textChanged.connect(self.refresh_review_table)
        self.shortlisted_filter.stateChanged.connect(self.refresh_review_table)
        self.fulltext_filter.stateChanged.connect(self.refresh_review_table)
        self.deep_search_button = QPushButton('Deep Search')
        self.deep_search_button.setObjectName('secondaryButton')
        self.deep_search_button.clicked.connect(self._open_deep_search_dialog)
        filter_row.addWidget(QLabel('Country'))
        filter_row.addWidget(self.country_filter, 0)
        filter_row.addWidget(QLabel('Source'))
        filter_row.addWidget(self.source_filter, 1)
        filter_row.addWidget(self.search_edit, 3)
        filter_row.addWidget(self.shortlisted_filter); filter_row.addWidget(self.fulltext_filter)
        filter_row.addWidget(self.deep_search_button)
        layout.addLayout(filter_row)

        split = QSplitter(HORIZONTAL)
        self.review_table = QTableWidget(0, 10)
        self.review_table.setHorizontalHeaderLabels(['Title', 'Country', 'Source', 'Published', 'PrePriority', 'Threat', 'Risk', 'Language', 'Duplicate', 'Shortlisted'])
        self.review_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.review_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.review_table.setSortingEnabled(True)
        self.review_table.horizontalHeader().setSortIndicator(6, Qt.SortOrder.DescendingOrder if hasattr(Qt, 'SortOrder') else Qt.DescendingOrder)
        for col in range(10):
            self.review_table.horizontalHeader().setSectionResizeMode(col, QHeaderView.ResizeMode.Interactive)
        self._polish_table(self.review_table)
        self.review_table.verticalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        for col in range(self.review_table.columnCount()):
            header_item = self.review_table.horizontalHeaderItem(col)
            if header_item is not None:
                _center_table_item(header_item)
        self.review_table.itemSelectionChanged.connect(self._on_review_selected)
        self.review_table.itemDoubleClicked.connect(self._open_table_article)
        self.detail_browser = QTextBrowser(); self.detail_browser.setOpenExternalLinks(False)
        self.detail_browser.anchorClicked.connect(lambda url: self._open_url(url.toString()))
        self.detail_browser.setMarkdown("Select an article to inspect its details.")
        split.addWidget(self.review_table); split.addWidget(self.detail_browser); split.setHandleWidth(14); split.setChildrenCollapsible(False); split.setSizes([1180, 500])
        layout.addWidget(split, 1)
        return page

    def _build_sources_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setSpacing(12)
        bar = QHBoxLayout()
        bar.setSpacing(12)
        btn_reload = QPushButton('Reload'); btn_save = QPushButton('Save Registry')
        btn_reload.setObjectName('secondaryButton')
        btn_save.setObjectName('secondaryButton')
        btn_reload.setMinimumWidth(96)
        btn_save.setMinimumWidth(148)
        btn_reload.clicked.connect(self._reload_sources); btn_save.clicked.connect(self._save_registry)
        bar.addWidget(btn_reload); bar.addWidget(btn_save); bar.addStretch(1)
        layout.addLayout(bar)
        split = QSplitter(HORIZONTAL)
        self.sources_table = QTableWidget(0, 11)
        self.sources_table.setHorizontalHeaderLabels(['Country', 'Name', 'Region', 'Languages', 'Type', 'Tier', 'Status', 'Last Checked', 'Last Success', 'Articles', 'Endpoints'])
        self.sources_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.sources_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.sources_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        for col in [0, 2, 3, 4, 5, 6, 7, 8, 9, 10]:
            self.sources_table.horizontalHeader().setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        self._polish_table(self.sources_table)
        self.sources_table.itemSelectionChanged.connect(self._on_source_selected)
        self.source_preview = QTextBrowser(); self.source_preview.setOpenExternalLinks(False)
        self.source_preview.anchorClicked.connect(lambda url: self._open_url(url.toString()))
        self.source_preview.setHtml("<div style='padding:20px; color:#9badc9;'>Select a source to view registry details and endpoint health.</div>")
        split.addWidget(self.sources_table); split.addWidget(self.source_preview); split.setHandleWidth(14); split.setChildrenCollapsible(False); split.setSizes([1160, 460])
        layout.addWidget(split, 1)
        return page

    def _build_logs_page(self) -> QWidget:
        page = QWidget(); layout = QVBoxLayout(page)
        self.logs_box = QPlainTextEdit(); self.logs_box.setReadOnly(True)
        layout.addWidget(self.logs_box)
        return page

    def _apply_styles(self) -> None:
        self.setStyleSheet("""
        QWidget {
            background: #09111d;
            color: #e6eefc;
            font-family: 'Segoe UI', 'Nirmala UI', 'Yu Gothic UI', 'Microsoft YaHei UI', 'Malgun Gothic', 'Leelawadee UI', 'Segoe UI Symbol', sans-serif;
        }
        QMainWindow {
            background: #09111d;
        }
        QMenuBar, QStatusBar {
            background: #0b1322;
            color: #c7d5eb;
            border: none;
        }
        QStatusBar::item {
            border: none;
            border-radius: 14px;
        }
        QMenuBar::item {
            background: transparent;
            padding: 6px 10px;
            border-radius: 10px;
        }
        QMenuBar::item:selected {
            background: rgba(104, 156, 255, 0.18);
        }
        QMenu {
            background: #101a2c;
            color: #edf4ff;
            border: 1px solid #24344f;
            border-radius: 18px;
            padding: 8px;
        }
        QMenu::item {
            padding: 8px 12px;
            border-radius: 10px;
        }
        QMenu::item:selected {
            background: rgba(104, 156, 255, 0.18);
        }
        QStatusBar {
            border-top: 1px solid #18263c;
        }
        #sidebar {
            background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #0f1728, stop:1 #121b30);
            border: none;
            padding: 18px 14px;
            outline: none;
        }
        #sidebar::item {
            background: transparent;
            color: #d7e4ff;
            border: 1px solid transparent;
            border-radius: 26px;
            padding: 14px 20px;
            margin: 2px 4px;
            min-height: 26px;
        }
        #sidebar::item:hover {
            background: rgba(120, 161, 255, 0.10);
        }
        #sidebar::item:selected {
            background: qlineargradient(x1:0, y1:0, x2:1, y2:1, stop:0 #2d69f8, stop:1 #4b8eff);
            color: white;
            border: 1px solid rgba(255, 255, 255, 0.10);
        }
        #topHeader {
            background: qlineargradient(x1:0, y1:0, x2:1, y2:1, stop:0 #111b2f, stop:1 #14203a);
            border: 1px solid #25344e;
            border-radius: 28px;
        }
        #heroTitle {
            font-weight: 700;
            color: #f6f9ff;
        }
        #heroSubtitle {
            color: #9badc9;
        }
        QGroupBox {
            background: #10192c;
            border: 1px solid #23334c;
            border-radius: 28px;
            margin-top: 10px;
            padding-top: 16px;
            font-weight: 600;
        }
        #controlsScroll {
            background: transparent;
            border: none;
            border-radius: 24px;
        }
        #controlsScroll > QWidget > QWidget {
            background: transparent;
            border-radius: 24px;
        }
        QGroupBox::title {
            subcontrol-origin: margin;
            left: 14px;
            padding: 0 8px;
            color: #eff5ff;
            background: transparent;
            font-size: 13px;
            font-weight: 700;
        }
        QFrame#sectionCard {
            background: #0d1526;
            border: 1px solid #22314a;
            border-radius: 24px;
        }
        QLabel#sectionTitle {
            color: #eff5ff;
            font-weight: 700;
            background: transparent;
        }
        QLabel#fieldLabel {
            color: #a8bbd7;
            font-weight: 600;
            background: transparent;
        }
        QAbstractScrollArea, QTableWidget, QTreeWidget, QTextBrowser, QPlainTextEdit, QComboBox, QLineEdit, QDateEdit, QSpinBox {
            background: #0d1526;
            alternate-background-color: #111b30;
            border: 1px solid #22314a;
            border-radius: 18px;
            padding: 6px 12px;
            selection-background-color: rgba(88, 144, 255, 0.28);
            selection-color: #f6fbff;
            color: #edf4ff;
        }
        QAbstractScrollArea > QWidget {
            background: transparent;
            border-radius: 20px;
        }
        QTextBrowser, QPlainTextEdit {
            padding: 16px;
        }
        QTableWidget QWidget, QTreeWidget QWidget, QTextBrowser QWidget, QPlainTextEdit QWidget {
            background: transparent;
        }
        QTableCornerButton::section {
            background: #121d32;
            border: none;
            border-top-left-radius: 16px;
        }
        QTreeWidget::indicator, QCheckBox::indicator {
            width: 20px;
            height: 20px;
        }
        QTreeWidget::indicator:unchecked, QCheckBox::indicator:unchecked {
            border: 1px solid #49607f;
            background: #10192c;
            border-radius: 6px;
        }
        QTreeWidget::indicator:checked, QCheckBox::indicator:checked {
            border: 1px solid #4e87ff;
            background: #4e87ff;
            border-radius: 6px;
        }
        QTreeWidget::indicator:indeterminate, QCheckBox::indicator:indeterminate {
            border: 1px solid #4e87ff;
            background: #2a4679;
            border-radius: 6px;
        }
        QTreeWidget::item {
            padding: 10px 8px;
        }
        QTreeWidget::item:selected {
            background: rgba(88, 144, 255, 0.18);
        }
        QComboBox::drop-down {
            width: 28px;
            border: none;
            background: transparent;
        }
        QComboBox QAbstractItemView {
            background: #10192c;
            color: #eff5ff;
            border: 1px solid #253650;
            border-radius: 18px;
            selection-background-color: rgba(88, 144, 255, 0.25);
            padding: 6px;
        }
        QPushButton {
            background: #13213a;
            color: #edf4ff;
            border: 1px solid #29405f;
            border-radius: 22px;
            padding: 10px 16px;
            font-weight: 600;
        }
        QPushButton#secondaryButton {
            background: #162640;
            border: 1px solid #35537a;
            border-radius: 20px;
            padding: 10px 18px;
        }
        QPushButton#secondaryButton:hover {
            background: #1b2f4d;
            border-color: #4a6b98;
        }
        QPushButton#secondaryButton:pressed {
            background: #203556;
        }
        QPushButton:hover {
            background: #182844;
            border-color: #3d5b82;
        }
        QPushButton#primaryButton {
            background: qlineargradient(x1:0, y1:0, x2:1, y2:1, stop:0 #2c6fff, stop:1 #4e8fff);
            border: 1px solid #5f9aff;
            color: white;
            border-radius: 20px;
            padding: 10px 18px;
        }
        QPushButton#primaryButton:hover {
            background: qlineargradient(x1:0, y1:0, x2:1, y2:1, stop:0 #3a79ff, stop:1 #5b97ff);
            border-color: #79acff;
        }
        QPushButton#primaryButton:pressed {
            background: #316fef;
        }
        QPushButton:pressed {
            background: #1e3151;
        }
        QPushButton:disabled {
            background: #101826;
            color: #6f7f97;
            border-color: #1b273b;
        }
        QProgressBar {
            min-width: 150px;
            max-width: 180px;
            min-height: 14px;
            background: #0d1526;
            border: 1px solid #22314a;
            border-radius: 7px;
            text-align: center;
            color: transparent;
        }
        QProgressBar::chunk {
            background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #2d69f8, stop:1 #4b8eff);
            border-radius: 7px;
        }
        QRadioButton, QCheckBox {
            spacing: 10px;
            color: #d7e3f7;
            background: transparent;
        }
        QLabel#metricTitle {
            color: #9cb0cf;
            font-weight: 600;
        }
        QLabel#metricValue {
            color: #f6fbff;
            font-weight: 750;
        }
        QLabel#metricNote {
            color: #97abc8;
        }
        QFrame#metric_blue, QFrame#metric_amber, QFrame#metric_red, QFrame#metric_green {
            background: #10192c;
            border: 1px solid #21314a;
            border-radius: 24px;
        }
        QFrame#metric_blue { border-top: 4px solid #3b82f6; }
        QFrame#metric_amber { border-top: 4px solid #f59e0b; }
        QFrame#metric_red { border-top: 4px solid #ef4444; }
        QFrame#metric_green { border-top: 4px solid #10b981; }
        QHeaderView::section {
            background: #121d32;
            color: #eff6ff;
            border: none;
            border-bottom: 1px solid #22324b;
            padding: 8px 12px;
            font-weight: 700;
            border-radius: 12px;
        }
        QSplitter::handle {
            background: transparent;
            border-radius: 7px;
        }
        QSplitter::handle:hover {
            background: rgba(88, 144, 255, 0.16);
        }
        QScrollBar:vertical, QScrollBar:horizontal {
            background: transparent;
            border: none;
            margin: 4px;
        }
        QScrollBar::handle:vertical, QScrollBar::handle:horizontal {
            background: #334968;
            border-radius: 9px;
            min-height: 30px;
            min-width: 30px;
        }
        QScrollBar::handle:vertical:hover, QScrollBar::handle:horizontal:hover {
            background: #47658f;
        }
        QScrollBar::add-line, QScrollBar::sub-line, QScrollBar::add-page, QScrollBar::sub-page {
            background: transparent;
            border: none;
        }
        """)

    def resizeEvent(self, event) -> None:  # type: ignore[override]
        super().resizeEvent(event)
        self._apply_responsive_metrics()

    def _apply_responsive_metrics(self) -> None:
        width = max(self.width(), 1200)
        if width < 1450:
            sidebar_width = 208
            title_size = 24
            button_height = 38
            content_margin = 18
        elif width < 1750:
            sidebar_width = 224
            title_size = 28
            button_height = 42
            content_margin = 20
        else:
            sidebar_width = 236
            title_size = 32
            button_height = 42
            content_margin = 24

        self.sidebar.setFixedWidth(sidebar_width)
        _set_widget_font(self.hero_title, point_size=max(18, int(round(title_size * 0.75))), weight=QFont.Weight.Bold if hasattr(QFont, 'Weight') else 700)
        self.run_combo.setMinimumWidth(max(280, int(width * 0.16)))
        for widget in [
            self.run_combo, self.btn_load_fetched, self.btn_load_shortlisted, self.btn_open_storage,
            self.fetch_button, self.stop_button, self.shortlist_button, self.layer2_button, self.layer3_button,
            self.llm_mode, self.llm_topn, self.llm_threshold, self.model_path, self.country_filter, self.source_filter,
            self.search_edit, self.limit_spin, self.on_date_edit, self.from_edit, self.to_edit,
        ]:
            widget.setMinimumHeight(button_height)

        if self.centralWidget() and self.centralWidget().layout():
            shell = self.centralWidget().layout()
            if isinstance(shell, QHBoxLayout):
                content_widget = shell.itemAt(1).widget() if shell.count() > 1 else None
                if content_widget and content_widget.layout():
                    content_layout = content_widget.layout()
                    content_layout.setContentsMargins(content_margin, content_margin, content_margin, content_margin)

    def _refresh_llm_controls(self) -> None:
        mode_text = self.llm_mode.currentText().lower()
        show_topn = 'top n' in mode_text
        show_threshold = 'threshold' in mode_text
        self.llm_topn_row.setVisible(show_topn)
        self.llm_threshold_row.setVisible(show_threshold)

    def _has_layer3_results(self) -> bool:
        return any(getattr(article, 'threat_score', None) is not None for article in self.articles_cache)

    def _update_brief_button_state(self) -> None:
        if hasattr(self, 'btn_generate_brief'):
            self.btn_generate_brief.setEnabled(self._has_layer3_results())
        if hasattr(self, 'btn_open_brief_md'):
            self.btn_open_brief_md.setEnabled(bool(self._brief_markdown_path()))

    def _on_generate_brief(self) -> None:
        if not self._has_layer3_results():
            QMessageBox.information(self, 'Layer 3 required', 'Run Layer 3 before generating the command brief.')
            return
        batch = list(self.current_llm_batch or [article for article in self.articles_cache if getattr(article, 'threat_score', None) is not None])
        if not batch:
            QMessageBox.information(self, 'No Layer 3 batch', 'No Layer 3-reviewed articles are available for briefing.')
            return
        self.worker_brief = BriefWorker(batch, self.model_path.text().strip())
        self.worker_brief.progress.connect(self._on_worker_progress)
        self.worker_brief.finished_ok.connect(self._on_brief_done)
        self.worker_brief.finished_fail.connect(self._on_worker_fail)
        self._set_busy(True, 'Generating threat brief...')
        self.btn_generate_brief.setEnabled(False)
        self.btn_open_brief_md.setEnabled(False)
        self.log(f'[BRIEF] Starting brief generation for {len(batch)} Layer 3-reviewed article(s).')
        self.worker_brief.start()

    def _on_brief_done(self, payload: Dict[str, Any], html_text: str, markdown_text: str) -> None:
        self._set_busy(False, 'Threat brief generated')
        self.current_brief_html = html_text or ''
        self.current_brief_markdown = markdown_text or ''
        if self.current_run_dir and payload:
            persist_brief_bundle(
                self.base_dir,
                self.current_run_dir,
                BriefBundle(
                    payload=payload,
                    html_text=self.current_brief_html,
                    markdown_text=self.current_brief_markdown,
                ),
            )
            self.log('[BRIEF] Threat brief generated and saved.')
        self.refresh_briefing()
        self._update_brief_button_state()

    def _brief_paths(self) -> tuple[Optional[str], Optional[str]]:
        if not self.current_run_dir or not os.path.isdir(self.current_run_dir):
            return None, None
        brief_dir = os.path.join(self.current_run_dir, 'briefing')
        os.makedirs(brief_dir, exist_ok=True)
        return os.path.join(brief_dir, 'operational_brief.html'), os.path.join(brief_dir, 'operational_brief.json')

    def _load_saved_brief(self) -> str:
        if not self.current_run_dir or not os.path.isdir(self.current_run_dir):
            self.current_brief_markdown = ''
            return ''
        payload = load_run_brief(self.base_dir, os.path.basename(self.current_run_dir))
        self.current_brief_markdown = str(payload.get('markdown') or '')
        return str(payload.get('html') or '')

    def _save_operational_brief(self, html_text: str, payload: Dict[str, Any]) -> None:
        if not self.current_run_dir or not os.path.isdir(self.current_run_dir):
            return
        persist_brief_bundle(
            self.base_dir,
            self.current_run_dir,
            BriefBundle(payload=payload, html_text=html_text, markdown_text=self.current_brief_markdown),
        )

    def _brief_markdown_path(self) -> str:
        if not self.current_run_dir or not os.path.isdir(self.current_run_dir):
            return ''
        return run_brief_paths(self.base_dir, os.path.basename(self.current_run_dir)).get('md_path', '')

    def _open_brief_markdown(self) -> None:
        path = self._brief_markdown_path()
        if not path or not os.path.isfile(path):
            QMessageBox.information(self, 'No markdown brief', 'Generate the brief first to create the markdown file.')
            return
        self._open_path(path)

    def _check_state_value(self, value: Any) -> int:
        try:
            return int(value.value)
        except Exception:
            try:
                return int(value)
            except Exception:
                return 0

    def _compute_country_state(self, parent: QTreeWidgetItem) -> Any:
        checked = 0
        unchecked = 0
        for index in range(parent.childCount()):
            state = self._check_state_value(parent.child(index).checkState(0))
            if state == self._check_state_value(CHECKED):
                checked += 1
            else:
                unchecked += 1
        if checked and unchecked:
            return Qt.CheckState.PartiallyChecked if hasattr(Qt, 'CheckState') else 1
        if checked:
            return CHECKED
        return UNCHECKED

    def _set_country_children(self, parent: QTreeWidgetItem, state: Any) -> None:
        for index in range(parent.childCount()):
            child = parent.child(index)
            if not child.isDisabled():
                child.setCheckState(0, state)

    def _refresh_registry_metadata(self) -> None:
        registry = self.source_registry if isinstance(self.source_registry, dict) else {}
        groups_map: Dict[str, List[str]] = {}
        for item in registry.get('country_groups', []) or []:
            if not isinstance(item, dict):
                continue
            label = str(item.get('label') or '').strip()
            countries = [str(country).strip().upper() for country in (item.get('countries', []) or []) if str(country).strip()]
            if label:
                groups_map[label] = countries
        self.country_groups_map = groups_map
        self.country_meta_map = {
            str(item.get('name') or '').strip().upper(): item
            for item in (registry.get('countries', []) or [])
            if isinstance(item, dict) and str(item.get('name') or '').strip()
        }

    def _visible_group_countries(self) -> Optional[set[str]]:
        if not hasattr(self, 'group_filter') or not self.group_filter.count():
            return None
        label = self.group_filter.currentText().strip()
        if not label or label == 'ALL REGISTERED COUNTRIES':
            return None
        countries = self.country_groups_map.get(label, [])
        return {country.upper() for country in countries}

    def _remember_source_tree_selection(self) -> None:
        visible_keys: set[Tuple[str, str]] = set()
        checked_visible: set[Tuple[str, str]] = set()
        for i in range(self.source_tree.topLevelItemCount()):
            parent = self.source_tree.topLevelItem(i)
            for j in range(parent.childCount()):
                child = parent.child(j)
                key = child.data(0, USER_ROLE)
                if isinstance(key, tuple):
                    visible_keys.add(key)
                    if child.checkState(0) == CHECKED:
                        checked_visible.add(key)
        self.source_selection_keys.difference_update(visible_keys)
        self.source_selection_keys.update(checked_visible)

    def _refresh_group_filter(self) -> None:
        if not hasattr(self, 'group_filter'):
            return
        current = self.group_filter.currentText().strip() if self.group_filter.count() else 'ALL REGISTERED COUNTRIES'
        self.group_filter.blockSignals(True)
        self.group_filter.clear()
        self.group_filter.addItem('ALL REGISTERED COUNTRIES')
        for label in sorted(self.country_groups_map.keys(), key=str.casefold):
            self.group_filter.addItem(label)
        if current and self.group_filter.findText(current) >= 0:
            self.group_filter.setCurrentText(current)
        self.group_filter.blockSignals(False)
        self._refresh_group_summary()

    def _refresh_group_summary(self) -> None:
        if not hasattr(self, 'group_summary_label'):
            return
        visible = self._visible_group_countries()
        filtered_sources = [
            source for source in self.sources
            if visible is None or (source.country or '').strip().upper() in visible
        ]
        visible_countries = sorted({(source.country or '').strip().upper() for source in filtered_sources if (source.country or '').strip()})
        self.group_summary_label.setText(f'{len(visible_countries)} countries - {len(filtered_sources)} sources')

    def _refresh_country_states(self) -> None:
        self._syncing_source_tree = True
        try:
            for index in range(self.source_tree.topLevelItemCount()):
                parent = self.source_tree.topLevelItem(index)
                parent.setCheckState(0, self._compute_country_state(parent))
        finally:
            self._syncing_source_tree = False

    def _on_source_tree_item_changed(self, item: QTreeWidgetItem, column: int) -> None:
        if column != 0 or self._syncing_source_tree:
            return
        self._syncing_source_tree = True
        try:
            parent = item.parent()
            if parent is None:
                self._set_country_children(item, item.checkState(0))
            else:
                parent.setCheckState(0, self._compute_country_state(parent))
        finally:
            self._syncing_source_tree = False
        self._remember_source_tree_selection()

    def _on_nav_changed(self, row: int) -> None:
        if row >= 0: self.stack.setCurrentIndex(row)

    def log(self, message: str) -> None:
        self.logs_box.appendPlainText(message)

    def _set_busy(self, busy: bool, status: str) -> None:
        self.progress.setVisible(busy); self.status_label.setText(status)

    def _open_url(self, url: str) -> None:
        if url: QDesktopServices.openUrl(QUrl(url))

    def _open_path(self, path: str) -> None:
        if path and (os.path.isdir(path) or os.path.isfile(path)):
            QDesktopServices.openUrl(QUrl.fromLocalFile(path))

    def refresh_all(self, initial: bool = False) -> None:
        ensure_default_keyword_files(self.base_dir)
        self._refresh_run_combo(); self._refresh_group_filter(); self._refresh_source_tree(); self._refresh_sources_table()
        if initial:
            self.run_combo.setCurrentIndex(-1)
            self.current_run_dir = None
            self.current_view_subfolder = 'fetched'
            self.articles_cache = []
            self.current_brief_html = ''
            self.current_brief_markdown = ''
            self.current_llm_batch = []
            self.layer3_completed = False
        self.refresh_overview(); self.refresh_review_filters(); self.refresh_review_table(); self.refresh_briefing(); self._update_brief_button_state()

    def _refresh_run_combo(self) -> None:
        current = self.run_combo.currentText().strip() if self.run_combo.count() else ''
        self.run_combo.blockSignals(True); self.run_combo.clear()
        for path in list_run_dirs(self.base_dir): self.run_combo.addItem(path)
        if current and self.run_combo.findText(current) >= 0: self.run_combo.setCurrentText(current)
        self.run_combo.blockSignals(False)

    def _selected_source_keys(self) -> set[Tuple[str, str]]:
        self._remember_source_tree_selection()
        return set(self.source_selection_keys)

    def _selected_sources(self) -> List[Source]:
        keys = self._selected_source_keys()
        return [source for source in self.sources if (source.country, source.name) in keys and source.enabled]

    def _refresh_source_tree(self) -> None:
        checked = self._selected_source_keys()
        self.source_tree.clear()
        grouped: Dict[str, List[Source]] = {}
        visible = self._visible_group_countries()
        for source in sorted(self.sources, key=lambda s: (s.country, s.name)):
            country = source.country or 'UNKNOWN'
            if visible is not None and country.strip().upper() not in visible:
                continue
            grouped.setdefault(country, []).append(source)
        self._syncing_source_tree = True
        for country, items in grouped.items():
            meta = self.country_meta_map.get(country.strip().upper(), {})
            status_text = str(meta.get('source_status') or f'{len(items)} sources').replace('_', ' ')
            parent = QTreeWidgetItem([country, status_text, '', ''])
            parent.setFlags(parent.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            parent.setData(0, USER_ROLE, ('country', country))
            self.source_tree.addTopLevelItem(parent)
            for source in items:
                key = (source.country, source.name)
                child = QTreeWidgetItem([source.name, _source_status(source), ', '.join(source.languages or []) or source.primary_language or '-', source.reliability_tier or '-'])
                child.setFlags(child.flags() | Qt.ItemFlag.ItemIsUserCheckable)
                child.setCheckState(0, CHECKED if key in checked else UNCHECKED)
                child.setData(0, USER_ROLE, key)
                if not source.enabled: child.setDisabled(True)
                parent.addChild(child)
            parent.setCheckState(0, self._compute_country_state(parent))
            parent.setExpanded(False)
        self._syncing_source_tree = False
        self._refresh_group_summary()

    def _refresh_sources_table(self) -> None:
        ordered = sorted(self.sources, key=lambda s: (s.country, s.name)); self.sources_table.setRowCount(len(ordered))
        for row, source in enumerate(ordered):
            values = [source.country, source.name, source.region, ', '.join(source.languages or []) or source.primary_language, source.source_type, source.reliability_tier, _source_status(source), source.last_checked_at or '', source.last_success_at or '', str(source.last_article_count or 0), str(len(source.endpoints))]
            for col, value in enumerate(values):
                item = QTableWidgetItem(value or '')
                if col == 0: item.setData(USER_ROLE, source)
                self.sources_table.setItem(row, col, item)
    def _select_all_sources(self) -> None:
        for i in range(self.source_tree.topLevelItemCount()):
            parent = self.source_tree.topLevelItem(i)
            parent.setCheckState(0, CHECKED)
        self._remember_source_tree_selection()

    def _clear_all_sources(self) -> None:
        for i in range(self.source_tree.topLevelItemCount()):
            self.source_tree.topLevelItem(i).setCheckState(0, UNCHECKED)
        self._remember_source_tree_selection()

    def _select_current_group_sources(self) -> None:
        self._select_all_sources()

    def _config_from_form(self) -> Optional[RunConfig]:
        mode = 'latest'; on_date = None; from_date = None; to_date = None
        if self.radio_on_date.isChecked():
            mode = 'on_date'; on_date = _date_edit_value(self.on_date_edit)
            if not on_date:
                QMessageBox.warning(self, 'Invalid date', 'Select a single-day date from the calendar.'); return None
        elif self.radio_range.isChecked():
            mode = 'range'; from_date = _date_edit_value(self.from_edit); to_date = _date_edit_value(self.to_edit)
            if not from_date and not to_date:
                QMessageBox.warning(self, 'Invalid range', 'Select at least one range date from the calendar.'); return None
            if from_date and to_date and from_date > to_date:
                QMessageBox.warning(self, 'Invalid range', 'From date must be before To date.'); return None
        return RunConfig(mode=mode, limit_items_per_source=int(self.limit_spin.value()), extract_full_text=self.full_text_check.isChecked(), on_date=on_date, from_date=from_date, to_date=to_date)

    def _on_fetch(self) -> None:
        selected = self._selected_sources()
        if not selected:
            QMessageBox.warning(self, 'No sources', 'Select at least one enabled source.'); return
        config = self._config_from_form()
        if config is None: return
        self.worker_fetch = FetchWorker(self.base_dir, selected, config)
        self.worker_fetch.progress.connect(self._on_worker_progress)
        self.worker_fetch.finished_ok.connect(self._on_fetch_done)
        self.worker_fetch.finished_fail.connect(self._on_worker_fail)
        self._set_busy(True, 'Collecting articles...'); self.fetch_button.setEnabled(False); self.stop_button.setEnabled(True)
        self.log('=== FETCH START ===')
        self.log(f'Sources selected: {len(selected)} | mode={config.mode} | N={config.limit_items_per_source} | fulltext={config.extract_full_text}')
        self.worker_fetch.start()

    def _on_stop_fetch(self) -> None:
        if hasattr(self, 'worker_fetch') and self.worker_fetch.isRunning():
            self.worker_fetch.request_stop(); self.log('Stop requested.')

    def _on_worker_progress(self, message: str) -> None:
        self.status_label.setText(message)

    def _on_fetch_done(self, articles: list, logs: list, run_dir: str) -> None:
        self._set_busy(False, 'Collection complete'); self.fetch_button.setEnabled(True); self.stop_button.setEnabled(False)
        for line in logs: self.log(line)
        self.current_run_dir = run_dir; self.current_view_subfolder = 'fetched'; self.articles_cache = list(articles); self.current_brief_html = ''; self.current_brief_markdown = ''; self.current_llm_batch = []; self.layer3_completed = False
        save_sources(self.base_dir, self.sources)
        self._refresh_run_combo(); self._refresh_source_tree(); self._refresh_sources_table(); self.refresh_overview(); self.refresh_review_filters(); self.refresh_review_table(); self.refresh_briefing()
        idx = self.run_combo.findText(run_dir)
        if idx >= 0: self.run_combo.setCurrentIndex(idx)
        QMessageBox.information(self, 'Collection complete', f'Collected and saved {len(articles)} articles.\nRun: {run_dir}')

    def _on_worker_fail(self, error: str) -> None:
        self._set_busy(False, 'Operation failed'); self.fetch_button.setEnabled(True); self.stop_button.setEnabled(False); self.layer3_button.setEnabled(True); self._update_brief_button_state()
        self.log(f'ERROR: {error}'); QMessageBox.critical(self, 'Error', error)

    def _load_selected_run(self, subfolder: str, silent: bool = False) -> None:
        run_dir = self.run_combo.currentText().strip()
        if not run_dir or not os.path.isdir(run_dir):
            if not silent: QMessageBox.warning(self, 'No run', 'Select a valid run first.')
            return
        self.current_run_dir = run_dir; self.current_view_subfolder = subfolder; self.current_llm_batch = []
        self.articles_cache = load_run_articles(self.base_dir, os.path.basename(run_dir), shortlisted=(subfolder == 'shortlisted'))
        self.current_brief_html = self._load_saved_brief()
        self.layer3_completed = self._has_layer3_results()
        self.log(f'Loaded {len(self.articles_cache)} articles from {run_dir} ({subfolder})')
        self.refresh_overview(); self.refresh_review_filters(); self.refresh_review_table(); self.refresh_briefing()
        if not silent: QMessageBox.information(self, 'Loaded', f'Loaded {len(self.articles_cache)} articles.')

    def _load_legacy(self, silent: bool = False) -> None:
        self.current_run_dir = None; self.current_view_subfolder = 'legacy'; self.articles_cache = load_all_articles_legacy(self.base_dir); self.current_brief_html = ''; self.current_brief_markdown = ''; self.current_llm_batch = []; self.layer3_completed = self._has_layer3_results()
        self.log('Loaded legacy articles from data/news')
        self.refresh_overview(); self.refresh_review_filters(); self.refresh_review_table(); self.refresh_briefing()
        if not silent: QMessageBox.information(self, 'Loaded', f'Loaded {len(self.articles_cache)} legacy articles.')

    def _save_current_articles(self) -> None:
        if self.current_run_dir and os.path.isdir(self.current_run_dir):
            save_run_articles(self.base_dir, os.path.basename(self.current_run_dir), self.articles_cache, shortlisted=(self.current_view_subfolder == 'shortlisted'))
        else:
            save_articles_country_source(self.base_dir, self.articles_cache)

    def _on_shortlist(self) -> None:
        if not self.articles_cache:
            QMessageBox.warning(self, 'No data', 'Load or collect articles first.'); return
        result = shortlist_articles_two_layer(self.articles_cache, load_keywords_national(self.base_dir), load_keywords_threat(self.base_dir))
        self.articles_cache = result.articles_all
        self.current_brief_html = ''; self.current_brief_markdown = ''; self.current_llm_batch = []; self.layer3_completed = False
        if self.current_run_dir and os.path.isdir(self.current_run_dir):
            run_id = os.path.basename(self.current_run_dir)
            save_run_articles(self.base_dir, run_id, self.articles_cache, shortlisted=False)
            save_run_articles(self.base_dir, run_id, [a for a in self.articles_cache if _article_shortlisted(a)], shortlisted=True)
        else:
            save_articles_country_source(self.base_dir, self.articles_cache)
        self.log(f'[LAYER1] National pass={len(result.national_pass)} | Threat pass={len(result.threat_pass)}')
        self.refresh_overview(); self.refresh_review_table(); self.refresh_briefing()
        QMessageBox.information(self, 'Layer 1 complete', f'National pass: {len(result.national_pass)}\nThreat pass: {len(result.threat_pass)}')

    def _on_compute_layer2(self) -> None:
        if not self.articles_cache:
            QMessageBox.warning(self, 'No data', 'Load or collect articles first.'); return
        if not HAS_ANALYSIS or l2 is None:
            QMessageBox.critical(self, 'Layer 2 unavailable', 'layer2_scoring.py is not available.'); return
        l2.compute_layer2_scores(self.articles_cache)
        self.current_brief_html = ''; self.current_brief_markdown = ''; self.current_llm_batch = []; self.layer3_completed = False
        self._save_current_articles(); self.log('[LAYER2] Computed PrePriority scoring.')
        self.refresh_overview(); self.refresh_review_table(); self.refresh_briefing()
        QMessageBox.information(self, 'Layer 2 complete', 'Scoring has been applied to the loaded articles.')

    def _llm_target_articles(self) -> List[Article]:
        if not HAS_ANALYSIS or l2 is None: return []
        mode_text = self.llm_mode.currentText()
        if 'All loaded' in mode_text: return list(self.articles_cache)
        if 'Top N' in mode_text: return l2.select_articles_for_llm(self.articles_cache, mode='top_n', top_n=int(self.llm_topn.value()), threshold=float(self.llm_threshold.value()))
        if 'threshold' in mode_text.lower(): return l2.select_articles_for_llm(self.articles_cache, mode='threshold', top_n=int(self.llm_topn.value()), threshold=float(self.llm_threshold.value()))
        return l2.select_articles_for_llm(self.articles_cache, mode='shortlisted', top_n=int(self.llm_topn.value()), threshold=float(self.llm_threshold.value()))

    def _on_run_llm(self) -> None:
        if not self.articles_cache:
            QMessageBox.warning(self, 'No data', 'Load or collect articles first.'); return
        model_path = self.model_path.text().strip()
        if not model_path or not os.path.isfile(model_path):
            QMessageBox.warning(self, 'Model missing', 'Select a valid GGUF model file.'); return
        chosen = self._llm_target_articles()
        if not chosen:
            QMessageBox.information(self, 'Nothing selected', 'No articles matched the current Layer 3 selection mode.'); return
        self.current_llm_batch = list(chosen)
        self.worker_llm = LlmWorker(chosen, model_path)
        self.worker_llm.progress.connect(self._on_worker_progress)
        self.worker_llm.finished_ok.connect(self._on_llm_done)
        self.worker_llm.finished_fail.connect(self._on_worker_fail)
        self._set_busy(True, 'Running Layer 3 LLM analysis...'); self.layer3_button.setEnabled(False)
        self.log(f'[LAYER3] Starting LLM analysis for {len(chosen)} articles.')
        self.worker_llm.start()

    def _on_llm_done(self, count: int) -> None:
        self._set_busy(False, 'LLM analysis complete'); self.layer3_button.setEnabled(True)
        self._save_current_articles(); self.log(f'[LAYER3] Completed LLM scoring for {count} articles.')
        self.current_brief_html = ''
        self.current_brief_markdown = ''
        self.layer3_completed = True
        self.refresh_overview(); self.refresh_review_table(); self.refresh_briefing(); self._update_brief_button_state()
        QMessageBox.information(self, 'Layer 3 complete', f'LLM scoring complete for {count} articles.\nYou can now generate the command brief.')
    def _pick_model(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, 'Select GGUF model', os.path.join(self.base_dir, 'data', 'models'), 'GGUF files (*.gguf)')
        if path: self.model_path.setText(path)

    def refresh_overview(self) -> None:
        loaded = len(self.articles_cache)
        shortlisted = sum(1 for article in self.articles_cache if _article_shortlisted(article))
        high = sum(1 for article in self.articles_cache if str(getattr(article, 'threat_level', '')).upper() in {'HIGH', 'CRITICAL'})
        healthy = sum(1 for source in self.sources if (source.last_status or '').upper() == 'WORKING')
        self.card_loaded.update_value(str(loaded), 'Current working set')
        self.card_shortlisted.update_value(str(shortlisted), 'Layer 1 shortlist')
        self.card_high.update_value(str(high), 'High and critical items')
        self.card_sources.update_value(str(healthy), f'Healthy sources out of {len(self.sources)}')
        top_items = sorted(self.articles_cache, key=lambda a: float(getattr(a, 'risk_index', None) or getattr(a, 'prepriority_score', None) or -1.0), reverse=True)[:10]
        self.top_table.setRowCount(len(top_items))
        for row, article in enumerate(top_items):
            values = [article.title or article.url or 'Untitled', article.source_name or '', article.published_at or '', str(getattr(article, 'threat_level', '') or '-'), _fmt_number(getattr(article, 'risk_index', None) or getattr(article, 'prepriority_score', None))]
            for col, value in enumerate(values):
                item = QTableWidgetItem(value)
                if col == 0: item.setData(USER_ROLE, article)
                self.top_table.setItem(row, col, item)

    def refresh_briefing(self) -> None:
        if self.current_brief_html:
            self.brief_browser.setHtml(self.current_brief_html)
            return
        if self._has_layer3_results():
            self.brief_browser.setHtml(
                """
                <div style='padding:24px; color:#b8cae6; font-family:Segoe UI;'>
                  <div style='font-size:20px; font-weight:700; color:#f6fbff; margin-bottom:10px;'>Command Brief Ready</div>
                  <div style='font-size:14px; line-height:1.7;'>
                    Layer 3 analysis is complete for the current working set. Use <b>Generate Brief</b> to build the final command brief for leadership review and save it with this run.
                  </div>
                </div>
                """
            )
            return
        self.brief_browser.setHtml(
            """
            <div style='padding:24px; color:#9badc9; font-family:Segoe UI;'>
              <div style='font-size:20px; font-weight:700; color:#f6fbff; margin-bottom:10px;'>No Brief Available Yet</div>
              <div style='font-size:14px; line-height:1.7;'>
                Run the pipeline through Layer 3, then generate the final command brief from this panel.
              </div>
            </div>
            """
        )

    def refresh_review_filters(self) -> None:
        current_country = self.country_filter.currentText() if self.country_filter.count() else 'ALL'
        current_source = self.source_filter.currentText() if self.source_filter.count() else 'ALL'
        countries = sorted({article.country for article in self.articles_cache if article.country})
        sources = sorted({article.source_name for article in self.articles_cache if article.source_name})
        self.country_filter.blockSignals(True); self.source_filter.blockSignals(True)
        self.country_filter.clear(); self.source_filter.clear(); self.country_filter.addItem('ALL'); self.source_filter.addItem('ALL')
        for country in countries: self.country_filter.addItem(country)
        for source in sources: self.source_filter.addItem(source)
        if current_country and self.country_filter.findText(current_country) >= 0: self.country_filter.setCurrentText(current_country)
        if current_source and self.source_filter.findText(current_source) >= 0: self.source_filter.setCurrentText(current_source)
        self.country_filter.blockSignals(False); self.source_filter.blockSignals(False)

    def refresh_review_table(self) -> None:
        items = list(self.articles_cache)
        country = self.country_filter.currentText() if self.country_filter.count() else 'ALL'
        source = self.source_filter.currentText() if self.source_filter.count() else 'ALL'
        query = (self.search_edit.text() or '').strip()
        if country != 'ALL': items = [a for a in items if a.country == country]
        if source != 'ALL': items = [a for a in items if a.source_name == source]
        if self.shortlisted_filter.isChecked(): items = [a for a in items if _article_shortlisted(a)]
        if self.fulltext_filter.isChecked(): items = [a for a in items if a.content_text and len(a.content_text) > 200]
        if query:
            items = _google_like_search_articles(items, query)
        else:
            items.sort(key=lambda article: (float(getattr(article, 'risk_index', None) or -1.0), float(getattr(article, 'threat_score', None) or -1.0), float(getattr(article, 'prepriority_score', None) or -1.0), article.published_at or ''), reverse=True)
        self.review_table.setSortingEnabled(False); self.review_table.setRowCount(len(items))
        threat_sort_order = {'LOW': 0, 'MED': 1, 'HIGH': 2, 'CRITICAL': 3}
        for row, article in enumerate(items):
            values = [article.title or article.url or 'Untitled', article.country or '', article.source_name or '', article.published_at or '', _fmt_number(getattr(article, 'prepriority_score', None)), str(getattr(article, 'threat_level', None) or '-'), _fmt_number(getattr(article, 'risk_index', None)), article.detected_language or article.source_primary_language or '-', 'Yes' if article.is_duplicate else 'No', 'Yes' if _article_shortlisted(article) else 'No']
            threat_level = str(getattr(article, 'threat_level', None) or '-').upper()
            sort_values: list[Any] = [
                (article.title or article.url or 'Untitled').casefold(),
                (article.country or '').casefold(),
                (article.source_name or '').casefold(),
                article.published_at or '',
                float(getattr(article, 'prepriority_score', None) or -1.0),
                threat_sort_order.get(threat_level, -1),
                float(getattr(article, 'risk_index', None) or -1.0),
                (article.detected_language or article.source_primary_language or '-').casefold(),
                1 if article.is_duplicate else 0,
                1 if _article_shortlisted(article) else 0,
            ]
            for col, value in enumerate(values):
                item = SortableTableWidgetItem(value)
                if col == 0:
                    item.setData(USER_ROLE, article)
                item.setData(Qt.ItemDataRole.UserRole + 1 if hasattr(Qt, 'ItemDataRole') else Qt.UserRole + 1, sort_values[col])
                _apply_review_item_style(item, article, col)
                self.review_table.setItem(row, col, item)
        self.review_table.setSortingEnabled(True)
        _apply_dynamic_review_table_layout(self.review_table)
        if not items: self.detail_browser.setMarkdown("No articles available.")

    def _on_review_selected(self) -> None:
        rows = self.review_table.selectionModel().selectedRows() if self.review_table.selectionModel() else []
        if not rows:
            self.detail_browser.setMarkdown("Select an article to review."); return
        item = self.review_table.item(rows[0].row(), 0)
        article = item.data(USER_ROLE) if item else None
        self.detail_browser.setMarkdown(render_article_detail_markdown(article) if isinstance(article, Article) else "Select an article to review.")

    def _open_table_article(self, item: QTableWidgetItem) -> None:
        candidate = item.tableWidget().item(item.row(), 0)
        article = candidate.data(USER_ROLE) if candidate else None
        if isinstance(article, Article): self._open_url(article.url)

    def _open_deep_search_dialog(self) -> None:
        if not self.articles_cache:
            QMessageBox.warning(self, 'No data', 'Load or collect articles first.')
            return
        model_path = self.model_path.text().strip() if hasattr(self, 'model_path') else ''
        dialog = DeepSearchDialog(self, articles=list(self.articles_cache), model_path=model_path)
        dialog.exec()

    def _on_source_selected(self) -> None:
        rows = self.sources_table.selectionModel().selectedRows() if self.sources_table.selectionModel() else []
        if not rows:
            self.source_preview.setHtml("<div style='padding:12px;'>Select a source from the registry.</div>"); return
        item = self.sources_table.item(rows[0].row(), 0)
        source = item.data(USER_ROLE) if item else None
        if not isinstance(source, Source):
            self.source_preview.setHtml("<div style='padding:12px;'>Select a source from the registry.</div>"); return
        endpoints = ''.join(
            f"<li><b>{html.escape(ep.type)}</b><br><span class='muted'>{html.escape(ep.url)}</span><br>"
            f"<span class='muted'>Category: {html.escape(ep.category)} - Frequency: {html.escape(ep.update_frequency)} - Status: {html.escape(ep.last_status)}</span></li>"
            for ep in source.endpoints
        ) or '<li>No endpoints configured.</li>'
        self.source_preview.setHtml(
            f"""
            {_detail_style_block()}
            <div class='detail-root'>
              <div class='detail-header'>
                <div class='detail-title'>{html.escape(source.name)}</div>
                <div class='detail-meta'>{html.escape(source.country)} - {html.escape(source.region or '-')} - {_source_status(source)}</div>
              </div>
              <div class='section-card'>
                <div class='section-heading'>Source Profile</div>
                <div class='info-grid'>
                  <div><span class='k'>Languages</span><span class='v'>{html.escape(', '.join(source.languages or []) or source.primary_language or '-')}</span></div>
                  <div><span class='k'>Type</span><span class='v'>{html.escape(source.source_type or '-')}</span></div>
                  <div><span class='k'>Coverage</span><span class='v'>{html.escape(source.coverage_scope or '-')}</span></div>
                  <div><span class='k'>Reliability</span><span class='v'>{html.escape(source.reliability_tier or '-')}</span></div>
                </div>
              </div>
              <div class='section-card'>
                <div class='section-heading'>Endpoints</div>
                <ul>{endpoints}</ul>
              </div>
            </div>
            """
        )

    def _save_registry(self) -> None:
        save_sources(self.base_dir, self.sources)
        self.source_registry = load_source_registry(self.base_dir)
        self._refresh_registry_metadata()
        self._refresh_group_filter()
        self.log('Saved source registry.')
        QMessageBox.information(self, 'Saved', 'Source registry saved to data/sources.json')

    def _reload_sources(self) -> None:
        self.source_registry = load_source_registry(self.base_dir)
        self._refresh_registry_metadata()
        self.sources = load_sources(self.base_dir)
        self._refresh_group_filter(); self._refresh_source_tree(); self._refresh_sources_table(); self.refresh_overview(); self.log('Reloaded source registry from data/sources.json')

    def _export_csv(self) -> None:
        if not self.articles_cache:
            QMessageBox.warning(self, 'No data', 'Nothing to export.'); return
        default_path = os.path.join(self.current_run_dir or os.path.join(self.base_dir, 'data'), 'export.csv')
        path, _ = QFileDialog.getSaveFileName(self, 'Export CSV', default_path, 'CSV files (*.csv)')
        if not path: return
        with open(path, 'w', encoding='utf-8', newline='') as handle:
            writer = csv.writer(handle)
            writer.writerow(['title', 'country', 'source', 'published_at', 'url', 'shortlisted', 'language', 'source_region', 'prepriority_score', 'threat_level', 'risk_index'])
            for article in self.articles_cache:
                writer.writerow([article.title or '', article.country or '', article.source_name or '', article.published_at or '', article.url or '', 'YES' if _article_shortlisted(article) else 'NO', article.detected_language or article.source_primary_language or '', article.source_region or '', getattr(article, 'prepriority_score', None), getattr(article, 'threat_level', None), getattr(article, 'risk_index', None)])
        QMessageBox.information(self, 'Exported', f'CSV saved to:\n{path}')

    def _open_current_storage(self) -> None:
        if self.current_run_dir and os.path.isdir(self.current_run_dir): self._open_path(self.current_run_dir)
        else: self._open_path(os.path.join(self.base_dir, 'data'))


def run_gui(base_dir: Optional[str] = None) -> None:
    base_dir = base_dir or os.getcwd()
    app = QApplication.instance() or QApplication([])
    app.setApplicationName(APP_TITLE)
    window = MainWindow(base_dir)
    window.resize(1600, 960)
    window.show()
    app.exec()
