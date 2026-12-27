#!/usr/bin/env python3
from __future__ import annotations

import argparse
import os
import sys


APP_NAME = "AI-based Threat Assessment of Pakistan"


def _init_llama_backend_once() -> None:
    """
    IMPORTANT on Windows:
    Initialize llama-cpp backend before importing PyQt6.
    This reduces the chance of native DLL load-order crashes.
    """
    try:
        import llama_cpp  # type: ignore

        try:
            llama_cpp.llama_backend_init()
            print("[BOOT] llama backend initialized (pre-Qt).")
        except Exception as ex:
            print(
                f"[BOOT] llama backend init skipped/failed: {type(ex).__name__}: {ex}",
                file=sys.stderr,
            )
    except Exception as ex:
        print(
            f"[BOOT] llama_cpp import skipped/failed: {type(ex).__name__}: {ex}",
            file=sys.stderr,
        )


def _resolve_base_dir(cli_base_dir: str | None) -> str:
    """
    Base directory is the project root where /data lives.

    Priority:
      1) --base-dir
      2) directory containing this main.py
    """
    if cli_base_dir:
        return os.path.abspath(cli_base_dir)
    return os.path.dirname(os.path.abspath(__file__))


def _ensure_runtime_dirs(base_dir: str) -> None:
    """
    Make sure the expected runtime directories exist.
    """
    os.makedirs(os.path.join(base_dir, "data"), exist_ok=True)
    os.makedirs(os.path.join(base_dir, "data", "news"), exist_ok=True)
    os.makedirs(os.path.join(base_dir, "data", "runs"), exist_ok=True)
    os.makedirs(os.path.join(base_dir, "data", "models"), exist_ok=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="threat-assessment-gui")
    parser.add_argument(
        "--base-dir",
        default=None,
        help="Project base directory. Defaults to the folder containing main.py.",
    )
    args = parser.parse_args(argv)

    base_dir = _resolve_base_dir(args.base_dir)
    _ensure_runtime_dirs(base_dir)

    # Must happen before importing PyQt6
    _init_llama_backend_once()

    # Import project modules after llama init attempt
    from src.core import ensure_default_data_files
    from src.core import ensure_default_keyword_files

    ensure_default_data_files(base_dir)
    ensure_default_keyword_files(base_dir)

    # Import Qt only after llama init attempt
    try:
        from PySide6.QtGui import QFont  # type: ignore
        from PySide6.QtWidgets import QApplication  # type: ignore
    except Exception:
        from PyQt6.QtGui import QFont
        from PyQt6.QtWidgets import QApplication
    from src.auth import request_app_access
    from src.gui import MainWindow

    app = QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    app.setFont(QFont("Segoe UI", 10))

    if not request_app_access(None, base_dir):
        return 1

    win = MainWindow(base_dir=base_dir)
    win.resize(1500, 900)
    win.show()

    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
