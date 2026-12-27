# Pakistan OSINT Threat Assessment Platform

## First run in five minutes once dependencies are installed

This is the full Usmani application. The earlier presentation GUI only displayed a demonstration. Here you can collect public reporting, inspect rejected items, review scores and optionally run a local language model.

1. Follow [Installation](#installation) from the directory containing `main.py`. If you downloaded a ZIP, extract it first.
2. Start with `python main.py`. Set a new local password. No existing password, saved news, Tor profile or user session is shipped.
3. Review the source list and keyword files before fetching. Try a small selection of public feeds. Compare a shortlisted article with its source and review its score before trusting an alert.
4. Leave local AI analysis off for the first run. Layers 0–2 work independently of the GGUF weights. For Layer 3 see [model setup](#model-setup) and the [model directory](data/models/README.md).
5. Inspect the new folder under `data/runs`. Empty results may mean a source is offline, the filters excluded all articles or the selected time window is too narrow. Check the ingestion log before changing keywords.

A score is a review priority, never a finding about a person or an event. Keep generated reports and authentication files private.

## Layered News Intelligence, Filtering, Scoring, Local LLM Analysis, and Analyst Review for Pakistan-Relevant Threat Monitoring

![Python](https://img.shields.io/badge/Python-3.10%2B-blue?style=flat-square&logo=python)
![Desktop](https://img.shields.io/badge/Desktop-PyQt6%20%2F%20PySide6-41cd52?style=flat-square)
![OSINT](https://img.shields.io/badge/OSINT-News%20Monitoring-2f80ed?style=flat-square)
![LLM](https://img.shields.io/badge/LLM-Local%20GGUF-orange?style=flat-square)
![Storage](https://img.shields.io/badge/Storage-JSON%20Runs-6f42c1?style=flat-square)
![Status](https://img.shields.io/badge/Status-Refactored%20Desktop%20App-brightgreen?style=flat-square)

**Pakistan OSINT Threat Assessment Platform** is a desktop-based open-source intelligence tool for collecting news, filtering Pakistan-relevant items, scoring security relevance, optionally running local LLM analysis, generating operational briefs, and exporting analyst-ready results.

The project is organized as a layered pipeline with a PyQt/PySide GUI on top. The GUI is for analyst workflow; the actual business logic lives in modular backend layers so ingestion, filtering, scoring, and local model analysis can also be tested or run separately.

![Dashboard Preview](assets/screenshots/dashboard_preview.png)

---

## Table of Contents

- [Project Purpose](#project-purpose)
- [What This Project Does](#what-this-project-does)
- [Why It Is Useful](#why-it-is-useful)
- [Current Repository Status](#current-repository-status)
- [Major Features](#major-features)
- [Pipeline Layers](#pipeline-layers)
- [High-Level Architecture](#high-level-architecture)
- [Desktop GUI](#desktop-gui)
- [Local LLM Support](#local-llm-support)
- [Repository Structure](#repository-structure)
- [Files Included in Git](#files-included-in-git)
- [Files Intentionally Not Included](#files-intentionally-not-included)
- [Installation](#installation)
- [Running the App](#running-the-app)
- [First-Time Password Setup](#first-time-password-setup)
- [Model Setup](#model-setup)
- [Tor Setup](#tor-setup)
- [Command-Line Layer Usage](#command-line-layer-usage)
- [Data Files](#data-files)
- [Run Output Format](#run-output-format)
- [Source Registry](#source-registry)
- [Keyword Files](#keyword-files)
- [Threat Scoring](#threat-scoring)
- [Operational Briefs](#operational-briefs)
- [Deep Search](#deep-search)
- [Important Cleanup Notes](#important-cleanup-notes)
- [Validation Performed](#validation-performed)
- [Troubleshooting](#troubleshooting)
- [Known Limitations](#known-limitations)
- [Future Improvements](#future-improvements)
- [Responsible Use](#responsible-use)
- [References](#references)

---

## Project Purpose

The purpose of this project is to reduce the amount of manual work required to monitor large numbers of public news sources for Pakistan-relevant threat indicators.

Instead of manually opening dozens or hundreds of websites, the platform can:

1. Load a structured source registry.
2. Discover articles from RSS feeds, HTML listings, feed directories, and sitemaps.
3. Extract article metadata and body text.
4. Translate or normalize multilingual content where helper logic is available.
5. Filter for Pakistan relevance.
6. Filter for threat relevance.
7. Score urgency, evidence strength, and priority.
8. Run optional local LLM analysis with a GGUF model.
9. Produce ranked outputs and operational briefs.
10. Let the analyst review and export the result through a desktop GUI.

The project is not just a web scraper. It is a layered intelligence workflow that keeps each step separate enough to inspect, improve, and test.

---

## What This Project Does

At a practical level, the app supports this workflow:

```text
Open GUI
  -> load sources and keywords
  -> choose collection mode
  -> run Layer 0 ingestion
  -> run Layer 1 relevance filtering
  -> run Layer 2 priority scoring
  -> optionally run Layer 3 local LLM analysis
  -> review shortlisted articles
  -> generate operational brief
  -> run deep search over loaded evidence
  -> export CSV or saved run files
```

The project focuses on open web content and public news feeds. It is designed for research, review, and structured analyst workflows.

---

## Why It Is Useful

OSINT monitoring becomes difficult when the source list grows across countries, languages, outlet types, and article formats. A normal browser workflow does not scale well.

This platform helps by:

- keeping source definitions in JSON instead of hardcoding them
- discovering article URLs automatically
- deduplicating repeated links
- extracting article bodies through several fallback strategies
- separating national relevance from threat relevance
- scoring before local LLM analysis so the model is used on a smaller evidence set
- saving run outputs for audit and later review
- giving non-technical users a GUI
- keeping local LLM inference offline when a GGUF model is available

---

## Current Repository Status

This repository has been cleaned for GitHub publication.

The repo now keeps:

- Python source code
- GUI code
- layer modules
- source and keyword JSON configuration
- README documentation
- screenshot preview
- model-folder instructions
- `.gitignore` rules for local artifacts

The repo does not keep:

- local GGUF model binaries
- generated run outputs
- local password hash file
- Tor runtime cache
- bundled `tor.exe`
- Python cache files

The local machine still has those runtime files, but they are intentionally ignored by Git.

---

## Major Features

- Desktop GUI built with PyQt6, with PySide6 fallback support in the launcher.
- Layered backend architecture.
- Source registry management through JSON.
- Country, region, language, source-type, and reliability metadata helpers.
- Direct-first HTTP collection with optional Tor fallback.
- RSS, sitemap, HTML listing, and feed-directory discovery support.
- Article URL normalization and deduplication.
- Multi-stage content extraction.
- National relevance filtering.
- Threat keyword filtering.
- Priority scoring before LLM analysis.
- Local GGUF model support through `llama-cpp-python`.
- Threat score, threat level, vector, summary, and reasons.
- Final risk index computation.
- Operational brief generation.
- Deep search over loaded article evidence.
- CSV export support.
- Run-based storage under `data/runs/`.
- Startup password protection.
- Model files kept local and ignored from Git.

---

## Pipeline Layers

The pipeline is split into four main layers.

### Layer 0: Ingestion

Implemented mainly in:

```text
src/layer0_ingestion.py
```

Responsibilities:

- create direct and Tor-backed HTTP clients
- discover article links
- parse RSS feeds
- parse HTML listings
- inspect feed directories
- traverse sitemap-like endpoints
- normalize URLs
- deduplicate discovered items
- extract metadata and article text
- enrich article language metadata
- save fetched run data

### Layer 1: Filtering

Implemented mainly in:

```text
src/layer1_filtering.py
```

Responsibilities:

- match Pakistan/national relevance keywords
- match threat relevance keywords
- shortlist articles that pass relevance checks
- preserve explainability by storing keyword evidence
- support command-line filtering use

### Layer 2: Scoring

Implemented mainly in:

```text
src/layer2_scoring.py
```

Responsibilities:

- compute relevance score
- compute evidence score
- compute urgency score
- compute keyword intensity
- create pre-priority score
- select which articles are worth sending to Layer 3

### Layer 3: Local LLM Analysis

Implemented mainly in:

```text
src/layer3_llm.py
```

Responsibilities:

- load a local GGUF model with `llama-cpp-python`
- build prompt budgets for different context sizes
- request structured JSON output
- parse threat score and threat vector
- compute final risk index
- generate operational brief payloads
- render markdown brief content

---

## High-Level Architecture

```text
PyQt/PySide GUI
 |
 | starts pipeline jobs and displays review tables
 v
src/services.py
 |
 | coordinates collection, scoring, LLM analysis, brief generation
 v
Layer 0: Ingestion
 |
 | public news discovery and extraction
 v
Layer 1: Filtering
 |
 | national relevance and threat keyword checks
 v
Layer 2: Scoring
 |
 | evidence, urgency, intensity, pre-priority
 v
Layer 3: Local LLM
 |
 | threat score, vector, summary, reasons
 v
Run Storage
 |
 | JSON articles, logs, operational briefs, exports
 v
Analyst Review
```

---

## Desktop GUI

The GUI is implemented in:

```text
src/gui.py
```

The GUI is intentionally a presentation and workflow layer. The backend logic is not locked inside button handlers. That makes the system easier to maintain and easier to test.

Expected GUI responsibilities:

- start collection runs
- stop long-running jobs
- show progress messages
- review fetched articles
- review shortlisted articles
- inspect article details
- edit source and keyword data
- launch LLM analysis
- generate operational brief output
- run deep search queries
- export CSV output

The app entry point is:

```text
main.py
```

`main.py` also tries to initialize `llama_cpp` before importing Qt. This is intentional on Windows because native DLL load order can matter when using GUI frameworks and local LLM runtimes together.

---

## Local LLM Support

Layer 3 uses local GGUF models through:

```text
llama-cpp-python
```

The local development machine used this model filename:

```text
data/models/qwen2.5-7b-instruct-q4_k_m.gguf
```

The model is not committed because it is several gigabytes. One compatible source for the same model family is:

```text
https://huggingface.co/bartowski/Qwen2.5-7B-Instruct-GGUF
```

The model folder contains a small note:

```text
data/models/README.md
```

After cloning the repo, place the GGUF model file inside:

```text
data/models/
```

Then select it in the GUI or pass it to the Layer 3 command.

---

## Repository Structure

```text
Pakistan-OSINT-Platform/
|-- main.py
|-- README.md
|-- requirements.txt
|-- .gitignore
|
|-- assets/
|   `-- screenshots/
|       `-- dashboard_preview.png
|
|-- data/
|   |-- sources.json
|   |-- keywords.json
|   |-- keywords_national.json
|   |-- keywords_threat.json
|   `-- models/
|       |-- .gitkeep
|       `-- README.md
|
`-- src/
    |-- __init__.py
    |-- auth.py
    |-- core.py
    |-- gui.py
    |-- layer0_ingestion.py
    |-- layer1_filtering.py
    |-- layer2_scoring.py
    |-- layer3_llm.py
    |-- models.py
    |-- rendering.py
    `-- services.py
```

---

## Files Included in Git

These files are safe and useful to publish:

- `main.py`
- `requirements.txt`
- `.gitignore`
- `README.md`
- `assets/screenshots/dashboard_preview.png`
- `src/*.py`
- `data/sources.json`
- `data/keywords.json`
- `data/keywords_national.json`
- `data/keywords_threat.json`
- `data/models/.gitkeep`
- `data/models/README.md`

---

## Files Intentionally Not Included

These files are runtime artifacts and should stay local:

```text
data/app_auth.json
data/runs/
data/backup/
data/news/
data/tor.exe
data/tor/
data/models/*.gguf
tor_data/
__pycache__/
```

Reasons:

- `data/app_auth.json` contains the local startup password hash and salt.
- `data/runs/` contains generated article outputs.
- `data/backup/` contains local backup snapshots.
- `data/models/*.gguf` contains multi-gigabyte model binaries.
- `data/tor.exe` should be installed or supplied locally, not stored in Git.
- `tor_data/` is runtime state.

---

## Installation

Use Python 3.10 or newer.

### 1. Clone the Repository

```bat
git clone https://github.com/danyalwg/Pakistan-OSINT-Platform.git
cd Pakistan-OSINT-Platform
```

### 2. Check the interpreter

Run `python --version` and `python -m pip --version` in the same terminal. The commands below use the global Python installation.

### 3. Install Dependencies

```bat
python -m pip install -r requirements.txt
```

### 4. Optional: Install Local LLM Runtime

`llama-cpp-python` is listed in `requirements.txt`, but local model performance depends heavily on your machine, compiler/runtime availability, and GPU support.

If installation fails on Windows, install the required Visual C++ build tools or use a prebuilt wheel that matches your hardware.

---

## Running the App

From the repository root:

```bat
python main.py
```

Optional base directory override:

```bat
python main.py --base-dir "%CD%"
```

The app creates runtime folders automatically:

```text
data/
data/news/
data/runs/
data/models/
```

---

## First-Time Password Setup

On first launch, the app asks you to create a startup password.

The password configuration is saved locally as:

```text
data/app_auth.json
```

That file is ignored by Git. It should not be uploaded because it contains the local password salt and hash.

If you delete `data/app_auth.json`, the app will ask you to create a new startup password the next time it opens.

---

## Model Setup

To use Layer 3 local LLM analysis:

1. Download a compatible GGUF instruction model.
2. Place it in `data/models/`.
3. Select it in the GUI or pass it on the command line.

Example local path:

```text
data/models/qwen2.5-7b-instruct-q4_k_m.gguf
```

Compatible model source:

```text
https://huggingface.co/bartowski/Qwen2.5-7B-Instruct-GGUF
```

Model binaries are ignored by Git. This is expected.

---

## Tor Setup

The ingestion layer supports direct-first requests and optional Tor fallback.

The code looks for Tor in common local paths such as:

```text
data/tor/tor.exe
data/tor.exe
tor.exe
```

It can also use:

```text
TOR_EXE
```

as an environment variable.

`data/tor.exe` is ignored from Git. If Tor support is required on a new machine, install or provide Tor locally instead of committing the executable.

---

## Command-Line Layer Usage

The GUI is the normal workflow, but several layers can be run directly.

### Layer 0 Only

```bat
python -m src.layer0_ingestion --base-dir . --limit 5 --extract-full-text
```

### Layer 1 Only

```bat
python -m src.layer1_filtering --base-dir . --input articles.json --output filtered.json
```

### Layer 2 Only

```bat
python -m src.layer2_scoring --input filtered.json --output scored.json
```

### Layer 3 Only

```bat
python -m src.layer3_llm --model-path data/models/qwen2.5-7b-instruct-q4_k_m.gguf --input scored.json --output analyzed.json
```

Exact command arguments may evolve with the GUI workflow, but the layer modules are intentionally structured so they can be tested outside the GUI.

---

## Data Files

### sources.json

Main source registry.

Typical fields include:

- country
- region
- source name
- endpoints
- endpoint type
- source language
- reliability tier
- tags
- enabled state

### keywords.json

Legacy/general keyword file retained for compatibility.

### keywords_national.json

National relevance keyword file. It helps identify whether an article has Pakistan relevance.

### keywords_threat.json

Threat keyword file. It helps identify whether an article contains security, geopolitical, strategic, economic, internal, military, terrorism, cyber, or diplomatic indicators.

---

## Run Output Format

Generated run output is stored under:

```text
data/runs/run_YYYY-MM-DD_HH-MM-SS/
```

Typical contents:

```text
data/runs/run_YYYY-MM-DD_HH-MM-SS/
|-- fetched/
|   `-- COUNTRY/
|       `-- source_name.json
|
|-- shortlisted/
|   `-- COUNTRY/
|       `-- source_name.json
|
`-- briefing/
    |-- operational_brief.html
    |-- operational_brief.md
    `-- operational_brief.json
```

Run output is ignored by Git because it is generated data, not source code.

---

## Source Registry

The source registry is designed so new sources can be added without changing Python code.

Supported endpoint styles include:

- RSS feeds
- feed directories
- HTML listing pages
- sitemap-like endpoints

This allows the project to handle a mix of structured and semi-structured news websites.

The registry also supports metadata useful for scoring and review:

- country
- region
- source type
- primary language
- reliability tier
- source tags
- priority

---

## Keyword Files

The project separates keyword concerns:

```text
national relevance != threat relevance
```

This matters because not every article mentioning Pakistan is a threat item, and not every article containing threat language is relevant to Pakistan.

The two-layer keyword design helps keep filtering explainable:

1. Layer 1 national relevance checks whether the article concerns Pakistan.
2. Layer 1 threat checks whether the article has risk or security indicators.
3. Layer 2 scoring gives a priority signal for analyst review.

---

## Threat Scoring

The scoring system combines several signals:

- relevance
- evidence strength
- urgency
- keyword intensity
- source and article metadata

The goal is not to make a final intelligence judgment automatically. The goal is to prioritize review so an analyst can focus on the most relevant material first.

Layer 3 can then add local LLM reasoning on the selected evidence set.

---

## Operational Briefs

The app can generate operational brief content from analyzed articles.

Brief output can include:

- executive summary
- top threat items
- high-risk sources or regions
- threat vectors
- evidence references
- recommended analyst focus areas

Brief rendering support lives in:

```text
src/rendering.py
```

Brief orchestration lives in:

```text
src/services.py
```

---

## Deep Search

Deep search lets the analyst ask a focused question over loaded evidence.

The service layer:

1. Ranks relevant articles for the query.
2. Builds a bounded evidence set.
3. Sends only selected evidence to the local LLM.
4. Requests a concise answer with references.
5. Returns markdown plus reference metadata.

This avoids asking the model to reason over an unbounded or hidden corpus.

---

## Important Cleanup Notes

This repository previously had generated run outputs and `data/tor.exe` tracked in Git. The current cleanup removes those from Git tracking going forward.

The cleanup does **not** delete your local files.

Local files that remain on your PC but are ignored:

```text
data/models/qwen2.5-7b-instruct-q4_k_m.gguf
data/runs/
data/backup/
data/app_auth.json
data/tor.exe
tor_data/
```

Use the root containing `src/layer0_ingestion.py` and `src/layer3_llm.py` for the complete application.

## Validation Performed

Python syntax validation:

```bat
python -m compileall -q main.py src
```

Git hygiene validation:

- local password file is ignored
- local GGUF model is ignored
- run outputs are ignored
- Tor runtime state is ignored
- `data/tor.exe` is removed from Git tracking
- source modules are included
- model folder includes README guidance

---

## Troubleshooting

### `llama_cpp` import fails

The GUI can still open if the import failure is handled, but Layer 3 will not work until `llama-cpp-python` is installed correctly.

Try:

```bat
python -m pip install --upgrade llama-cpp-python
```

If that fails, use a wheel or build setup compatible with your system.

### Local model not found

Confirm that the GGUF model exists:

```text
data/models/qwen2.5-7b-instruct-q4_k_m.gguf
```

The file is not included in Git.

### App asks for password

This is expected. On first run, create a startup password.

The local password config is:

```text
data/app_auth.json
```

Delete that file only if you want to reset the app password.

### Tor does not start

Confirm that Tor exists locally and is reachable through one of the expected paths or through `TOR_EXE`.

If Tor is not available, direct HTTP collection can still work for sources that are accessible normally.

### No articles are fetched

Check:

- sources are enabled
- endpoint URLs are current
- network is working
- source sites have not changed their feed/listing format
- Tor is working if direct access is blocked
- per-source limit is not set too low

### LLM output is malformed

Local models can occasionally return invalid JSON. The code includes JSON extraction helpers, but bad output can still happen.

Try:

- smaller article batch
- lower temperature
- larger context window
- different quantization
- better instruction model

---

## Known Limitations

- This is a local desktop app, not a multi-user server.
- Source websites can change formats and break extraction.
- Some sites block scraping or require JavaScript-heavy rendering.
- Local LLM analysis depends on model quality and machine resources.
- A 7B GGUF model can be slow on CPU-only machines.
- Generated run outputs can become large.
- The GUI screenshot in this README is a clean preview graphic, not a live capture.
- There is no automated CI workflow yet.
- The project does not include a packaged installer.
- The current source registry may need periodic maintenance.

---

## Future Improvements

- Add automated unit tests for each pipeline layer.
- Add a source health-check tool.
- Add a built-in source validation screen.
- Add configurable scoring weights in the GUI.
- Add a safer model picker with file validation.
- Add run comparison mode.
- Add richer charts for risk over time.
- Add export templates for brief formats.
- Add SQLite storage for larger deployments.
- Add a queue-based worker model for long ingestion jobs.
- Add browser-rendered extraction fallback for JavaScript-heavy sites.
- Add a packaged Windows installer.
- Add GitHub Actions for syntax and import checks.
- Add sample non-sensitive run data for demo purposes.
- Add a public demo mode that does not require a local GGUF model.

---

## Responsible Use

This project is intended for lawful analysis of public information sources. Use it responsibly:

- follow applicable laws and website terms
- avoid collecting private or restricted data
- respect rate limits
- review automated outputs before relying on them
- treat LLM results as analyst assistance, not final truth
- keep local credentials, password files, and generated intelligence outputs private when needed

---

## References

- Qwen2.5-7B Instruct GGUF model source: https://huggingface.co/bartowski/Qwen2.5-7B-Instruct-GGUF
- llama-cpp-python: https://github.com/abetlen/llama-cpp-python
- Tor Project: https://www.torproject.org/

---

## Restore Checklist

To restore this project on a new PC:

```bat
git clone https://github.com/danyalwg/Pakistan-OSINT-Platform.git
cd Pakistan-OSINT-Platform
python -m pip install --upgrade pip setuptools wheel
python -m pip install -r requirements.txt
```

Then:

1. Download a compatible GGUF model.
2. Put it in `data/models/`.
3. Provide Tor locally if Tor fallback is needed.
4. Run `python main.py`.
5. Create the startup password on first launch.
6. Start a new collection run from the GUI.

## Reuse

[Source-available terms](LICENSE.md) permit reuse with attribution and restrict AI training on the original material. Third-party terms remain in effect.
