# 🛡️ IronGate AI — Multi-Agent Code Security & Merge Gate

[![Live Demo](https://img.shields.io/badge/Live%20Demo-iron--gate--ai.onrender.com-2ea44f?style=for-the-badge)](https://iron-gate-ai.onrender.com)
[![Python](https://img.shields.io/badge/Python-3.11+-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![LangGraph](https://img.shields.io/badge/Orchestration-LangGraph-1C3C3C?style=for-the-badge)](https://github.com/langchain-ai/langgraph)
[![Groq LPU](https://img.shields.io/badge/Inference-Groq%20LPU-F55036?style=for-the-badge)](https://groq.com/)

**Live Application:** [https://iron-gate-ai.onrender.com](https://iron-gate-ai.onrender.com)

IronGate AI is an autonomous, parallel multi-agent code security and pull-request auditing command center. It analyzes unified Git diffs or live public GitHub Pull Requests across multiple programming languages, verifies reported line numbers against parsed diff hunks to eliminate hallucinations, computes a weighted risk score, and enforces configurable merge gates.

---

### ✨ Key Features

* **Parallel Multi-Agent DAG (`LangGraph`):** Fans out three specialist agents concurrently—**Security & Auth**, **Performance & Big-O**, and **Bug & Concurrency**—using state-reducer aggregation and automatic model fallback (`llama-3.1-8b-instant`, `gpt-oss-120b`, `llama-4-scout`).
* **AST / Diff-Hunk Line Verification:** Validates every finding against added/modified lines in the unified diff before surfacing alerts or blocking merges.
* **Interactive Command Center & Patch Inspector:** Real-time Risk Score ring, severity breakdown cards, per-agent execution latency telemetry, SARIF report export, and copy-ready code remediation patches.
* **Persistent User Accounts & Guest Mode:** SQLite-backed authentication (`PBKDF2-HMAC-SHA256` password hashing) alongside instant 1-click guest access.
* **Polyglot Vulnerability Benchmark (`IronGate-VulnBench`):** Built-in multi-language test cases covering SQL injection, SSRF, buffer overflows, memory leaks, and race conditions across Python, JavaScript, and C++.

---

### 🏗️ System Architecture

```text
Unified Git Diff / Public GitHub PR URL
                  │
                  ▼
      [ Diff Hunk Line Parser ]
         ├──► [ Security & Auth Agent ] ──────┐
         ├──► [ Performance & Big-O Agent ] ──┼──► [ Line Verifier & Merge Gate ] ──► Dashboard UI / SARIF
         └──► [ Bug & Concurrency Agent ] ────┘
