# 🛡️ IronGate AI — Multi-Agent Code Security & Merge Gate

[![Live Status](https://img.shields.io/website?url=https%3A%2F%2Firon-gate-ai.onrender.com&up_message=LIVE%20ON%20RENDER&down_message=WAKING%20UP&style=for-the-badge&color=2ea44f)](https://iron-gate-ai.onrender.com)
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

```mermaid
flowchart LR
    A[Unified Diff / GitHub PR URL] --> B[Diff Hunk AST Line Parser]
    B --> C1[Security & Auth Agent]
    B --> C2[Performance & Big-O Agent]
    B --> C3[Bug & Concurrency Agent]
    C1 & C2 & C3 --> D[Line Verifier & Risk Scorer]
    D --> E{Risk Gate}
    E -->|Score >= Threshold| F[Block Merge + Remediation Patch]
    E -->|Passed| G[Approve + SARIF Export]
🚀 Local Installation & Setup
1. Clone the repository
git clone [https://github.com/shreyasahani26/iron-gate-AI.git](https://github.com/shreyasahani26/iron-gate-AI.git)
cd iron-gate-AI
2.Install dependencies pip install -r requirements.txt
3.Set your Groq API key =“KEY"
4. Launch the Command Center streamlit run app.py
