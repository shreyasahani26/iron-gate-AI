import os
import re
import json
import time
import operator
from typing import TypedDict, List, Dict, Any, Annotated
from groq import Groq
from langgraph.graph import StateGraph, END

AVAILABLE_MODELS = [
    "llama-3.1-8b-instant",
    "openai/gpt-oss-120b",
    "meta-llama/llama-4-scout-17b-16e-instruct",
]


class ReviewState(TypedDict):
    diff_text: str
    model_name: str
    active_model_used: str
    strict_line_gate: bool
    valid_lines: Dict[str, List[int]]
    security_findings: List[Dict[str, Any]]
    performance_findings: List[Dict[str, Any]]
    bug_findings: List[Dict[str, Any]]
    agent_timings: Annotated[Dict[str, float], operator.or_]
    final_comments: List[Dict[str, Any]]
    latency_sec: float


def parse_valid_diff_lines(diff_text: str) -> Dict[str, List[int]]:
    valid_map: Dict[str, List[int]] = {}
    current_file = "snippet.py"
    current_line = 0

    for raw_line in diff_text.splitlines():
        if raw_line.startswith("+++ b/"):
            current_file = raw_line[6:].strip()
            valid_map.setdefault(current_file, [])
        elif raw_line.startswith("@@ "):
            match = re.search(r"\+(\d+)", raw_line)
            if match:
                current_line = int(match.group(1))
        elif raw_line.startswith("+") and not raw_line.startswith("+++"):
            valid_map.setdefault(current_file, []).append(current_line)
            current_line += 1
        elif not raw_line.startswith("-"):
            current_line += 1

    if not any(valid_map.values()):
        lines = diff_text.splitlines()
        valid_map["code_snippet"] = list(range(1, len(lines) + 1))

    return valid_map


def _extract_json_payload(raw_text: str) -> Dict[str, Any]:
    cleaned = raw_text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    try:
        return json.loads(cleaned)
    except json.JSONDecodeError:
        match = re.search(r"\{.*\}", cleaned, re.DOTALL)
        if match:
            return json.loads(match.group(0))
        return {"issues": []}


def _run_specialist_agent(
    role_prompt: str, category: str, diff_text: str, preferred_model: str
) -> tuple[List[Dict[str, Any]], str, float]:
    t0 = time.perf_counter()
    api_key = os.environ.get("GROQ_API_KEY", "").strip()
    if not api_key:
        raise ValueError("GROQ_API_KEY is missing. Add it in the sidebar or Render environment variables.")

    client = Groq(api_key=api_key)
    system_msg = (
        f"You are a principal {category} Code Reviewer. Analyze the code/diff strictly for {role_prompt}. "
        "Respond ONLY with valid JSON containing a single key 'issues', which is a list of objects with keys: "
        "'file' (string), 'line' (integer), 'severity' ('CRITICAL'|'HIGH'|'MEDIUM'|'LOW'), "
        "'vuln_type' (one word like 'Injection', 'Complexity', 'Concurrency', 'Secrets', 'Style'), "
        "'title' (short title), 'subtitle' (1-line technical explanation), 'suggestion' (actionable fix), "
        "and 'patched_code' (1-3 lines of fixed code). If no issues exist, return {\"issues\": []}."
    )

    models_to_try = [preferred_model] + [m for m in AVAILABLE_MODELS if m != preferred_model]
    last_error = None

    for candidate_model in models_to_try:
        try:
            chat_completion = client.chat.completions.create(
                messages=[
                    {"role": "system", "content": system_msg},
                    {"role": "user", "content": f"Review this code/diff:\n\n{diff_text}"},
                ],
                model=candidate_model,
                temperature=0.1,
                response_format={"type": "json_object"},
            )
            raw_json = chat_completion.choices[0].message.content or '{"issues": []}'
            parsed = _extract_json_payload(raw_json)
            issues = parsed.get("issues", [])
            for item in issues:
                item["category"] = category
            elapsed = round(time.perf_counter() - t0, 1)
            return issues, candidate_model, max(0.1, elapsed)
        except Exception as exc:
            last_error = exc
            if "model_not_found" in str(exc) or "decommissioned" in str(exc) or "404" in str(exc):
                continue
            raise exc

    raise RuntimeError(f"All Groq models failed. Last error: {last_error}")


def node_parse(state: ReviewState) -> Dict[str, Any]:
    return {"valid_lines": parse_valid_diff_lines(state["diff_text"])}


def node_security(state: ReviewState) -> Dict[str, Any]:
    findings, used_model, sec_time = _run_specialist_agent(
        "SQL injection, hardcoded secrets, XSS, insecure deserialization, and auth bypass flaws",
        "Security and Auth",
        state["diff_text"],
        state["model_name"],
    )
    return {
        "security_findings": findings,
        "active_model_used": used_model,
        "agent_timings": {"Security and Auth": sec_time},
    }


def node_performance(state: ReviewState) -> Dict[str, Any]:
    findings, _, perf_time = _run_specialist_agent(
        "O(n^2) nested loops, N+1 database queries, unbounded SELECT *, and memory leaks",
        "Performance and Big-O",
        state["diff_text"],
        state["model_name"],
    )
    return {
        "performance_findings": findings,
        "agent_timings": {"Performance and Big-O": perf_time},
    }


def node_bugs(state: ReviewState) -> Dict[str, Any]:
    findings, _, bug_time = _run_specialist_agent(
        "null/None dereferences, shared cursors, race conditions, and unhandled exceptions",
        "Bug and Concurrency",
        state["diff_text"],
        state["model_name"],
    )
    return {
        "bug_findings": findings,
        "agent_timings": {"Bug and Concurrency": bug_time},
    }


def node_validate_and_merge(state: ReviewState) -> Dict[str, Any]:
    t0 = time.perf_counter()
    all_raw = (
        state.get("security_findings", [])
        + state.get("performance_findings", [])
        + state.get("bug_findings", [])
    )
    valid_map = state.get("valid_lines", {})
    all_valid_nums = {num for nums in valid_map.values() for num in nums}
    strict_mode = state.get("strict_line_gate", False)

    sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    verified = []
    seen = set()

    for issue in all_raw:
        try:
            line_num = int(issue.get("line", 0))
        except (ValueError, TypeError):
            line_num = 0

        dedup_key = (issue.get("category"), line_num, issue.get("title"))
        if dedup_key in seen:
            continue
        seen.add(dedup_key)

        is_verified = line_num in all_valid_nums
        if strict_mode and not is_verified:
            continue

        sev = str(issue.get("severity", "MEDIUM")).upper()
        if sev not in sev_rank:
            sev = "MEDIUM"

        issue["severity"] = sev
        issue["line"] = line_num
        issue["line_verified"] = is_verified
        verified.append(issue)

    verified.sort(key=lambda x: sev_rank.get(x["severity"], 9))
    val_time = max(0.1, round(time.perf_counter() - t0, 1))
    return {
        "final_comments": verified,
        "agent_timings": {"Line verifier": val_time},
    }


def build_review_graph():
    workflow = StateGraph(ReviewState)
    workflow.add_node("parse", node_parse)
    workflow.add_node("security", node_security)
    workflow.add_node("performance", node_performance)
    workflow.add_node("bugs", node_bugs)
    workflow.add_node("validate", node_validate_and_merge)

    workflow.set_entry_point("parse")
    workflow.add_edge("parse", "security")
    workflow.add_edge("parse", "performance")
    workflow.add_edge("parse", "bugs")
    workflow.add_edge("security", "validate")
    workflow.add_edge("performance", "validate")
    workflow.add_edge("bugs", "validate")
    workflow.add_edge("validate", END)

    return workflow.compile()


review_app = build_review_graph()


def run_code_review(
    diff_text: str,
    model_name: str = "llama-3.1-8b-instant",
    strict_line_gate: bool = False,
) -> Dict[str, Any]:
    start = time.perf_counter()
    result = review_app.invoke(
        {
            "diff_text": diff_text,
            "model_name": model_name,
            "active_model_used": model_name,
            "strict_line_gate": strict_line_gate,
            "valid_lines": {},
            "security_findings": [],
            "performance_findings": [],
            "bug_findings": [],
            "agent_timings": {},
            "final_comments": [],
            "latency_sec": 0.0,
        }
    )
    elapsed = round(time.perf_counter() - start, 1)
    result["latency_sec"] = elapsed
    return result