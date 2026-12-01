"""Appendix A - NVIDIA NIM Smart LLM / SLM Reasoning Engine

Powers the Threat Intelligence Chatbot using NVIDIA NIM API with state-of-the-art
reasoning models (e.g. nvidia/nemotron-3.5-lightning-30b-a3b, minimaxai/minimax-m3.1-flash).
Features:
  - RAG-grounded prompt formulation injecting live MongoDB Threat Intelligence records
  - Extraction of final response content and deep chain-of-thought reasoning
  - Offline fallback to local grounded synthesis if API is unavailable
"""

import os
import sys
import json
import requests
from typing import List, Dict, Any, Optional, Tuple
from dotenv import load_dotenv

# Ensure environment is loaded from project dir or repo root
load_dotenv()
_proj_dir = os.path.dirname(os.path.abspath(__file__))
_root_dir = os.path.dirname(_proj_dir)
for _base in (_proj_dir, _root_dir):
    _p = os.path.join(_base, ".env")
    if os.path.exists(_p):
        load_dotenv(_p, override=False)

DEFAULT_API_KEY = os.getenv("NVIDIA_API_KEY", "")
DEFAULT_MODEL = os.getenv("NVIDIA_MODEL", "nvidia/nemotron-3.5-lightning-30b-a3b")
BASE_URL = os.getenv("NVIDIA_BASE_URL", "https://integrate.api.nvidia.com/v1")

SUPPORTED_MODELS = [
    "nvidia/nemotron-3.5-lightning-30b-a3b",
    "minimaxai/minimax-m3.1-flash",
    "mistralai/mistral-large-4-1t-a52b",
    "google/gemma-4-31b-it",
    "z-ai/glm-5.3-flash"
]


def build_threat_rag_prompt(
    user_query: str,
    retrieved_threats: List[Dict[str, Any]],
    platform_scope: Optional[str] = None
) -> Tuple[str, str]:
    """Construct a rigorous SOC intelligence prompt grounded in MongoDB threat records."""
    system_prompt = (
        "You are an elite Security Operations Center (SOC) Threat Intelligence AI. "
        "Your task is to analyze cyber threats across platforms (Windows, Linux, macOS, Android, iOS) "
        "and provide decisive mitigation guidance based on verified threat intelligence.\n\n"
        "Guidelines:\n"
        "1. Prioritize threats by lifecycle status (Anticipated, Active, Evolving, Resolved) and CVSS score.\n"
        "2. Provide exact CVE identifiers, affected services, and MITRE ATT&CK tactics.\n"
        "3. Provide step-by-step remediation procedures and exact CLI/PowerShell mitigation scripts.\n"
        "4. If a threat is unpatched/anticipated, explain defensive workarounds.\n"
        "5. Be concise, authoritative, and direct for enterprise security teams."
    )

    context_lines = []
    for idx, t in enumerate(retrieved_threats, 1):
        context_lines.append(
            f"--- THREAT RECORD #{idx} ---\n"
            f"Threat ID: {t.get('threat_id')}\n"
            f"CVE: {t.get('cve_id', 'N/A')}\n"
            f"Title: {t.get('title')}\n"
            f"Platform: {t.get('platform')}\n"
            f"Status: {t.get('status')} (Lifecycle: Anticipated/Active/Evolving/Resolved)\n"
            f"Severity: {t.get('severity')} | CVSS: {t.get('cvss_score')}\n"
            f"Threat Actor: {t.get('threat_actor', 'Unknown')}\n"
            f"Attack Vector: {t.get('attack_vector')}\n"
            f"MITRE Tactics: {', '.join(t.get('mitre_tactics', []))}\n"
            f"Affected Packages/Services: {', '.join(t.get('vulnerable_packages', []))}\n"
            f"Remediation Procedure: {t.get('remediation_procedure')}\n"
            f"Mitigation Script: {t.get('mitigation_script', 'N/A')}\n"
        )
    
    rag_context = "\n".join(context_lines) if context_lines else "No specific threat matches found in database."

    user_prompt = (
        f"Analyst Question: {user_query}\n"
        f"Target Platform Filter: {platform_scope or 'All Platforms'}\n\n"
        f"VERIFIED THREAT INTELLIGENCE CONTEXT (from MongoDB):\n"
        f"{rag_context}\n\n"
        f"Instructions: Use the verified context above to answer the analyst's question thoroughly and accurately. "
        f"Highlight specific mitigations, CVSS ratings, and lifecycle statuses."
    )

    return system_prompt, user_prompt


def call_nvidia_llm(
    user_query: str,
    retrieved_threats: List[Dict[str, Any]],
    platform_scope: Optional[str] = "All",
    model: Optional[str] = None,
    api_key: Optional[str] = None,
    timeout_seconds: int = 35
) -> Dict[str, Any]:
    """Execute LLM inference via NVIDIA NIM endpoint with robust fallback."""
    chosen_model = model or DEFAULT_MODEL
    key = api_key or DEFAULT_API_KEY
    if not key:
        return fallback_synthesis(
            user_query,
            retrieved_threats,
            error="NVIDIA_API_KEY not configured in environment/.env"
        )
    url = f"{BASE_URL}/chat/completions"

    system_prompt, user_prompt = build_threat_rag_prompt(user_query, retrieved_threats, platform_scope)

    payload = {
        "model": chosen_model,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt}
        ],
        "max_tokens": 3500,
        "temperature": 0.2
    }

    headers = {
        "Authorization": f"Bearer {key}",
        "Content-Type": "application/json"
    }

    try:
        response = requests.post(url, headers=headers, json=payload, timeout=timeout_seconds)
        if response.status_code == 200:
            res_data = response.json()
            choice = res_data["choices"][0]["message"]
            content = choice.get("content")
            reasoning = choice.get("reasoning_content")

            # In thinking models, if content is None due to token split, extract from reasoning
            if not content and reasoning:
                # Extract clean draft if available
                if "Draft:" in reasoning:
                    content = reasoning.split("Draft:", 1)[1].strip()
                elif "Response:" in reasoning:
                    content = reasoning.split("Response:", 1)[1].strip()
                else:
                    content = reasoning

            return {
                "success": True,
                "content": content,
                "reasoning": reasoning,
                "model": chosen_model,
                "source": f"NVIDIA NIM ({chosen_model})"
            }
        else:
            err_msg = f"NVIDIA API Error ({response.status_code}): {response.text[:200]}"
            return fallback_synthesis(user_query, retrieved_threats, error=err_msg)
    except Exception as e:
        return fallback_synthesis(user_query, retrieved_threats, error=str(e))


def fallback_synthesis(
    user_query: str,
    retrieved_threats: List[Dict[str, Any]],
    error: Optional[str] = None
) -> Dict[str, Any]:
    """Local deterministic fallback if API is unreachable."""
    if not retrieved_threats:
        content = (
            "I could not locate an exact threat matching your query in the current catalog. "
            "Try specifying a platform (Windows, Linux, macOS) or lifecycle state (Anticipated, Active, Evolving, Resolved)."
        )
    else:
        top = retrieved_threats[0]
        content = (
            f"### 🛡️ Threat Intelligence Briefing: {top['title']}\n\n"
            f"- **Threat ID:** `{top['threat_id']}` | **CVE:** `{top.get('cve_id', 'N/A')}`\n"
            f"- **Platform:** `{top['platform']}` | **Lifecycle Status:** **{top['status']}**\n"
            f"- **Severity:** `{top['severity']}` | **CVSS Score:** `{top['cvss_score']}`\n"
            f"- **Threat Actor:** `{top.get('threat_actor', 'Unknown')}`\n\n"
            f"**Attack Vector:**\n{top.get('attack_vector')}\n\n"
            f"**Mitigation Procedure:**\n{top.get('remediation_procedure')}\n\n"
            f"**Mitigation Script ({top.get('script_platform', top['platform'])}):**\n"
            f"```bash\n{top.get('mitigation_script', '# No script')}\n```"
        )

    return {
        "success": False,
        "content": content,
        "reasoning": f"Local Fallback Activated. Reason: {error or 'Offline mode'}",
        "model": "Local RAG Fallback",
        "source": "Local Grounded Engine"
    }
