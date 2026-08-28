"""
Utility functions for file management, JSON parsing, configuration, and data handling.
"""

import json
import os
import re
from pathlib import Path
from typing import List, Dict, Any, Optional
import pandas as pd
from dotenv import load_dotenv

from src.models import Case, SystemConfig, SeverityLevel


def get_project_root() -> Path:
    """Returns the absolute path to the project root."""
    return Path(__file__).resolve().parent.parent


def get_data_dir() -> Path:
    """Returns path to data directory."""
    data_dir = get_project_root() / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    return data_dir


def get_prompts_dir() -> Path:
    """Returns path to prompts directory."""
    prompts_dir = get_project_root() / "prompts"
    prompts_dir.mkdir(parents=True, exist_ok=True)
    return prompts_dir


def load_env_variables() -> None:
    """Loads environment variables from .env if present."""
    env_path = get_project_root() / ".env"
    if env_path.exists():
        load_dotenv(dotenv_path=env_path, override=True)
    else:
        load_dotenv()


def load_system_config() -> SystemConfig:
    """Loads system configuration from data/system_config.json."""
    config_path = get_data_dir() / "system_config.json"
    if not config_path.exists():
        default_config = SystemConfig()
        save_system_config(default_config)
        return default_config
    try:
        with open(config_path, "r", encoding="utf-8") as f:
            data = json.load(f)
            return SystemConfig(**data)
    except Exception:
        return SystemConfig()


def save_system_config(config: SystemConfig) -> None:
    """Saves system configuration to data/system_config.json."""
    config_path = get_data_dir() / "system_config.json"
    with open(config_path, "w", encoding="utf-8") as f:
        json.dump(config.model_dump(), f, indent=2)


def load_cases(csv_path: Optional[Path] = None) -> List[Case]:
    """Loads troubleshooting cases from cases.csv."""
    import csv

    if csv_path is None:
        csv_path = get_data_dir() / "cases.csv"

    if not csv_path.exists():
        raise FileNotFoundError(f"Cases dataset not found at {csv_path}")

    cases: List[Case] = []
    with open(csv_path, "r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        required_cols = ["case_id", "symptom", "topology_note", "concept_tag", "severity", "show_outputs", "expected_fault"]
        
        if reader.fieldnames is None:
            raise ValueError("CSV is empty")
            
        for col in required_cols:
            if col not in reader.fieldnames:
                raise ValueError(f"Missing required column '{col}' in cases.csv")

        for row in reader:
            if not row.get("case_id"):
                continue
            try:
                sev_str = str(row.get("severity", "HIGH")).strip().upper()
                sev = SeverityLevel(sev_str) if sev_str in SeverityLevel.__members__ else SeverityLevel.HIGH
            except Exception:
                sev = SeverityLevel.HIGH

            cases.append(Case(
                case_id=str(row.get("case_id", "")).strip(),
                symptom=str(row.get("symptom", "")).strip(),
                topology_note=str(row.get("topology_note", "")).strip(),
                concept_tag=str(row.get("concept_tag", "")).strip(),
                severity=sev,
                show_outputs=str(row.get("show_outputs", "")),
                expected_fault=str(row.get("expected_fault", "")).strip()
            ))
    return cases


def load_prompt_template(filename: str = "diagnose_prompt.md") -> str:
    """Reads prompt template from prompts directory."""
    prompt_file = get_prompts_dir() / filename
    if not prompt_file.exists():
        raise FileNotFoundError(f"Prompt template {filename} not found in {get_prompts_dir()}")
    with open(prompt_file, "r", encoding="utf-8") as f:
        return f.read()


def extract_json_from_text(text: str) -> Optional[Dict[str, Any]]:
    """
    Robustly extracts a JSON object from text that may contain markdown fences or surrounding chatter.
    """
    if not text or not isinstance(text, str):
        return None

    cleaned = text.strip()

    # Try direct parse first
    try:
        return json.loads(cleaned)
    except json.JSONDecodeError:
        pass

    # Look for ```json ... ``` code fence
    fence_match = re.search(r"```(?:json)?\s*([\s\S]*?)\s*```", cleaned, re.IGNORECASE)
    if fence_match:
        try:
            return json.loads(fence_match.group(1).strip())
        except json.JSONDecodeError:
            pass

    # Look for leftmost '{' to rightmost '}'
    first_brace = cleaned.find("{")
    last_brace = cleaned.rfind("}")
    if first_brace != -1 and last_brace != -1 and last_brace > first_brace:
        json_candidate = cleaned[first_brace:last_brace + 1]
        try:
            return json.loads(json_candidate)
        except json.JSONDecodeError:
            pass

    return None
