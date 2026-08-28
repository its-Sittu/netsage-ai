"""
Configurable LLM Client for NetSage AI.
Communicates with OpenAI-compatible APIs (OpenAI, Gemini OpenAI-endpoint, Ollama, Groq, etc.)
Handles connection errors, timeouts, rate limits, and provides offline fallback indicators.
"""

import os
import httpx
from typing import Optional, Dict, Any, Tuple
from src.utils import load_env_variables, load_system_config


class LLMClientError(Exception):
    """Base exception for LLM client failures."""
    pass


class LLMClient:
    """
    Client for interacting with LLM diagnostic endpoints.
    """

    def __init__(self, api_key: Optional[str] = None, model: Optional[str] = None, base_url: Optional[str] = None):
        load_env_variables()
        self.config = load_system_config()

        self.api_key = api_key or os.getenv("LLM_API_KEY", "").strip()
        self.model = model or os.getenv("LLM_MODEL", self.config.default_model).strip()
        self.base_url = base_url or os.getenv("LLM_BASE_URL", "https://api.openai.com/v1").strip().rstrip("/")
        self.timeout = float(self.config.api_timeout_seconds)

    @property
    def is_configured(self) -> bool:
        """Returns True if an API key is available and LLM is enabled in system config."""
        return bool(self.api_key) and self.config.llm_enabled

    def test_connection(self) -> Tuple[bool, str]:
        """Tests connectivity to the LLM endpoint."""
        if not self.api_key:
            return False, "No LLM API key configured in .env or settings."
        if not self.config.llm_enabled:
            return False, "LLM integration is disabled in system configuration."

        url = f"{self.base_url}/chat/completions"
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json"
        }
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": "Respond with 'pong' only."},
                {"role": "user", "content": "ping"}
            ],
            "max_tokens": 5,
            "temperature": 0.0
        }

        try:
            with httpx.Client(timeout=5.0) as client:
                resp = client.post(url, headers=headers, json=payload)
                if resp.status_code == 200:
                    return True, f"Connected to {self.model} ({self.base_url})"
                else:
                    return False, f"API Error {resp.status_code}: {resp.text[:150]}"
        except Exception as e:
            return False, f"Connection failed: {str(e)}"

    def generate_diagnosis(self, system_prompt: str, user_content: str) -> Tuple[Optional[str], Optional[str]]:
        """
        Sends diagnostic request to the LLM.
        Returns tuple: (raw_response_text, error_message)
        """
        if not self.is_configured:
            return None, "LLM not configured or disabled. Operating in deterministic mode."

        url = f"{self.base_url}/chat/completions"
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json"
        }
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_content}
            ],
            "temperature": 0.1,
            "response_format": {"type": "json_object"} if "openai" in self.base_url.lower() or "gpt" in self.model else None
        }

        # Filter out None values in payload
        payload = {k: v for k, v in payload.items() if v is not None}

        try:
            with httpx.Client(timeout=self.timeout) as client:
                response = client.post(url, headers=headers, json=payload)
                
                if response.status_code == 200:
                    data = response.json()
                    content = data["choices"][0]["message"]["content"]
                    return content, None
                else:
                    err_msg = f"LLM API Error {response.status_code}: {response.text[:200]}"
                    return None, err_msg
        except httpx.TimeoutException:
            return None, f"LLM API request timed out after {self.timeout}s."
        except Exception as e:
            return None, f"LLM Request Exception: {str(e)}"
