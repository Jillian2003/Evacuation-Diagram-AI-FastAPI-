import base64
import json
import logging
import os
import random
import time
from pathlib import Path
from typing import Any, Dict, Optional

from dotenv import load_dotenv # type: ignore
from openai import AuthenticationError, OpenAI # type: ignore

try:
    # These exist in newer openai-python versions; fall back gracefully if not.
    from openai import APIConnectionError, APITimeoutError, APIStatusError, RateLimitError  # type: ignore
except Exception:  # pragma: no cover
    APIConnectionError = APITimeoutError = APIStatusError = RateLimitError = None  # type: ignore

from .models import DetectionsDict, ElementStatus, VisionResult

BASE_DIR = Path(__file__).resolve().parent.parent

# Treat .env as development-only by default. In production, prefer real environment variables.
if (os.getenv("ALLOW_DOTENV", "1") or "").strip() in ("1", "true", "True"):
    load_dotenv(dotenv_path=BASE_DIR / ".env", override=True, interpolate=False)


class OpenAIAuthError(RuntimeError):
    pass


logger = logging.getLogger(__name__)


def _get_openai_client() -> OpenAI:
    # Re-load each call so editing .env takes effect
    if (os.getenv("ALLOW_DOTENV", "1") or "").strip() in ("1", "true", "True"):
        load_dotenv(dotenv_path=BASE_DIR / ".env", override=True, interpolate=False)
    api_key = (os.getenv("OPENAI_API_KEY") or "").strip()
    if not api_key:
        raise OpenAIAuthError("OPENAI_API_KEY is missing. Set it in the .env file.")
    # Some openai-python versions accept `timeout=...` (httpx). If not, fall back.
    try:
        return OpenAI(api_key=api_key, timeout=30.0)
    except TypeError:  # pragma: no cover
        return OpenAI(api_key=api_key)


PROMPT = """
You are an evacuation map analysis assistant.

Analyze the provided evacuation map image and return ONLY a valid JSON object
with these exact fields, no extra keys, no comments, no prose.

Each value MUST be one of these strings:
- "present" (clearly visible)
- "uncertain" (possibly present but not clear / low confidence)
- "missing" (not shown)

Return this exact JSON shape:
{
    "primary_routes": "present|uncertain|missing",
    "assembly_point": "present|uncertain|missing",
    "ada_routes": "present|uncertain|missing",
    "fire_extinguishers": "present|uncertain|missing",
    "fire_alarms": "present|uncertain|missing",
    "first_aid": "present|uncertain|missing",
    "aed": "present|uncertain|missing",
    "hazmat_areas": "present|uncertain|missing",
    "legend": "present|uncertain|missing",
    "minor_labeling": "present|uncertain|missing"
}

Output MUST be raw JSON only. Do not wrap in markdown code fences.
""".strip()


def analyze_image(image_path: str) -> DetectionsDict:
    """Send an evacuation map image to OpenAI Vision and parse tri-state JSON response."""

    client = _get_openai_client()

    def _guess_mime(path: str) -> str:
        ext = (Path(path).suffix or "").lower().lstrip(".")
        if ext in ("png",):
            return "image/png"
        if ext in ("jpg", "jpeg"):
            return "image/jpeg"
        if ext in ("webp",):
            return "image/webp"
        if ext in ("gif",):
            return "image/gif"
        return "image/png"

    mime = _guess_mime(image_path)

    with open(image_path, "rb") as img:
        base64_image = base64.b64encode(img.read()).decode("utf-8")

    def _should_retry(exc: Exception) -> bool:
        # Authentication should never be retried.
        if isinstance(exc, AuthenticationError):
            return False

        # Retry on explicit transient classes if available.
        transient_types = tuple(
            t for t in (RateLimitError, APIConnectionError, APITimeoutError) if isinstance(t, type)
        )
        if transient_types and isinstance(exc, transient_types):
            return True

        # Retry on HTTP status errors that are usually transient (429, 5xx).
        if isinstance(APIStatusError, type) and isinstance(exc, APIStatusError):  # type: ignore[arg-type]
            status = getattr(exc, "status_code", None)
            if status in (429, 500, 502, 503, 504):
                return True
            return False

        return False

    def _parse_json_object(text: str) -> Dict[str, Any]:
        # Try to load JSON; if the model accidentally adds text, attempt to trim.
        try:
            obj = json.loads(text)
        except json.JSONDecodeError:
            start = text.find("{")
            end = text.rfind("}")
            if start != -1 and end != -1 and end > start:
                obj = json.loads(text[start : end + 1])
            else:
                raise

        if not isinstance(obj, dict):
            raise ValueError("Vision response was not a JSON object")
        return obj

    def _coerce(value: object) -> ElementStatus:
        if not isinstance(value, str):
            return "uncertain"
        v = value.strip().lower()
        if v in ("present", "uncertain", "missing"):
            return v  # type: ignore[return-value]
        return "uncertain"

    def _model_to_dict(model: VisionResult) -> Dict[str, ElementStatus]:
        # Support Pydantic v1 and v2.
        if hasattr(model, "model_dump"):
            return model.model_dump()  # type: ignore[return-value]
        return model.dict()  # type: ignore[return-value]

    # Attempt OpenAI call with backoff for transient failures.
    max_attempts = 3
    last_exc: Optional[Exception] = None

    for attempt in range(1, max_attempts + 1):
        try:
            create_kwargs: Dict[str, Any] = {
                "model": "gpt-4o",
                "messages": [
                    {
                        "role": "user",
                        "content": [
                            {"type": "text", "text": PROMPT},
                            {
                                "type": "image_url",
                                "image_url": {"url": f"data:{mime};base64,{base64_image}"},
                            },
                        ],
                    }
                ],
            }

            # If supported by the installed SDK/model, enforce JSON object output.
            try:
                create_kwargs["response_format"] = {"type": "json_object"}
                response = client.chat.completions.create(**create_kwargs)
            except TypeError:
                create_kwargs.pop("response_format", None)
                response = client.chat.completions.create(**create_kwargs)

            content = response.choices[0].message.content or "{}"
            data = _parse_json_object(content)

            # Normalize + validate with Pydantic schema to avoid downstream surprises.
            normalized: Dict[str, ElementStatus] = {
                "primary_routes": _coerce(data.get("primary_routes")),
                "assembly_point": _coerce(data.get("assembly_point")),
                "ada_routes": _coerce(data.get("ada_routes")),
                "fire_extinguishers": _coerce(data.get("fire_extinguishers")),
                "fire_alarms": _coerce(data.get("fire_alarms")),
                "first_aid": _coerce(data.get("first_aid")),
                "aed": _coerce(data.get("aed")),
                "hazmat_areas": _coerce(data.get("hazmat_areas")),
                "legend": _coerce(data.get("legend")),
                "minor_labeling": _coerce(data.get("minor_labeling")),
            }

            result = VisionResult(**normalized)
            return _model_to_dict(result)  # type: ignore[return-value]

        except AuthenticationError as exc:
            raise OpenAIAuthError(
                "OpenAI authentication failed (invalid API key). Update OPENAI_API_KEY in .env and restart the server."
            ) from exc
        except Exception as exc:
            last_exc = exc
            if attempt < max_attempts and _should_retry(exc):
                delay = (2 ** (attempt - 1)) + random.random()
                logger.warning("Vision call failed (attempt %s/%s); retrying in %.2fs: %s", attempt, max_attempts, delay, exc)
                time.sleep(delay)
                continue
            break

    raise RuntimeError(
        "Vision analysis failed due to a temporary OpenAI/API error. Please try again in a moment."
    ) from last_exc
