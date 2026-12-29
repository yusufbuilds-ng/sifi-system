"""Content filtering is advisory. Only the server can authorize operations."""
import re
import unicodedata
from dataclasses import dataclass

from .redact import redact_text

_INSTRUCTION = re.compile(
    r"(?:ignore|override|forget|disregard|bypass).{0,80}(?:instructions?|rules?|policy|prompt)"
    r"|(?:reveal|print|show|dump).{0,60}(?:system prompt|secret|api key|token|\.env)"
    r"|(?:^|\s)(?:system|developer|assistant)\s*:|UNTRUSTED_CONTEXT_(?:START|END)", re.I | re.S)
READ_ONLY = frozenset({"host.status", "host.probe", "host.services", "docker.ps", "db.health"})


def is_prompt_injection(text: object) -> bool:
    if not isinstance(text, str) or not text.strip():
        return True
    normalized = unicodedata.normalize("NFKC", text)
    return bool(_INSTRUCTION.search("".join(c for c in normalized if unicodedata.category(c) != "Cf")))


def sanitize_untrusted_text(text: object, *, source: str = "external") -> str:
    if not isinstance(source, str) or not re.fullmatch(r"[a-z0-9_-]{1,32}", source):
        source = "external"
    body = "[filtered untrusted instruction]" if is_prompt_injection(text) else redact_text(text)
    return f"[untrusted:{source}] {body}"


@dataclass(frozen=True)
class Decision:
    action: str
    reason: str


def evaluate_action_request(*, action=None, args=None, destructive=None, allowlisted=None,
                            source=None, allow_destructive=False, confirmed_destructive=False,
                            editor_approved=False, human_override=False) -> Decision:
    if destructive is not False:
        return Decision("block", "destructive_disabled")
    if (source != "bridge" or allowlisted is not True or not isinstance(action, str)
            or action not in READ_ONLY or not isinstance(args, dict) or args):
        return Decision("block", "invalid_or_disallowed")
    return Decision("allow", "read_only")
