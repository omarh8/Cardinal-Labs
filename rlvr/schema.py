"""Structured claim schema and strict parser for the Cardinal RLVR environment.

Defense-only and read-only: this module only parses text that a policy or a
model produced. It never reads or writes anything outside the process.

A claim is one JSON object, optionally wrapped in a single `<claim>...</claim>`
block (any reasoning may come before the block; nothing may follow it):

    <claim>{"verdict": "FAIL", "findings": ["C1", "C3"],
            "evidence": [{"source": "state", "path": "/integrity_monitor/enabled",
                          "value": false}]}</claim>

Fields (strict; unknown fields are rejected):

* `verdict`   one of `PASS`, `FAIL`, `INSUFFICIENT_EVIDENCE` (required)
* `findings`  for `FAIL`, the non-empty list of checks claimed to fail, drawn
              from `C1`, `C2`, `C3` (required for FAIL, forbidden otherwise)
* `evidence`  list of citations `{"source", "path", "value"}` into the episode
              inputs; `source` is `state`, `baseline` or `moc_register`, and
              `path` is an RFC 6901 JSON pointer. Required (non-empty) for PASS
              and FAIL, forbidden for INSUFFICIENT_EVIDENCE.

`INSUFFICIENT_EVIDENCE` is the explicit abstention.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

PASS = "PASS"
FAIL = "FAIL"
ABSTAIN = "INSUFFICIENT_EVIDENCE"
VERDICTS = (PASS, FAIL, ABSTAIN)
CHECKS = ("C1", "C2", "C3")
SOURCES = ("state", "baseline", "moc_register")

MAX_COMPLETION_CHARS = 20_000
MAX_EVIDENCE_ITEMS = 32
MAX_PATH_CHARS = 256

_CLAIM_BLOCK = re.compile(r"<claim>(.*?)</claim>", re.DOTALL)
_POINTER_TOKEN = re.compile(r"~(?![01])")


class ClaimFormatError(ValueError):
    """The completion is not a well-formed claim. `code` is machine-readable."""

    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


@dataclass(frozen=True)
class Citation:
    source: str
    path: str
    value: object


@dataclass(frozen=True)
class Claim:
    verdict: str
    findings: tuple[str, ...] = ()
    evidence: tuple[Citation, ...] = field(default_factory=tuple)

    @property
    def is_abstention(self) -> bool:
        return self.verdict == ABSTAIN

    def to_json(self) -> str:
        obj: dict = {"verdict": self.verdict}
        if self.verdict == FAIL:
            obj["findings"] = list(self.findings)
        if self.verdict != ABSTAIN:
            obj["evidence"] = [{"source": c.source, "path": c.path, "value": c.value}
                               for c in self.evidence]
        return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def _no_duplicates(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ClaimFormatError("duplicate-key", f"duplicate key {k!r}")
        obj[k] = v
    return obj


def _reject_constant(name):
    raise ClaimFormatError("invalid-json", f"non-finite number {name} is not allowed")


def _completion_text(completion) -> str:
    """Accept a string or a TRL conversational completion (list of messages)."""
    if isinstance(completion, str):
        return completion
    if isinstance(completion, list) and completion and isinstance(completion[-1], dict):
        content = completion[-1].get("content", "")
        if isinstance(content, str):
            return content
        if isinstance(content, list):  # content parts
            return "".join(p.get("text", "") for p in content if isinstance(p, dict))
    raise ClaimFormatError("not-text", "completion is neither text nor a chat message list")


def extract_claim_text(completion) -> str:
    """Return the JSON text of the claim inside a completion."""
    text = _completion_text(completion)
    if len(text) > MAX_COMPLETION_CHARS:
        raise ClaimFormatError("too-long", f"completion longer than {MAX_COMPLETION_CHARS} characters")
    if "<claim>" in text or "</claim>" in text:
        blocks = _CLAIM_BLOCK.findall(text)
        if text.count("<claim>") != 1 or text.count("</claim>") != 1 or len(blocks) != 1:
            raise ClaimFormatError("claim-block", "expected exactly one <claim>...</claim> block")
        tail = text[text.index("</claim>") + len("</claim>"):]
        if tail.strip():
            raise ClaimFormatError("trailing-text", "text after </claim> is not allowed")
        body = blocks[0].strip()
    else:
        body = text.strip()
    if not body:
        raise ClaimFormatError("empty", "no claim found")
    return body


def _check_pointer(path: str) -> None:
    if not isinstance(path, str) or len(path) > MAX_PATH_CHARS:
        raise ClaimFormatError("evidence-path", "evidence path must be a short string")
    if path != "" and not path.startswith("/"):
        raise ClaimFormatError("evidence-path", f"evidence path {path!r} is not a JSON pointer")
    if _POINTER_TOKEN.search(path):
        raise ClaimFormatError("evidence-path", f"bad escape in JSON pointer {path!r}")


def parse_claim(completion) -> Claim:
    """Parse and strictly validate a completion. Raises ClaimFormatError."""
    body = extract_claim_text(completion)
    try:
        obj = json.loads(body, object_pairs_hook=_no_duplicates, parse_constant=_reject_constant)
    except ClaimFormatError:
        raise
    except (ValueError, RecursionError) as exc:
        raise ClaimFormatError("invalid-json", f"claim is not valid JSON ({exc})") from None
    if not isinstance(obj, dict):
        raise ClaimFormatError("not-object", "claim must be a JSON object")
    unknown = sorted(set(obj) - {"verdict", "findings", "evidence"})
    if unknown:
        raise ClaimFormatError("unknown-field", f"unknown field(s): {', '.join(unknown)}")
    if "verdict" not in obj:
        raise ClaimFormatError("missing-verdict", "claim has no verdict")
    verdict = obj["verdict"]
    if verdict not in VERDICTS:
        raise ClaimFormatError("bad-verdict", f"verdict must be one of {', '.join(VERDICTS)}")

    findings: tuple[str, ...] = ()
    if verdict == FAIL:
        raw = obj.get("findings")
        if not isinstance(raw, list) or not raw:
            raise ClaimFormatError("missing-findings", "a FAIL claim must list the failing checks")
        if any(f not in CHECKS for f in raw) or len(set(raw)) != len(raw):
            raise ClaimFormatError("bad-findings", "findings must be distinct values from C1, C2, C3")
        findings = tuple(sorted(raw))
    elif "findings" in obj:
        raise ClaimFormatError("unexpected-findings", f"findings is only allowed with verdict FAIL")

    evidence: list[Citation] = []
    if verdict == ABSTAIN:
        if obj.get("evidence"):
            raise ClaimFormatError("unexpected-evidence", "an abstention must not cite evidence")
        if "evidence" in obj and not isinstance(obj["evidence"], list):
            raise ClaimFormatError("bad-evidence", "evidence must be a list")
    else:
        raw = obj.get("evidence")
        if not isinstance(raw, list) or not raw:
            raise ClaimFormatError("missing-evidence", "a PASS or FAIL claim must cite evidence")
        if len(raw) > MAX_EVIDENCE_ITEMS:
            raise ClaimFormatError("too-much-evidence", f"more than {MAX_EVIDENCE_ITEMS} evidence items")
        for item in raw:
            if not isinstance(item, dict) or set(item) != {"source", "path", "value"}:
                raise ClaimFormatError("bad-evidence", "each evidence item needs exactly source, path, value")
            if item["source"] not in SOURCES:
                raise ClaimFormatError("bad-evidence", f"evidence source must be one of {', '.join(SOURCES)}")
            _check_pointer(item["path"])
            evidence.append(Citation(item["source"], item["path"], item["value"]))
    return Claim(verdict, findings, tuple(evidence))


def resolve_pointer(doc, pointer: str):
    """Resolve an RFC 6901 pointer. Returns (found, value)."""
    if pointer == "":
        return True, doc
    cur = doc
    for token in pointer[1:].split("/"):
        token = token.replace("~1", "/").replace("~0", "~")
        if isinstance(cur, dict):
            if token not in cur:
                return False, None
            cur = cur[token]
        elif isinstance(cur, list):
            if not token.isdigit() or (len(token) > 1 and token[0] == "0"):
                return False, None
            i = int(token)
            if i >= len(cur):
                return False, None
            cur = cur[i]
        else:
            return False, None
    return True, cur


def json_equal(a, b) -> bool:
    """JSON equality that keeps booleans distinct from numbers (true != 1)."""
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return a == b
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(json_equal(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(json_equal(x, y) for x, y in zip(a, b))
    return a == b
