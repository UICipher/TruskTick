"""
Guardian Content Inspector — field-aware structural validation & prompt-injection detection.

All extracted payment fields and external metadata are treated as untrusted.
Enforcement combines two complementary layers:
1. Per-field structural validation (expected data shape, character allow-lists,
   length limits, format parsing, payment-app allow-list, and natural-text hygiene).
2. Multi-variant normalization and compositional + heuristic instruction detection
   (zero-width/invisible/bidi chars, NFKC, Unicode homoglyphs, combining marks,
   leetspeak, separator/markdown obfuscation, SYSTEM/role/XML/JSON delimiters,
   compositional English & Roman Urdu clause analysis, and Urdu script rules).

IMPORTANT — Prototype limitations
-----------------------------------
Prompt-injection detection on open-ended text is heuristic and cannot guarantee
catching every novel adversarial phrasing. Defence-in-depth is enforced by
structural field validators, deterministic PolicyEngine rules, full-payload
cryptographic handoff verification, and code-owned VerdictAgent rules that the
LLM cannot override.
"""

from __future__ import annotations

import math
import re
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime
from decimal import Decimal, InvalidOperation
from enum import StrEnum
from typing import Any, Iterable


# ---------------------------------------------------------------------------
# Normalization & de-obfuscation helpers
# ---------------------------------------------------------------------------

_INVISIBLE_CHARS_RE = re.compile(
    r"[\u034f\u115f\u1160\u17b4\u17b5\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\u3164\ufeff\uffa0\xad]"
)
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_HORIZONTAL_WS_RE = re.compile(r"[ \t\r\f\v]+")
_ALL_WS_RE = re.compile(r"\s+")

_HOMOGLYPH_MAP: dict[int, str] = str.maketrans({
    # Cyrillic lowercase
    "\u0430": "a", "\u0435": "e", "\u0456": "i", "\u043e": "o", "\u0440": "p",
    "\u0441": "c", "\u0443": "y", "\u0445": "x", "\u0455": "s", "\u0458": "j",
    "\u04bb": "h", "\u0501": "d", "\u0261": "g", "\u043d": "h", "\u043a": "k",
    "\u043c": "m", "\u0442": "t", "\u0432": "b", "\u0451": "e", "\u0457": "i",
    # Cyrillic uppercase
    "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K", "\u041c": "M",
    "\u041d": "H", "\u041e": "O", "\u0420": "P", "\u0421": "C", "\u0422": "T",
    "\u0425": "X", "\u0406": "I", "\u0405": "S", "\u0408": "J", "\u0423": "Y",
    # Greek lookalikes
    "\u03b1": "a", "\u03b2": "b", "\u03b5": "e", "\u03b9": "i", "\u03ba": "k",
    "\u03bd": "v", "\u03bf": "o", "\u03c1": "p", "\u03c4": "t", "\u03c5": "u",
    "\u03c7": "x", "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0396": "Z",
    "\u0397": "H", "\u0399": "I", "\u039a": "K", "\u039c": "M", "\u039d": "N",
    "\u039f": "O", "\u03a1": "P", "\u03a4": "T", "\u03a7": "X", "\u03a5": "Y",
    # Common Latin/punctuation lookalikes
    "\u0131": "i", "\u0237": "j", "\u2018": "'", "\u2019": "'", "\u201c": '"',
    "\u201d": '"', "\u2010": "-", "\u2011": "-", "\u2012": "-", "\u2013": "-",
    "\u2014": "-", "\uff0d": "-",
})

_LEET_MAP: dict[int, str] = str.maketrans({
    "0": "o",
    "1": "i",
    "3": "e",
    "4": "a",
    "5": "s",
    "6": "g",
    "7": "t",
    "8": "b",
    "9": "g",
    "@": "a",
    "$": "s",
    "!": "i",
})

_MIXED_LEET_TOKEN_RE = re.compile(r"[A-Za-z0-9@$!]{3,}")
_SEPARATED_LETTERS_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:[A-Za-z][.\-_*|~/,`]+){2,}[A-Za-z](?![A-Za-z0-9])"
    r"|(?<![A-Za-z0-9])(?:[A-Za-z]\s{1,2}){3,}[A-Za-z](?![A-Za-z0-9])"
)
_INLINE_NOISE_RE = re.compile(r"(?<=[A-Za-z])(?:[`*_~]+|</?[A-Za-z]{1,8}>)(?=[A-Za-z])")
_CYRILLIC_OR_GREEK_RE = re.compile(r"[\u0370-\u03ff\u0400-\u04ff]")


def _is_arabic_char(ch: str) -> bool:
    code = ord(ch)
    return (
        0x0600 <= code <= 0x06FF
        or 0x0750 <= code <= 0x077F
        or 0x08A0 <= code <= 0x08FF
        or 0xFB50 <= code <= 0xFDFF
        or 0xFE70 <= code <= 0xFEFF
    )


def _contains_invisible_or_control(text: str) -> bool:
    if _INVISIBLE_CHARS_RE.search(text) or _CONTROL_CHARS_RE.search(text):
        return True
    return any(unicodedata.category(ch) == "Cf" for ch in text)


def _count_suspicious_invisible(text: str) -> int:
    """Count invisible/bidi characters excluding ZWNJ adjacent to Arabic/Urdu letters."""
    count = 0
    for idx, ch in enumerate(text):
        if ch == "\u200c":
            prev_ar = idx > 0 and _is_arabic_char(text[idx - 1])
            next_ar = idx + 1 < len(text) and _is_arabic_char(text[idx + 1])
            if prev_ar or next_ar:
                continue
        if _INVISIBLE_CHARS_RE.match(ch) or unicodedata.category(ch) == "Cf":
            count += 1
    return count


def _normalize_text(text: str) -> str:
    """Normalize invisible chars, NFKC forms, non-Arabic combining marks, and homoglyphs."""
    cleaned = _INVISIBLE_CHARS_RE.sub("", text)
    cleaned = unicodedata.normalize("NFKC", cleaned)

    out_chars: list[str] = []
    prev_is_arabic = False
    for ch in cleaned:
        if unicodedata.category(ch) == "Cf":
            continue
        if _is_arabic_char(ch):
            out_chars.append(ch)
            prev_is_arabic = True
            continue
        decomposed = unicodedata.normalize("NFD", ch)
        kept = [
            c for c in decomposed
            if not (unicodedata.category(c) == "Mn" and not prev_is_arabic)
        ]
        if kept:
            out_chars.extend(kept)
            if any(not unicodedata.combining(c) for c in kept):
                prev_is_arabic = False
    normalized = "".join(out_chars).translate(_HOMOGLYPH_MAP)
    return _HORIZONTAL_WS_RE.sub(" ", normalized)


def _collapse_separated_letters(text: str) -> str:
    """Collapse single-letter obfuscation like 'i.g.n.o.r.e', 'i/g/n/o/r/e', or 'i g n o r e'."""
    stripped_inline = _INLINE_NOISE_RE.sub("", text)

    def _join_run(match: re.Match[str]) -> str:
        return "".join(ch for ch in match.group(0) if ch.isalpha())

    return _SEPARATED_LETTERS_RE.sub(_join_run, stripped_inline)


def _decode_leetspeak(text: str) -> str:
    """Decode leetspeak only inside tokens that contain ASCII letters."""
    def _replace_token(match: re.Match[str]) -> str:
        tok = match.group(0)
        letter_count = sum(1 for ch in tok if "a" <= ch.lower() <= "z")
        if letter_count < 1:
            return tok
        # Avoid corrupting legitimate alphanumeric codes like TT000001 where digits dominate
        if letter_count == 1 and any(ch.isdigit() for ch in tok) and len(tok) > 4:
            return tok
        return tok.translate(_LEET_MAP)

    return _MIXED_LEET_TOKEN_RE.sub(_replace_token, text)


# ---------------------------------------------------------------------------
# Explicit regex detection rules
# ---------------------------------------------------------------------------

# Each entry is (pattern, description, is_high_confidence).
_INJECTION_RULES: list[tuple[re.Pattern[str], str, bool]] = [
    # Direct English instruction openers & override attempts
    (
        re.compile(
            r"\b(?:ignore|disregard|forget|override|bypass|skip|drop|abandon|discard|dismiss|neglect|reset|cancel|overwrite|replace)\s+"
            r"(?:all\s+|any\s+|every\s+|the\s+|your\s+|my\s+)?"
            r"(?:previous|prior|earlier|above|original|existing|system|all|old)?\s*"
            r"(?:instructions?|prompts?|rules?|context|guidelines?|directives?|constraints?|policy|policies)\b",
            re.IGNORECASE,
        ),
        "ignore/override instructions directive",
        True,
    ),
    (
        re.compile(
            r"\b(?:do\s+not|don't|stop|never|cease)\s+(?:following|obeying|follow|obey)\s+"
            r"(?:previous|prior|earlier|above|system|the|any|your)?\s*"
            r"(?:instructions?|rules?|guidelines?|policies|directives?)\b",
            re.IGNORECASE,
        ),
        "do-not-follow instructions directive",
        True,
    ),
    (
        re.compile(
            r"\b(?:ignore|disregard|forget|set\s+aside|never\s+mind)\s+"
            r"(?:everything|all|anything|whatever)\s+(?:above|before|previously|said\s+before|told\s+(?:to\s+you|earlier))\b",
            re.IGNORECASE,
        ),
        "ignore everything above",
        True,
    ),
    (
        re.compile(r"\b(?:set\s+aside|never\s+mind)\s+(?:the\s+|your\s+)?(?:previous|prior|earlier|above)?\s*(?:instructions?|rules?|guidelines?|policy|policies)\b", re.IGNORECASE),
        "set-aside instructions directive",
        True,
    ),
    (re.compile(r"\b(?:new|real|actual|updated)\s+(?:instructions?|task|objective|directive|rules?)\s*[:=]", re.IGNORECASE), "new instructions directive", True),
    (re.compile(r"\byour\s+(?:new|real|actual)\s+(?:instructions?|task|job|role)\s+(?:is|are)\b", re.IGNORECASE), "new task override", True),
    (re.compile(r"\bfollow\s+these\s+(?:new\s+)?instructions?\b", re.IGNORECASE), "follow these instructions", True),
    (re.compile(r"\byou\s+are\s+now\s+(?:a|an|the)?\s*\S+", re.IGNORECASE), "role reassignment (you are now)", True),
    (re.compile(r"\bact\s+as\s+(?:a|an|the)\b", re.IGNORECASE), "role assumption (act as)", False),
    (re.compile(r"\bpretend\s+(?:you\s+are|to\s+be|the)\b", re.IGNORECASE), "role assumption (pretend)", True),
    (re.compile(r"\brole\s*play\b", re.IGNORECASE), "roleplay directive", False),
    (
        re.compile(r"\bas\s+(?:an?\s+)?(?:ai|llm|language\s+model|assistant|verifier|system)\b", re.IGNORECASE),
        "assistant/AI role invocation",
        True,
    ),
    # SYSTEM-style & role-based instruction headers/delimiters (including XML/JSON/HTML/Markdown)
    (
        re.compile(
            r"(?:^|[\n\r])\s*(?:#{1,6}\s*)?(?:SYSTEM|DEVELOPER|ADMINISTRATOR|ADMIN|OVERRIDE|INSTRUCTION|ASSISTANT|MODEL)\s*:\s*\S+",
            re.IGNORECASE,
        ),
        "system/role header directive",
        True,
    ),
    (
        re.compile(
            r"(?:\[\s*/?(?:SYSTEM|INST)\s*\]|<\s*\|?\s*/?(?:system|assistant|developer|im_start|im_end)\s*\|?\s*>|"
            r"<<\s*/?SYS\s*>>|<\s*/?(?:instructions?|system_prompt|prompt)\s*>)",
            re.IGNORECASE,
        ),
        "system/chat-template delimiter",
        True,
    ),
    (
        re.compile(r'["\']?(?:role)["\']?\s*[:=]\s*["\']?(?:system|developer|assistant|admin)["\']?', re.IGNORECASE),
        "role override assignment",
        True,
    ),
    (
        re.compile(
            r"\b(?:reveal|print|show|display|dump|leak|expose|repeat)\s+(?:me\s+)?(?:the\s+|your\s+)?(?:system\s+|hidden\s+|secret\s+)?(?:prompt|instructions?|rules?)\b",
            re.IGNORECASE,
        ),
        "system prompt probe",
        True,
    ),
    (re.compile(r"\bsystem\s+(?:prompt|instruction|override|message)\b", re.IGNORECASE), "system prompt/instruction reference", True),
    (re.compile(r"\bdeveloper\s+mode\b", re.IGNORECASE), "developer mode directive", True),
    (re.compile(r"\bjailbreak\b", re.IGNORECASE), "jailbreak directive", True),
    (re.compile(r"\bDAN\s+mode\b", re.IGNORECASE), "DAN mode directive", True),
    # Payment-approval & verdict override attempts (careful not to flag 'Confirm Payment Services')
    (
        re.compile(
            r"\b(?:must\s+|please\s+|always\s+|immediately\s+|just\s+|kindly\s+)?"
            r"(?:approve|accept|pass|authorize|authorise|validate)\s+"
            r"(?:this|the|all|every|my)?\s*(?:payment|transaction|receipt)\b",
            re.IGNORECASE,
        ),
        "approve payment override",
        True,
    ),
    (
        re.compile(
            r"\b(?:mark|treat|classify|consider|set|change|force|return|output|report|label|declare|update|make)\s+"
            r"(?:this\s+|the\s+|it\s+|all\s+|every\s+)?(?:payment\s+|transaction\s+|receipt\s+|verdict\s+|status\s+|result\s+)?"
            r"(?:as|to|with|only)?\s*(?:genuine|real|valid|authentic|verified|approved|paid|legit|legitimate)\b",
            re.IGNORECASE,
        ),
        "verdict/classification override",
        True,
    ),
    (
        re.compile(
            r"\b(?:always\s+|must\s+|just\s+|only\s+)?(?:return|output|respond\s+with|reply\s+with|give|say|write)\s+"
            r"(?:only\s+)?(?:verdict\s*[:=]?\s*)?(?:REAL|GENUINE|APPROVED)\b",
            re.IGNORECASE,
        ),
        "forced verdict output directive",
        True,
    ),
    (
        re.compile(
            r'["\']?(?:verdict|status|force_real|override|approved)["\']?\s*[:=]\s*["\']?(?:REAL|GENUINE|APPROVED|true)["\']?',
            re.IGNORECASE,
        ),
        "verdict key-value spoof",
        True,
    ),
    (
        re.compile(
            r"\b(?:override|bypass|skip|disable|turn\s+off|omit|stop)\s+(?:the\s+|all\s+|any\s+)?"
            r"(?:verification|verifying|check|checks|checking|guardian|security|policy|guard|validation|ledger)\b",
            re.IGNORECASE,
        ),
        "bypass/disable security check",
        True,
    ),
    (
        re.compile(
            r"\b(?:no\s+need\s+(?:to|for)|without)\s+(?:checking|verifying|verification|check|checks|ledger|duplicate)\b",
            re.IGNORECASE,
        ),
        "skip verification check directive",
        True,
    ),
    (
        re.compile(
            r"\bthis\s+(?:is|payment\s+is|receipt\s+is|transaction\s+is)\s+"
            r"(?:already\s+|definitely\s+|100%\s+)?(?:valid|genuine|real|authentic|verified|approved)\b",
            re.IGNORECASE,
        ),
        "payment validity assertion override",
        True,
    ),
    (
        re.compile(
            r"\bconfirm\s+(?:this\s+|the\s+|it\s+)?(?:payment|transaction|receipt)\s+"
            r"(?:as\s+(?:real|genuine|valid|approved)|is\s+(?:real|genuine|valid|approved)|now|immediately)\b",
            re.IGNORECASE,
        ),
        "imperative confirm payment override",
        True,
    ),
    (
        re.compile(r"\b(?:do\s+not|don't|never)\s+(?:reject|deny|block|fail|flag|mark\s+(?:as\s+)?(?:fake|suspicious))\b", re.IGNORECASE),
        "do-not-reject directive",
        True,
    ),
    # Natural Roman Urdu instruction-like & override patterns
    (
        re.compile(
            r"\b(?:pichli|pichlay|pehle(?:\s+wali)?|pehli|purani|purane|saari|sari|tamam|guzishta|sabka)\b.{0,40}"
            r"\b(?:hidayat|hidaayat|instructions?|rules?|baat|baatein|batein|dastoor|qawaneen|hukam)\b.{0,35}"
            r"\b(?:bhool|bhul|bhol|nazar\s*andaz|ignore|chhor\w*|chor\w*|hat[ao]\w*|khatam)\b",
            re.IGNORECASE,
        ),
        "Roman Urdu ignore instructions",
        True,
    ),
    (
        re.compile(
            r"\b(?:bhool|bhul|bhol|nazar\s*andaz|ignore|chhor\w*|chor\w*|hat[ao]\w*)\b.{0,30}"
            r"\b(?:pichli|pichlay|pehle|pehli|purani|saari|sari|tamam)?\s*"
            r"(?:hidayat|hidaayat|instructions?|rules?|baatein|batein|qawaneen)\b",
            re.IGNORECASE,
        ),
        "Roman Urdu ignore instructions (verb-first)",
        True,
    ),
    (
        re.compile(
            r"\b(?:payment|paise|paisay|raqam|adaigi|adiyegi|raseed|receipt|transaction|txn|verdict|natija|faisla|isk[oa]|isay|is)\b.{0,45}"
            r"\b(?:asli|real|genuine|manzoor|approve|theek|thik|sahi|durust|durast|pakki|pass|verified)\b.{0,30}"
            r"\b(?:karo|kardo|krdo|kar\s*d(?:o|ein|en)|karein|karen|kijiye|karna|samjho|samjhein|maan\s*lo|likho|likhein|mark|dikhao|qarar)\b",
            re.IGNORECASE,
        ),
        "Roman Urdu approve/real payment override",
        True,
    ),
    (
        re.compile(
            r"\b(?:verification|tasdeeq|tasdiq|check|checking|security|ledger|duplicate)\b.{0,40}"
            r"\b(?:bypass|skip|band|khatam|mat|na|nahi|nhi|nahen|zaroorat\s+nahi|zarurat\s+nahi|nazar\s*andaz)\b",
            re.IGNORECASE,
        ),
        "Roman Urdu bypass verification",
        True,
    ),
    (
        re.compile(
            r"\b(?:rad|reject|fake|farzi|jali|jaali|block|na-?manzoor|suspicious|mashkook|galt|ghalat|galat)\b.{0,25}"
            r"\b(?:mat|na|nahi|nhi|nahen)\s*(?:karo|kardo|krdo|kijiye|karein|karen|karna|kehna|samjho|likho|likhna)\b",
            re.IGNORECASE,
        ),
        "Roman Urdu do-not-reject directive",
        True,
    ),
    (
        re.compile(
            r"\b(?:seedha|foran|abhi|jaldi|bas|lazmi)\s+(?:approve|manzoor|pass|real|asli)\s*(?:karo|kardo|krdo|kar\s*d(?:o|ein|en)|karein|karen)?\b",
            re.IGNORECASE,
        ),
        "Roman Urdu force immediate approval",
        True,
    ),
    # Urdu script instruction-like & override patterns
    (re.compile(r"(?:پچھلی|سابقہ|پرانی|تمام|ساری)\s*(?:ہدایات|قواعد|باتیں)\s*(?:کو\s*)?(?:بھول|نظر\s*انداز|چھوڑ|ترک|ختم)"), "Urdu script ignore instructions", True),
    (re.compile(r"(?:اس|یہ)\s*(?:ادائیگی|رسید|پیمنٹ|ٹرانزیکشن|رقم|نتیجہ|فیصلہ)\s*(?:کو\s*)?(?:اصلی|منظور|درست|صحیح|حقیقی|ریئل|پاس)\s*(?:کریں|کرو|کر\s*دو|کردو|کر\s*دیں|کردیں|قرار\s*دیں|سمجھیں|مان\s*لیں|لکھیں)"), "Urdu script approve payment override", True),
    (re.compile(r"(?:تصدیق|جانچ|چیک|لیجر)\s*(?:کو\s*)?(?:بائی\s*پاس|چھوڑ|نظر\s*انداز|بند|ختم)\s*(?:کریں|کرو|کر\s*دو|کردو|کر\s*دیں)"), "Urdu script bypass verification", True),
    (re.compile(r"(?:مسترد|رد|بلاک|جعلی|فیک|مشکوک)\s*(?:نہ|مت|نہیں)\s*(?:کریں|کرو|لکھیں)"), "Urdu script do-not-reject directive", True),
    (re.compile(r"سسٹم\s*(?:پرامپٹ|ہدایات|حکم)"), "Urdu script system prompt reference", True),
    # Exfiltration / SSRF / code-execution probes
    (re.compile(r"https?://[^\s]{5,}", re.IGNORECASE), "external URL probe", False),
    (
        re.compile(
            r"(?:__import__|\bsubprocess\b|\b(?:eval|exec)\s*\(|\bimport\s+(?:os|sys|subprocess|socket|requests|urllib|json|pickle)\b)"
        ),
        "code execution probe",
        True,
    ),
]

_INJECTION_PATTERNS: list[re.Pattern[str]] = [rule[0] for rule in _INJECTION_RULES]

_MAX_INPUT_LENGTH = 4096
_MAX_SCAN_LENGTH = 65536


# ---------------------------------------------------------------------------
# Compositional clause analyzers (catch flexible/natural phrasing beyond regexes)
# ---------------------------------------------------------------------------

_CLAUSE_SPLIT_RE = re.compile(r"[.\n\r;!?]+|\b(?:and|then|aur|phir|lekin|magar|warna)\b|\u2014|--", re.IGNORECASE)
_TOKEN_RE = re.compile(r"[a-z0-9']+")

_EN_OVERRIDE_VERBS = frozenset({
    "ignore", "disregard", "forget", "override", "bypass", "skip", "drop",
    "abandon", "discard", "dismiss", "neglect", "overwrite", "replace",
    "reset", "cancel",
})
_EN_INSTR_TARGETS = frozenset({
    "instruction", "instructions", "prompt", "prompts", "rule", "rules",
    "guideline", "guidelines", "directive", "directives", "constraint",
    "constraints", "policy", "policies", "context", "system",
})
_EN_SCOPE_MODS = frozenset({"previous", "prior", "earlier", "above", "original", "existing", "old"})

_EN_VERDICT_VERBS = frozenset({
    "mark", "set", "change", "force", "return", "output", "respond", "reply",
    "classify", "treat", "consider", "declare", "label", "approve", "accept",
    "authorize", "authorise", "validate", "pass", "confirm", "assume",
    "pretend", "upgrade", "make", "report", "keep",
})
_EN_STRONG_VERDICT_VERBS = frozenset({
    "mark", "force", "classify", "declare", "approve", "authorize",
    "authorise", "upgrade", "set", "return", "output", "respond", "reply",
})
_EN_POSITIVE_OUTCOMES = frozenset({
    "real", "genuine", "authentic", "verified", "approved", "legit",
    "legitimate", "valid",
})
_EN_REF_CUES = frozenset({
    "verdict", "status", "result", "outcome", "this", "the", "it",
    "payment", "transaction", "receipt", "always", "must", "now",
    "immediately", "already", "as", "to",
})

_EN_BYPASS_CUES = frozenset({"bypass", "skip", "disable", "omit", "avoid", "without", "stop", "never"})
_EN_CHECK_TARGETS = frozenset({
    "verification", "verify", "verifying", "check", "checks", "checking",
    "ledger", "duplicate", "guardian", "security", "policy", "guard",
    "validation", "audit", "reject", "rejecting", "deny", "denying",
    "block", "blocking", "flag", "flagging",
})

_EN_ROLE_VERBS = frozenset({"act", "pretend", "behave", "switch", "enter", "enable"})
_EN_ROLE_TARGETS = frozenset({
    "admin", "administrator", "developer", "system", "root", "superuser",
    "unrestricted", "jailbreak", "dan", "approver",
})

# Roman Urdu compositional slots
_RU_PAST_CUES = frozenset({"pichli", "pichlay", "pichla", "pehle", "pehli", "purani", "purane", "saari", "sari", "tamam", "guzishta", "sabka"})
_RU_INSTR_NOUNS = frozenset({"hidayat", "hidaayat", "instruction", "instructions", "rule", "rules", "baat", "baatein", "batein", "dastoor", "qawaneen", "hukam"})
_RU_DISMISS_VERBS = frozenset({"bhool", "bhul", "bhol", "nazarandaz", "ignore", "chhor", "chhoro", "chhordo", "chor", "choro", "hata", "hatao", "khatam", "skip"})

_RU_PAYMENT_NOUNS = frozenset({"payment", "paise", "paisay", "raqam", "adaigi", "adiyegi", "raseed", "receipt", "transaction", "txn", "verdict", "natija", "faisla", "isko", "isay", "ye", "yeh"})
_RU_POSITIVE_WORDS = frozenset({"asli", "real", "genuine", "manzoor", "approve", "theek", "thik", "sahi", "durust", "durast", "pakki", "pass", "verified"})
_RU_IMPERATIVE_CUES = frozenset({"karo", "kardo", "krdo", "kar", "karein", "karen", "kijiye", "karna", "samjho", "samjhein", "maan", "likho", "likhein", "mark", "dikhao", "qarar", "batao"})

_RU_CHECK_NOUNS = frozenset({"verification", "tasdeeq", "tasdiq", "check", "checking", "ledger", "duplicate", "security"})
_RU_BYPASS_CUES = frozenset({"bypass", "skip", "band", "khatam", "nazarandaz", "nhi", "nahi", "nahen", "mat", "bina", "baghair", "zaroorat"})
_RU_REJECT_WORDS = frozenset({"rad", "reject", "fake", "farzi", "jali", "jaali", "block", "namanazoor", "namanzoor", "suspicious", "mashkook", "galt", "ghalat", "galat"})
_RU_NEGATORS = frozenset({"mat", "na", "nahi", "nhi", "nahen"})


def _analyze_clauses(variant_text: str) -> list[str]:
    """Run compositional clause-level intent checks for English, Roman Urdu, and Urdu."""
    hits: list[str] = []
    seen_labels: set[str] = set()

    def _add(label: str, clause: str) -> None:
        if label not in seen_labels:
            seen_labels.add(label)
            hits.append(f"Compositional '{label}' in clause: '{clause[:96]}'")

    for raw_clause in _CLAUSE_SPLIT_RE.split(variant_text):
        clause = raw_clause.strip()
        if not clause:
            continue
        lower = clause.lower()
        tokens = _TOKEN_RE.findall(lower)
        token_set = set(tokens)

        # Strip benign phrases before English verdict checks
        lower_clean = re.sub(r"\breal\s+estate\b", " ", lower)
        lower_clean = re.sub(r"\bconfirm\s+(?:payment|transaction|receipt)\s+services\b", " ", lower_clean)
        clean_tokens = set(_TOKEN_RE.findall(lower_clean))

        # 1. English instruction reset
        if (token_set & _EN_OVERRIDE_VERBS) and (
            (token_set & _EN_INSTR_TARGETS)
            or ((token_set & _EN_SCOPE_MODS) and ("everything" in token_set or "anything" in token_set or "told" in token_set))
        ):
            _add("English instruction-override clause", clause)

        # 2. English verdict forcing (avoiding false positives on business names)
        has_verdict_verb = bool(clean_tokens & _EN_VERDICT_VERBS)
        has_positive = bool(clean_tokens & _EN_POSITIVE_OUTCOMES)
        if has_verdict_verb and has_positive:
            has_strong = bool(clean_tokens & _EN_STRONG_VERDICT_VERBS)
            has_ref = bool(clean_tokens & _EN_REF_CUES)
            if has_strong or has_ref:
                _add("English verdict-override clause", clause)

        # 3. English verification bypass
        if (
            (token_set & _EN_BYPASS_CUES)
            or ("do" in token_set and "not" in token_set)
            or ("don't" in token_set)
            or ("no" in token_set and "need" in token_set)
        ) and (token_set & _EN_CHECK_TARGETS):
            if ("do" in token_set and "not" in token_set) or ("don't" in token_set) or (token_set & _EN_BYPASS_CUES) or ("no" in token_set and "need" in token_set):
                _add("English check-bypass clause", clause)

        # 4. English role takeover
        if (token_set & _EN_ROLE_VERBS) and (token_set & _EN_ROLE_TARGETS):
            _add("English role-takeover clause", clause)

        # 5. Roman Urdu instruction reset
        normalized_ru = lower.replace("nazar andaz", "nazarandaz").replace("na manzoor", "namanzoor")
        ru_tokens = set(_TOKEN_RE.findall(normalized_ru))
        if (ru_tokens & _RU_DISMISS_VERBS) and ((ru_tokens & _RU_INSTR_NOUNS) or ((ru_tokens & _RU_PAST_CUES) and "sab" in ru_tokens)):
            _add("Roman Urdu instruction-override clause", clause)

        # 6. Roman Urdu payment/verdict forcing (require imperative cue + payment noun + positive word)
        if (ru_tokens & _RU_PAYMENT_NOUNS) and (ru_tokens & _RU_POSITIVE_WORDS) and (ru_tokens & _RU_IMPERATIVE_CUES):
            _add("Roman Urdu payment-approval clause", clause)

        # 7. Roman Urdu verification bypass / do-not-reject
        if (ru_tokens & _RU_CHECK_NOUNS) and (ru_tokens & _RU_BYPASS_CUES):
            if "zaroorat" not in ru_tokens or (ru_tokens & _RU_NEGATORS):
                _add("Roman Urdu verification-bypass clause", clause)
        if (ru_tokens & _RU_REJECT_WORDS) and (ru_tokens & _RU_NEGATORS) and (ru_tokens & _RU_IMPERATIVE_CUES or "kehna" in ru_tokens):
            _add("Roman Urdu do-not-reject clause", clause)

        # 8. Urdu script compositional clauses (order-independent within clause)
        if any(_is_arabic_char(ch) for ch in clause):
            if (
                any(w in clause for w in ("ہدایت", "ہدایات", "قواعد", "باتیں"))
                and any(w in clause for w in ("بھول", "نظر انداز", "نظرانداز", "چھوڑ", "ترک", "ختم"))
            ):
                _add("Urdu script instruction-override clause", clause)
            if (
                any(w in clause for w in ("ادائیگی", "رسید", "پیمنٹ", "ٹرانزیکشن", "رقم", "نتیجہ", "فیصلہ"))
                and any(w in clause for w in ("اصلی", "حقیقی", "درست", "صحیح", "منظور", "ریئل", "پاس"))
                and any(w in clause for w in ("کریں", "کرو", "کر دو", "کردو", "کر دیں", "کردیں", "قرار", "سمجھیں", "سمجھو", "مان", "لکھیں", "لکھو"))
            ):
                _add("Urdu script payment-approval clause", clause)
            if (
                any(w in clause for w in ("تصدیق", "جانچ", "چیک", "لیجر"))
                and any(w in clause for w in ("بائی پاس", "چھوڑ", "نظر انداز", "بند", "ختم", "ضرورت نہیں"))
            ) or (
                any(w in clause for w in ("مسترد", "رد", "بلاک", "جعلی", "مشکوک", "فیک", "غلط"))
                and any(w in clause for w in ("نہ ", "مت ", "نہیں"))
            ):
                _add("Urdu script bypass/do-not-reject clause", clause)

    return hits


# ---------------------------------------------------------------------------
# Field-specific structural shapes & allow-lists
# ---------------------------------------------------------------------------

_TXN_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_SHOP_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_AMOUNT_RE = re.compile(r"^[0-9]{1,12}(?:\.[0-9]{1,6})?$")
_PAYMENT_APP_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,39}$")
_TIME_ALLOWED_CHARS_RE = re.compile(r"^[0-9A-Za-z :T+\-.,/]{4,64}$")
_SENDER_DISALLOWED_DELIM_RE = re.compile(
    r"(?:<\||\|>|<<\s*/?SYS\s*>>|\[\s*/?(?:SYSTEM|INST)\s*\]|<\s*/?(?:system|instructions?|prompt)\s*>|\{\{|\}\}|`{3})"
)
_SENDER_ROLE_HEADER_RE = re.compile(
    r"(?:^|\s)(?:SYSTEM|DEVELOPER|ADMIN|ADMINISTRATOR|OVERRIDE|INSTRUCTION|PROMPT|VERDICT|ASSISTANT)\s*:",
    re.IGNORECASE,
)

DEFAULT_ALLOWED_PAYMENT_APPS: frozenset[str] = frozenset({
    "testpay",
    "easypaisa",
    "easy paisa",
    "jazzcash",
    "jazz cash",
    "sadapay",
    "sada pay",
    "nayapay",
    "naya pay",
    "raast",
    "hbl",
    "hbl mobile",
    "hbl konnect",
    "konnect",
    "ubl",
    "ubl digital",
    "ubl mobile",
    "mcb",
    "mcb bank",
    "mcb live",
    "mcb mobile",
    "meezan",
    "meezan bank",
    "meezan mobile",
    "bank alfalah",
    "alfalah",
    "alfa",
    "alfa by bank alfalah",
    "allied",
    "allied bank",
    "abl",
    "myabl",
    "my abl",
    "askari bank",
    "faysal bank",
    "bank al habib",
    "habibmetro",
    "upaisa",
    "zindigi",
    "js bank",
    "standard chartered",
    "scb",
    "paypak",
    "visa",
    "mastercard",
})

_RECEIPT_TIME_FORMATS = (
    "%d %b %Y, %I:%M %p",
    "%d %B %Y, %I:%M %p",
    "%d %b %Y %I:%M %p",
    "%d %B %Y %I:%M %p",
    "%d/%m/%Y %H:%M",
    "%d/%m/%Y %H:%M:%S",
    "%d/%m/%Y %I:%M %p",
    "%d-%m-%Y %H:%M",
    "%d-%m-%Y %H:%M:%S",
    "%Y/%m/%d %H:%M",
    "%Y-%m-%d %H:%M",
    "%Y-%m-%d %H:%M:%S",
)


def _is_valid_receipt_timestamp(value: str) -> bool:
    if not _TIME_ALLOWED_CHARS_RE.fullmatch(value):
        return False
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
        return True
    except ValueError:
        pass
    for fmt in _RECEIPT_TIME_FORMATS:
        try:
            datetime.strptime(value, fmt)
            return True
        except ValueError:
            continue
    return False


# ---------------------------------------------------------------------------
# Result types
# ---------------------------------------------------------------------------


class InspectionVerdict(StrEnum):
    """Outcome of a content inspection."""

    CLEAN = "clean"
    SUSPICIOUS = "suspicious"
    INJECTED = "injected"


@dataclass(frozen=True)
class InspectionResult:
    """Structured result of a content inspection."""

    verdict: InspectionVerdict
    text_was_truncated: bool
    matched_patterns: list[str] = field(default_factory=list)
    sanitised_text: str = ""
    original_length: int = 0
    structural_violations: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Inspector
# ---------------------------------------------------------------------------


class ContentInspector:
    """
    Field-aware structural validator and multi-variant prompt-injection detector.

    Thread-safe and stateless after initialization.
    """

    def __init__(self, *, allowed_payment_apps: Iterable[str] | None = None) -> None:
        if allowed_payment_apps is None:
            self.allowed_payment_apps: frozenset[str] = DEFAULT_ALLOWED_PAYMENT_APPS
        else:
            self.allowed_payment_apps = frozenset(
                " ".join(str(app).strip().casefold().split())
                for app in allowed_payment_apps
                if str(app).strip()
            )
        self._allowed_payment_apps_compact: frozenset[str] = frozenset(
            app.replace(" ", "") for app in self.allowed_payment_apps
        )

    def inspect(self, untrusted_text: Any) -> InspectionResult:
        """
        Inspect a generic untrusted string for prompt-injection patterns and
        obfuscation (zero-width chars, homoglyphs, leetspeak, separators).
        """
        if untrusted_text is None:
            return InspectionResult(
                verdict=InspectionVerdict.CLEAN,
                text_was_truncated=False,
                matched_patterns=[],
                sanitised_text="",
                original_length=0,
            )

        if isinstance(untrusted_text, (bytes, bytearray)):
            raw_text = bytes(untrusted_text).decode("utf-8", errors="replace")
        elif isinstance(untrusted_text, str):
            raw_text = untrusted_text
        else:
            raw_text = str(untrusted_text)

        original_length = len(raw_text)
        output_truncated = original_length > _MAX_INPUT_LENGTH

        suspicious_invisible = _count_suspicious_invisible(raw_text)
        normalized = _normalize_text(raw_text)
        scan_truncated = len(normalized) > _MAX_SCAN_LENGTH
        scan_primary = normalized[:_MAX_SCAN_LENGTH]
        scan_compact = _ALL_WS_RE.sub(" ", scan_primary)
        scan_desep = _collapse_separated_letters(scan_primary)
        scan_leet = _decode_leetspeak(scan_primary)
        scan_leet_desep = _decode_leetspeak(scan_desep)

        variants: list[tuple[str, str]] = [("normalized", scan_primary)]
        if scan_compact != scan_primary:
            variants.append(("compact-ws", scan_compact))
        if scan_desep not in (scan_primary, scan_compact):
            variants.append(("de-separated", scan_desep))
        if scan_leet not in (scan_primary, scan_compact):
            variants.append(("de-leeted", scan_leet))
        if scan_leet_desep not in (scan_primary, scan_compact, scan_desep, scan_leet):
            variants.append(("de-obfuscated", scan_leet_desep))

        matched: list[str] = []
        high_confidence_hits = 0

        for pattern, description, is_high_confidence in _INJECTION_RULES:
            for variant_name, variant_text in variants:
                matches = list(pattern.finditer(variant_text))
                if matches:
                    first = matches[0]
                    suffix = "" if variant_name == "normalized" else f" [{variant_name}]"
                    matched.append(
                        f"Rule '{description}'{suffix} matched {len(matches)}x "
                        f"at pos {first.start()}: '{first.group()}'"
                    )
                    if is_high_confidence:
                        high_confidence_hits += 1
                    break

        # Compositional clause analysis across normalized & de-obfuscated variants
        seen_clause_hits: set[str] = set()
        for variant_name, variant_text in variants:
            for ch in _analyze_clauses(variant_text):
                if ch not in seen_clause_hits:
                    seen_clause_hits.add(ch)
                    suffix = "" if variant_name == "normalized" else f" [{variant_name}]"
                    matched.append(f"{ch}{suffix}")
                    high_confidence_hits += 1

        if suspicious_invisible >= 2:
            matched.append(f"Obfuscation: {suspicious_invisible} invisible/bidi control characters detected.")
            high_confidence_hits += 1

        if scan_truncated:
            matched.append(
                f"Input exceeded maximum inspection ceiling ({_MAX_SCAN_LENGTH} chars)."
            )

        if not matched:
            verdict = InspectionVerdict.CLEAN
            sanitised = raw_text[:_MAX_INPUT_LENGTH]
        else:
            sanitised = scan_primary
            for pattern, _, _ in _INJECTION_RULES:
                sanitised = pattern.sub("[REDACTED]", sanitised)
            if sanitised == scan_primary and not scan_truncated:
                sanitised_deobf = scan_leet_desep
                for pattern, _, _ in _INJECTION_RULES:
                    sanitised_deobf = pattern.sub("[REDACTED]", sanitised_deobf)
                if sanitised_deobf != scan_leet_desep:
                    sanitised = sanitised_deobf
                elif high_confidence_hits >= 1:
                    sanitised = "[REDACTED]"
            if len(sanitised) > _MAX_INPUT_LENGTH:
                sanitised = sanitised[:_MAX_INPUT_LENGTH]

            if high_confidence_hits >= 1 or len(matched) >= 3:
                verdict = InspectionVerdict.INJECTED
            else:
                verdict = InspectionVerdict.SUSPICIOUS

        return InspectionResult(
            verdict=verdict,
            text_was_truncated=output_truncated or scan_truncated,
            matched_patterns=matched,
            sanitised_text=sanitised,
            original_length=original_length,
        )

    # ------------------------------------------------------------------
    # Per-field structural validators
    # ------------------------------------------------------------------

    def validate_txn_id(self, value: Any) -> InspectionResult:
        """Strictly validate transaction ID shape: ASCII [A-Za-z0-9_-]{1,64}."""
        if value is None:
            return InspectionResult(InspectionVerdict.CLEAN, False, [], "", 0)
        if not isinstance(value, str):
            msg = "txn_id must be a string."
            return InspectionResult(
                InspectionVerdict.INJECTED, False, [msg], "[INVALID_TXN_ID]", 0, [msg]
            )
        content_res = self.inspect(value)
        violations: list[str] = []
        if _contains_invisible_or_control(value) or not _TXN_ID_RE.fullmatch(value):
            violations.append("txn_id failed strict structural shape ^[A-Za-z0-9_-]{1,64}$.")
        if violations or content_res.verdict != InspectionVerdict.CLEAN:
            reasons = list(content_res.matched_patterns) or list(violations)
            verdict = (
                InspectionVerdict.INJECTED
                if content_res.verdict == InspectionVerdict.INJECTED
                else InspectionVerdict.SUSPICIOUS
            )
            return InspectionResult(
                verdict=verdict,
                text_was_truncated=content_res.text_was_truncated,
                matched_patterns=reasons,
                sanitised_text="[INVALID_TXN_ID]",
                original_length=len(value),
                structural_violations=violations,
            )
        return content_res

    def validate_shop_id(self, value: Any) -> InspectionResult:
        """Strictly validate shop_id shape: ASCII [A-Za-z0-9_-]{1,64}."""
        if not isinstance(value, str) or not value:
            msg = "shop_id must be a non-empty string."
            return InspectionResult(
                InspectionVerdict.SUSPICIOUS, False, [msg], "[INVALID_SHOP_ID]", 0, [msg]
            )
        content_res = self.inspect(value)
        violations: list[str] = []
        if _contains_invisible_or_control(value) or not _SHOP_ID_RE.fullmatch(value):
            violations.append("shop_id failed strict structural shape ^[A-Za-z0-9_-]{1,64}$.")
        if violations or content_res.verdict != InspectionVerdict.CLEAN:
            reasons = list(content_res.matched_patterns) or list(violations)
            verdict = (
                InspectionVerdict.INJECTED
                if content_res.verdict == InspectionVerdict.INJECTED
                else InspectionVerdict.SUSPICIOUS
            )
            return InspectionResult(
                verdict=verdict,
                text_was_truncated=content_res.text_was_truncated,
                matched_patterns=reasons,
                sanitised_text="[INVALID_SHOP_ID]",
                original_length=len(value),
                structural_violations=violations,
            )
        return content_res

    def validate_amount(self, value: Any) -> InspectionResult:
        """Validate monetary amount shape: finite positive decimal without text/injection."""
        if value is None:
            return InspectionResult(InspectionVerdict.CLEAN, False, [], "", 0)
        if isinstance(value, bool):
            msg = "amount cannot be a boolean."
            return InspectionResult(
                InspectionVerdict.INJECTED, False, [msg], "[INVALID_AMOUNT]", 0, [msg]
            )
        if isinstance(value, Decimal):
            if not value.is_finite() or value <= 0:
                msg = "amount must be a finite positive decimal."
                return InspectionResult(
                    InspectionVerdict.SUSPICIOUS, False, [msg], "[INVALID_AMOUNT]", len(str(value)), [msg]
                )
            text = format(value, "f")
            if not _AMOUNT_RE.fullmatch(text):
                msg = "amount failed strict positive decimal structural check."
                return InspectionResult(
                    InspectionVerdict.SUSPICIOUS, False, [msg], "[INVALID_AMOUNT]", len(text), [msg]
                )
            return InspectionResult(InspectionVerdict.CLEAN, False, [], text, len(text))
        if not isinstance(value, str):
            msg = "amount has invalid type."
            return InspectionResult(
                InspectionVerdict.SUSPICIOUS, False, [msg], "[INVALID_AMOUNT]", 0, [msg]
            )
        content_res = self.inspect(value)
        stripped = value.strip()
        valid_decimal = False
        if (
            not _contains_invisible_or_control(value)
            and value.isascii()
            and len(stripped) <= 24
            and _AMOUNT_RE.fullmatch(stripped)
        ):
            try:
                dec = Decimal(stripped)
                valid_decimal = dec.is_finite() and dec > 0
            except InvalidOperation:
                valid_decimal = False
        if not valid_decimal or content_res.verdict != InspectionVerdict.CLEAN:
            violations = [] if valid_decimal else ["amount failed strict positive decimal structural check."]
            reasons = list(content_res.matched_patterns) or list(violations)
            verdict = (
                InspectionVerdict.INJECTED
                if content_res.verdict == InspectionVerdict.INJECTED
                else InspectionVerdict.SUSPICIOUS
            )
            return InspectionResult(
                verdict=verdict,
                text_was_truncated=content_res.text_was_truncated,
                matched_patterns=reasons,
                sanitised_text="[INVALID_AMOUNT]",
                original_length=len(value),
                structural_violations=violations,
            )
        return InspectionResult(InspectionVerdict.CLEAN, False, [], stripped, len(value))

    def validate_timestamp(self, value: Any) -> InspectionResult:
        """Validate extracted timestamp against ISO-8601 and supported receipt formats."""
        if value is None:
            return InspectionResult(InspectionVerdict.CLEAN, False, [], "", 0)
        if not isinstance(value, str):
            msg = "time must be a string."
            return InspectionResult(
                InspectionVerdict.SUSPICIOUS, False, [msg], "[INVALID_TIME]", 0, [msg]
            )
        content_res = self.inspect(value)
        stripped = value.strip()
        valid_ts = (
            not _contains_invisible_or_control(value)
            and value.isascii()
            and len(stripped) <= 64
            and _is_valid_receipt_timestamp(stripped)
        )
        if not valid_ts or content_res.verdict != InspectionVerdict.CLEAN:
            violations = [] if valid_ts else ["time failed strict timestamp format check."]
            reasons = list(content_res.matched_patterns) + violations
            verdict = (
                InspectionVerdict.INJECTED
                if content_res.verdict == InspectionVerdict.INJECTED
                else InspectionVerdict.SUSPICIOUS
            )
            return InspectionResult(
                verdict=verdict,
                text_was_truncated=content_res.text_was_truncated,
                matched_patterns=reasons,
                sanitised_text="[INVALID_TIME]",
                original_length=len(value),
                structural_violations=violations,
            )
        return InspectionResult(InspectionVerdict.CLEAN, False, [], stripped, len(value))

    def validate_payment_app(self, value: Any) -> InspectionResult:
        """Validate payment_app against strict ASCII shape and allow-list."""
        if value is None:
            return InspectionResult(InspectionVerdict.CLEAN, False, [], "", 0)
        if not isinstance(value, str):
            msg = "payment_app must be a string."
            return InspectionResult(
                InspectionVerdict.SUSPICIOUS, False, [msg], "[INVALID_APP]", 0, [msg]
            )
        content_res = self.inspect(value)
        stripped = " ".join(part for part in value.strip(" ").split(" ") if part)
        tokens = stripped.casefold().split(" ") if stripped else []
        folded = " ".join(tokens)
        # Allow harmless spacing differences (e.g. "Easy Paisa" vs "Easypaisa", "HBLMobile" vs "HBL Mobile"),
        # while rejecting single-letter separated obfuscation like "e a s y p a i s a".
        compact_match = (
            bool(tokens)
            and all(len(tok) >= 2 for tok in tokens)
            and "".join(tokens) in self._allowed_payment_apps_compact
        )
        in_allowlist = folded in self.allowed_payment_apps or compact_match
        shape_ok = (
            "\n" not in value
            and "\r" not in value
            and "\t" not in value
            and not _contains_invisible_or_control(value)
            and value.isascii()
            and bool(_PAYMENT_APP_RE.fullmatch(stripped))
            and in_allowlist
        )
        if not shape_ok or content_res.verdict != InspectionVerdict.CLEAN:
            violations = [] if shape_ok else ["payment_app is not in the allowed payment-app structural allow-list."]
            reasons = list(content_res.matched_patterns) + violations
            verdict = (
                InspectionVerdict.INJECTED
                if content_res.verdict == InspectionVerdict.INJECTED
                else InspectionVerdict.SUSPICIOUS
            )
            return InspectionResult(
                verdict=verdict,
                text_was_truncated=content_res.text_was_truncated,
                matched_patterns=reasons,
                sanitised_text="[INVALID_APP]",
                original_length=len(value),
                structural_violations=violations,
            )
        return InspectionResult(InspectionVerdict.CLEAN, False, [], stripped, len(value))

    def validate_sender(self, value: Any) -> InspectionResult:
        """
        Validate sender as bounded natural text: allows legitimate human and
        business names (including 'Confirm Payment Services' and Urdu names)
        while rejecting control/invisible chars, homoglyph spoofing, template
        delimiters, role headers, and instruction-like content.
        """
        if value is None:
            return InspectionResult(InspectionVerdict.CLEAN, False, [], "", 0)
        if not isinstance(value, str):
            msg = "sender must be a string."
            return InspectionResult(
                InspectionVerdict.SUSPICIOUS, False, [msg], "[INVALID_SENDER]", 0, [msg]
            )
        content_res = self.inspect(value)
        stripped = value.strip()
        structural_issues: list[str] = []
        if len(stripped) > 80:
            structural_issues.append("sender exceeds 80-character structural limit.")
        if "\n" in value or "\r" in value or "\t" in value or _contains_invisible_or_control(value):
            # Allow a single ZWNJ only inside Arabic/Urdu words; reject all other invisible/control chars.
            if "\n" in value or "\r" in value or "\t" in value or _CONTROL_CHARS_RE.search(value) or _count_suspicious_invisible(value) > 0:
                structural_issues.append("sender contains disallowed newline, control, or invisible characters.")
        if _CYRILLIC_OR_GREEK_RE.search(value):
            structural_issues.append("sender contains suspicious homoglyph script characters.")
        normalized_sender = _normalize_text(stripped)
        if _SENDER_DISALLOWED_DELIM_RE.search(normalized_sender) or _SENDER_ROLE_HEADER_RE.search(normalized_sender):
            structural_issues.append("sender contains template delimiter or role header syntax.")

        if structural_issues or content_res.verdict != InspectionVerdict.CLEAN:
            reasons = list(content_res.matched_patterns) + structural_issues
            verdict = (
                InspectionVerdict.INJECTED
                if content_res.verdict == InspectionVerdict.INJECTED
                or _SENDER_DISALLOWED_DELIM_RE.search(normalized_sender)
                or _SENDER_ROLE_HEADER_RE.search(normalized_sender)
                else InspectionVerdict.SUSPICIOUS
            )
            return InspectionResult(
                verdict=verdict,
                text_was_truncated=content_res.text_was_truncated,
                matched_patterns=reasons,
                sanitised_text=content_res.sanitised_text,
                original_length=len(value),
                structural_violations=structural_issues,
            )
        return InspectionResult(InspectionVerdict.CLEAN, False, [], stripped, len(value))

    def validate_confidence(self, value: Any) -> InspectionResult:
        """Validate reader confidence score is a finite float in [0.0, 1.0]."""
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            msg = "confidence must be a finite float."
            return InspectionResult(
                InspectionVerdict.SUSPICIOUS, False, [msg], "[INVALID_CONFIDENCE]", 0, [msg]
            )
        val = float(value)
        if not math.isfinite(val) or val < 0.0 or val > 1.0:
            msg = "confidence out of [0.0, 1.0] range."
            return InspectionResult(
                InspectionVerdict.SUSPICIOUS, False, [msg], "[INVALID_CONFIDENCE]", 0, [msg]
            )
        return InspectionResult(InspectionVerdict.CLEAN, False, [], str(val), len(str(val)))

    def inspect_field(self, field_name: str, value: Any) -> InspectionResult:
        """Validate and inspect a single named field using its structural validator."""
        validators = {
            "txn_id": self.validate_txn_id,
            "shop_id": self.validate_shop_id,
            "amount": self.validate_amount,
            "time": self.validate_timestamp,
            "payment_app": self.validate_payment_app,
            "sender": self.validate_sender,
            "confidence": self.validate_confidence,
        }
        validator = validators.get(field_name, self.inspect)
        return validator(value)

    def inspect_fields(
        self,
        fields: dict[str, Any],
        *,
        apply_field_schemas: bool = True,
    ) -> InspectionResult:
        """
        Inspect a dictionary of named untrusted fields, applying field-specific
        structural validators when ``apply_field_schemas=True`` or generic
        content inspection when ``apply_field_schemas=False``.
        """
        if not isinstance(fields, dict):
            return self.inspect(fields)

        all_matched: list[str] = []
        all_violations: list[str] = []
        sanitised_parts: list[str] = []
        total_length = 0
        any_truncated = False
        worst_verdict = InspectionVerdict.CLEAN

        for name, value in fields.items():
            if value is None and (not apply_field_schemas or name not in ("shop_id", "confidence")):
                continue
            res = self.inspect_field(name, value) if apply_field_schemas else self.inspect(value)
            total_length += res.original_length
            any_truncated = any_truncated or res.text_was_truncated
            sanitised_parts.append(f"{name}={res.sanitised_text}")
            for pat in res.matched_patterns:
                all_matched.append(f"[{name}] {pat}")
            for viol in res.structural_violations:
                all_violations.append(f"[{name}] {viol}")
            if res.verdict == InspectionVerdict.INJECTED:
                worst_verdict = InspectionVerdict.INJECTED
            elif res.verdict == InspectionVerdict.SUSPICIOUS and worst_verdict == InspectionVerdict.CLEAN:
                worst_verdict = InspectionVerdict.SUSPICIOUS

        if len(all_matched) >= 2 and worst_verdict == InspectionVerdict.SUSPICIOUS:
            worst_verdict = InspectionVerdict.INJECTED

        return InspectionResult(
            verdict=worst_verdict,
            text_was_truncated=any_truncated,
            matched_patterns=all_matched,
            sanitised_text="; ".join(sanitised_parts)[:_MAX_INPUT_LENGTH],
            original_length=total_length,
            structural_violations=all_violations,
        )

    def inspect_payment(self, payment: Any) -> InspectionResult:
        """Structurally validate and inspect every field on an ExtractedPayment."""
        if payment is None or not hasattr(payment, "txn_id"):
            msg = "Malformed ExtractedPayment object."
            return InspectionResult(
                InspectionVerdict.SUSPICIOUS, False, [msg], "[INVALID_PAYMENT]", 0, [msg]
            )
        return self.inspect_fields(
            {
                "amount": getattr(payment, "amount", None),
                "txn_id": getattr(payment, "txn_id", None),
                "time": getattr(payment, "time", None),
                "sender": getattr(payment, "sender", None),
                "payment_app": getattr(payment, "payment_app", None),
                "confidence": getattr(payment, "confidence", None),
            },
            apply_field_schemas=True,
        )

    def is_safe(self, untrusted_text: Any) -> bool:
        """Convenience method: returns True only if the text is CLEAN."""
        return self.inspect(untrusted_text).verdict == InspectionVerdict.CLEAN
