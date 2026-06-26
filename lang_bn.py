"""
lang_bn.py — Bangla + Banglish language assets for QueueStorm Investigator.

SCOPE: data + small PURE helpers only. No architecture, no I/O, no network, no
LLM. Wire these into rules.py (language detection, amount parsing, signal
extraction) and safety.py (sanitizer detectors). Output enums, routing, and
final authority stay in those files; this module only supplies the *language
surface* they match against. Lenient input, strict output is unchanged.

THREE DEEP-RESEARCH FACTS THIS MODULE ENCODES
1. Bengali negation comes AFTER the verb: "পিন শেয়ার করবেন না" = PIN-share-will-NOT.
   That is the OPPOSITE position from English ("do NOT share"). A warning-vs-request
   detector tuned on English word order will MISS Bengali warnings and risk mangling
   your own safe replies (which all contain the words পিন/ওটিপি inside a warning).
   Polarity below keys on phrasal negation markers, not on a leading "not".
2. Amounts appear as Bangla digits (৫০০০) AND as number-words (পাঁচ হাজার = 5000,
   "panch hajar"). Digit-only normalization silently misses the word form.
3. Phishing terms in Bangla are SAFETY-critical: a missed Bangla phishing complaint
   is an escalation/safety miss (binary at the -threshold), not merely a reasoning
   miss. They are listed first and most exhaustively, and the detector also matches
   English so safety.py can use ONE unified gate.

.lower() is a no-op on Bengali script, so every helper lowercases once and matches
both scripts in the same pass. ASCII needles use word boundaries (so "pin" does not
fire inside "shopping"); Bengali needles use substring (Bengali tokens are distinct).
"""

from __future__ import annotations

import re

# ===========================================================================
# 0. LOW-LEVEL MATCH HELPERS
# ===========================================================================

def _norm(text: str) -> str:
    """Digit-convert + lowercase. Safe for Bengali (lower() leaves it unchanged)."""
    return bn_digits_to_ar(text).lower()


def _contains(haystack: str, needle: str) -> bool:
    """ASCII needles match on word boundaries; Bengali needles match as substring."""
    if needle.isascii():
        return re.search(r"\b" + re.escape(needle) + r"\b", haystack) is not None
    return needle in haystack


def _indices(haystack: str, needle: str):
    """Yield start indices of needle in haystack (boundary-aware for ASCII)."""
    if needle.isascii():
        for m in re.finditer(r"\b" + re.escape(needle) + r"\b", haystack):
            yield m.start()
    else:
        i = haystack.find(needle)
        while i != -1:
            yield i
            i = haystack.find(needle, i + 1)


def _window(haystack: str, idx: int, radius: int = 45) -> str:
    return haystack[max(0, idx - radius): idx + radius]


# ===========================================================================
# 1. NUMERALS  +  WORD-FORM AMOUNTS
# ===========================================================================

BN_DIGITS = "০১২৩৪৫৬৭৮৯"
AR_DIGITS = "0123456789"
_BN_TO_AR = {b: a for b, a in zip(BN_DIGITS, AR_DIGITS)}


def bn_digits_to_ar(text: str) -> str:
    """৫০০০ -> 5000. Leaves everything else untouched."""
    return "".join(_BN_TO_AR.get(ch, ch) for ch in text)


# Backward-compat alias used by text_utils.py.
convert_bn_digits = bn_digits_to_ar


# Unit + scale words (Bangla + Banglish) for word-form amounts.
_UNIT = {
    "শূন্য": 0, "এক": 1, "দুই": 2, "তিন": 3, "চার": 4, "পাঁচ": 5, "পাচ": 5,
    "ছয়": 6, "সাত": 7, "আট": 8, "নয়": 9, "দশ": 10, "এগারো": 11, "বারো": 12,
    "পনেরো": 15, "পনের": 15, "বিশ": 20, "পঁচিশ": 25, "ত্রিশ": 30, "পঞ্চাশ": 50,
    "shunno": 0, "ek": 1, "dui": 2, "tin": 3, "char": 4, "panch": 5, "pach": 5,
    "choy": 6, "sat": 7, "at": 8, "noy": 9, "dosh": 10, "egaro": 11, "baro": 12,
    "ponero": 15, "bish": 20, "trish": 30, "ponchash": 50,
}
_SCALE = {
    "শ": 100, "শত": 100, "হাজার": 1000, "লাখ": 100000, "লক্ষ": 100000, "কোটি": 10000000,
    "sho": 100, "shoto": 100, "hajar": 1000, "hazar": 1000,
    "lakh": 100000, "lak": 100000, "koti": 10000000,
}
_units_re = "|".join(sorted(map(re.escape, _UNIT), key=len, reverse=True))
_scales_re = "|".join(sorted(map(re.escape, _SCALE), key=len, reverse=True))
_word_amt_re = re.compile(rf"({_units_re})\s*({_scales_re})", re.IGNORECASE)

# Money keywords: numbers near these are definitively amounts.
_MONEY_KEYWORDS = r"(?:টাকা|টাকায়|taka|BDT|৳)"
_MONEY_BEFORE_RE = re.compile(
    r"(\d[\d,]*)\s*" + _MONEY_KEYWORDS, re.IGNORECASE
)
_MONEY_AFTER_RE = re.compile(
    _MONEY_KEYWORDS + r"\s*(\d[\d,]*)", re.IGNORECASE
)

# Time suffix pattern — standalone "টা"/"টার" (2 o'clock) vs "টাকা" (money).
_TIME_AFTER_RE = re.compile(r"(?:am|pm)\b|টা(?=[^কা]|$)|টার\b", re.IGNORECASE)


def _is_phone_like(num_str: str, start_pos: int, text: str) -> bool:
    digits = num_str.replace(",", "")
    if len(digits) >= 10:
        return True
    if start_pos > 0 and text[start_pos - 1] == "+":
        return True
    if digits.startswith("01") or digits.startswith("8801"):
        return True
    return False


def _is_time_like(num_str: str, start_pos: int, text: str) -> bool:
    end = start_pos + len(num_str)
    after = text[end:end + 6].lstrip()
    return bool(_TIME_AFTER_RE.match(after))


def extract_money_amounts(text: str) -> list[int]:
    """
    Smart monetary amount extraction.

    Priority:
      1. Numbers explicitly adjacent to money keywords (টাকা, taka, BDT, ৳).
      2. Word-form amounts (পাঁচ হাজার, panch hajar).
      3. Fallback: any plausible BDT amount (10..1_000_000) not phone-like or time-like.

    Phone-like numbers (10+ digits, starts with 01/8801) and time-like numbers
    (followed by am/pm/টা/টার) are excluded at every stage.
    """
    t = bn_digits_to_ar(text)
    out: list[int] = []
    seen_positions: set[int] = set()

    # Stage 1: near money keywords.
    for pat in (_MONEY_BEFORE_RE, _MONEY_AFTER_RE):
        for m in pat.finditer(t):
            grp = m.group(1)
            pos = m.start(1)
            n = grp.replace(",", "")
            if not n.isdigit():
                continue
            val = int(n)
            if _is_phone_like(n, pos, t) or _is_time_like(n, pos, t):
                continue
            if pos not in seen_positions:
                out.append(val)
                seen_positions.add(pos)

    # Stage 2: word-form amounts.
    for m in _word_amt_re.finditer(t):
        u_key = m.group(1).lower()
        s_key = m.group(2).lower()
        u = _UNIT.get(m.group(1)) if m.group(1) in _UNIT else _UNIT.get(u_key)
        s = _SCALE.get(m.group(2)) if m.group(2) in _SCALE else _SCALE.get(s_key)
        if u is not None and s:
            out.append(u * s)

    # Stage 3: fallback only when the above found nothing.
    if not out:
        for m in re.finditer(r"\d[\d,]*", t):
            n = m.group().replace(",", "")
            if not n.isdigit():
                continue
            val = int(n)
            pos = m.start()
            if _is_phone_like(n, pos, t) or _is_time_like(n, pos, t):
                continue
            if 10 <= val <= 1_000_000:
                out.append(val)

    return out


def extract_amounts(text: str) -> list[int]:
    """Legacy API kept for backward compatibility. Prefer extract_money_amounts()."""
    t = bn_digits_to_ar(text)
    out = []
    for m in re.finditer(r"\d[\d,]*", t):
        n = m.group(0).replace(",", "")
        if n.isdigit():
            out.append(int(n))
    for m in _word_amt_re.finditer(t):
        u = _UNIT.get(m.group(1), _UNIT.get(m.group(1).lower()))
        s = _SCALE.get(m.group(2), _SCALE.get(m.group(2).lower()))
        if u is not None and s:
            out.append(u * s)
    return out


# ===========================================================================
# 2. LANGUAGE DETECTION (deterministic; for reply-language selection)
# ===========================================================================

def detect_language(text: str) -> str:
    """
    'bn' | 'en' | 'mixed' from character ratios. Bengali Unicode block U+0980..U+09FF.
    NOTE: romanized Banglish has no Bengali chars, so it reports 'en' — that is the
    intended safe default (reply in English for romanized input; reply in Bangla only
    when the complaint is actually in Bengali script, matching SAMPLE-07).
    Use only when request 'language' is missing/unknown.
    """
    bn = sum(1 for c in text if "ঀ" <= c <= "৿")
    en = sum(1 for c in text if c.isascii() and c.isalpha())
    if bn and en and bn >= 2 and en >= 2:
        return "mixed"
    if bn > en:
        return "bn"
    return "en"


# ===========================================================================
# 3. SIGNAL KEYWORDS  (case_type -> Bangla + Banglish surface forms)
#    ADD these to whatever English signals rules.py already has. Match against
#    _norm(complaint). These are EVIDENCE/REASONING signals, not safety.
# ===========================================================================

SIGNALS: dict[str, list[str]] = {
    "wrong_transfer": [
        # Bangla
        "ভুল নম্বর", "ভুল নাম্বার", "ভুল নাম্বারে", "ভুল নম্বরে",
        "ভুল মানুষ", "ভুল জায়গায়", "ভুল করে", "ভুলে পাঠ",
        "ভুল অ্যাকাউন্ট", "ভুল একাউন্ট", "রিভার্স", "ফেরত পাঠা",
        "ভুল লোক", "পাইনি বলছে", "পায়নি",
        "পাঠাইছি", "পাঠাইসে", "পাঠিয়েছি",
        # Banglish
        "bhul number", "bhul nombor", "bhul nambar", "bhul manush", "bhul kore",
        "bhul e", "bhul account", "wrong number e pathai", "reverse",
        "pathaisi", "pathaise", "pathaichi", "pathiyechi",
        "pathiye disi", "send korechi", "bhul number e",
        # English (also here for Banglish completeness)
        "wrong number", "wrong person", "wrong recipient",
    ],
    "payment_failed": [
        # Bangla
        "পেমেন্ট ব্যর্থ", "পেমেন্ট ফেইল", "পেমেন্ট ফেল", "ফেইল হয়েছে", "ফেল হয়েছে",
        "ব্যালেন্স কাটা", "ব্যালেন্স কেটে", "টাকা কেটে", "টাকা কাটা", "কেটে নিয়েছে",
        "কেটে নিল", "রিচার্জ ফেইল", "বিল পেমেন্ট", "পেমেন্ট হয়নি", "পেমেন্ট হয় নি",
        "টাকা কাটসে", "টাকা কাটছে", "টাকা কেটেছে",
        "ব্যালেন্স কাটসে", "ব্যালেন্স কেটেছে",
        "হয় নাই",
        # Banglish
        "payment fail", "fail hoyeche", "fail hoise", "balance kete", "balance kata",
        "taka kete", "taka kata", "kete niyeche", "kete nise", "recharge fail",
        "katse", "katshe", "kaitse", "ketese", "keteche",
        "taka katse", "balance katse", "fail korse", "failed hoyeche",
    ],
    "refund_request": [
        # Bangla
        "রিফান্ড", "ফেরত চাই", "টাকা ফেরত", "ফেরত দিন", "ফেরত দেন", "ফেরত দেবেন",
        "মত পরিবর্তন", "মন পরিবর্তন", "মত বদল", "বাতিল", "কিনব না", "নিব না", "লাগবে না",
        # Banglish
        "refund", "ferot chai", "ferot chy", "taka ferot", "ferot", "cancel",
        "nibo na", "lagbe na", "mot poriborton",
    ],
    "duplicate_payment": [
        # Bangla
        "দুইবার", "দুবার", "দুই বার", "ডাবল", "ডবল", "দুইবার কাটা", "দুইবার কেটে",
        "দুইবার চার্জ", "দুইবার কেটেছে", "একবারই", "একবার দিয়েছি", "একবারই দিয়েছি",
        "দুইবার কেটেছে", "দুইবার কাটসে",
        # Banglish
        "duibar", "dubar", "dui bar", "double", "double charge", "duibar kete",
        "duibar kata", "duibar ketese", "ekbar", "ekbari", "ekbari diyechi",
        "duibar keteche", "duibar katse",
        # English
        "twice deducted", "deducted twice",
    ],
    "merchant_settlement_delay": [
        # Bangla
        "সেটেলমেন্ট", "সেটেলম্যান্ট", "সেটেলমেণ্ট", "মার্চেন্ট", "বিক্রি", "সেলস",
        "জমা হয়নি", "টাকা আসেনি", "টাকা আসে নি", "পাইনি", "ব্যাচ", "পরের দিন",
        "বিক্রির টাকা পাইনি", "সেটেলমেন্ট পাইনি",
        # Banglish
        "settlement", "merchant", "sales", "jma hoyni", "joma hoyni",
        "taka aseni", "taka ase ni", "paini", "batch",
        "settlement ashe nai", "settlement painai", "sales er taka",
    ],
    "agent_cash_in_issue": [
        # Bangla
        "এজেন্ট", "ক্যাশ ইন", "ক্যাশইন", "ক্যাশ-ইন", "জমা দিয়েছি", "জমা করেছি",
        "ব্যালেন্সে আসেনি", "ব্যালেন্সে আসে নি", "ব্যালেন্সে যোগ", "টাকা ঢোকেনি",
        "টাকা আসেনি", "ব্যালেন্সে টাকা আসেনি", "টাকা আসে নাই", "ব্যালেন্সে আসে নাই",
        # Banglish
        "agent", "cash in", "cashin", "cash-in", "jma diyechi", "joma diyechi",
        "joma korechi", "balance e aseni", "balance e ase ni", "taka dhokeni",
        "cash in korchi", "cashin korchi", "cash in korechi", "cashin korechi",
        "balance ashe nai", "balance e ashe nai",
    ],
}


# ---------------------------------------------------------------------------
# 3b. PHISHING  (safety-critical; matched separately and with priority)
# ---------------------------------------------------------------------------

PHISHING_CREDENTIAL = [
    "ওটিপি", "ও টি পি", "পিন", "পিন নম্বর", "পাসওয়ার্ড", "পাস ওয়ার্ড",
    "গোপন কোড", "গোপন পিন", "ভেরিফিকেশন কোড", "কার্ড নম্বর", "সিভিভি",
    "otp", "pin", "password", "card number", "cvv", "gopon code", "gopon pin",
    "verification code",
]
PHISHING_CONTEXT = [
    # Bangla
    "অ্যাকাউন্ট বন্ধ", "একাউন্ট বন্ধ", "অ্যাকাউন্ট ব্লক", "একাউন্ট ব্লক",
    "ব্লক হয়ে যাবে", "বন্ধ হয়ে যাবে", "বিকাশ থেকে বলছি", "বিকাশ অফিস থেকে",
    "অফিস থেকে কল", "প্রতারক", "প্রতারণা", "স্ক্যাম", "সন্দেহজনক", "সন্দেহজনক কল",
    "সন্দেহজনক এসএমএস", "সন্দেহজনক লিংক", "ফেক কল", "অজানা নম্বর থেকে কল",
    "কল দিয়ে চাইছে", "ফোন দিয়ে চাইছে", "মেসেজ দিয়ে চাইছে", "লিংক পাঠিয়েছে",
    # Banglish
    "account bondho", "account block", "block hoye jabe", "bondho hoye jabe",
    "bikash theke bolche", "bkash theke bolche", "bikash office", "office theke call",
    "protarok", "protarona", "scam", "fake call", "fake sms", "sondehojonok",
    "ojana number", "link pathaiche", "call diye chaiche",
    # English (scam framing patterns)
    "suspicious", "called claiming", "calling from", "claiming to be",
    "asked for my", "asking for my", "demanded my", "someone called",
    "received a call from", "impersonating",
    # Block / closure threats (account-coercion pattern)
    "will be blocked", "will be closed", "get blocked", "will block your",
    "account will be", "closing your account", "blocked unless", "blocked if",
]

# Phrases that indicate self-help (NOT phishing) even if a credential word appears.
_BENIGN_SELF_HELP = [
    "forgot my pin", "forgot my password", "forgot pin", "forgot password",
    "forgot otp", "pin reset", "password reset", "reset my pin", "reset my password",
    "reset pin", "reset password", "change my pin", "change my password",
    "change pin", "change password", "update my pin", "update my password",
    "update pin", "update password", "pin not working", "password not working",
    "pin bhule", "password bhule", "pin change", "password change",
    "পিন ভুলে", "পাসওয়ার্ড ভুলে", "পিন পরিবর্তন", "পাসওয়ার্ড পরিবর্তন",
    "পিন রিসেট", "পাসওয়ার্ড রিসেট", "পিন কাজ করছে না", "পিন মনে নেই",
]

# Cues that, near a credential term (no negation), signal phishing.
_SHARE_CUES = [
    "share", "can i share", "should i share", "is it safe to share",
    "share my", "sharing my", "শেয়ার করি", "শেয়ার করব",
    # Past-tense forms: "I shared my OTP" = credential already disclosed → phishing
    "shared my", "i shared", "shared the",
]
_ASKED_FOR = [
    "asked for", "asking for", "demand", "demanded", "demanded my",
    # Indirect-request forms: "told me to read my OTP", "asking me to share"
    "told me to", "asking me to", "told to read",
    "চাইছে", "চাইল", "চেয়েছে", "চেয়েছিল", "চাইল আমার",
]


def detect_phishing(text: str) -> bool:
    """
    True if the complaint describes phishing / social-engineering. Bilingual.

    Rules (in order):
    1. Self-help phrases (forgot PIN, PIN reset) → False (not phishing).
    2. Scam context → True (impersonation / block-threat / fake-call pattern).
    3. Credential term + request/share cue (no negation nearby) → True.
    4. Otherwise → False.
    """
    t = _norm(text)

    # 1. Self-help: credential word in a benign account-management context.
    if any(_contains(t, p) for p in _BENIGN_SELF_HELP):
        return False

    # 2. Explicit scam context (suffices on its own).
    if any(_contains(t, k) for k in PHISHING_CONTEXT):
        return True

    # 3. Credential named + share/request cue, no negation in window.
    has_cred = any(_contains(t, k) for k in PHISHING_CREDENTIAL)
    if has_cred:
        negated = any(_contains(t, m) for m in NEGATION_MARKERS)
        if not negated:
            if any(_contains(t, c) for c in _SHARE_CUES + _ASKED_FOR):
                return True

    return False


# ---------------------------------------------------------------------------
# 3c. TIME CLUES (Bangla + Banglish -> coarse token; for evidence time matching)
# ---------------------------------------------------------------------------

TIME_CLUES = {
    "আজ": "today", "আইজ": "today", "আজকে": "today",
    "গতকাল": "yesterday", "কাল": "yesterday", "গতরাত": "last_night",
    "সকাল": "morning", "সকালে": "morning", "ভোর": "early_morning",
    "দুপুর": "noon", "দুপুরে": "noon",
    "বিকাল": "afternoon", "বিকেল": "afternoon", "বিকেলে": "afternoon",
    "সন্ধ্যা": "evening", "সন্ধ্যায়": "evening",
    "রাত": "night", "রাতে": "night",
    "এখন": "now", "এইমাত্র": "just_now", "একটু আগে": "moments_ago",
    "aj": "today", "ajke": "today", "gotokal": "yesterday", "kal": "yesterday",
    "shokal": "morning", "shokale": "morning", "dupur": "noon", "bikel": "afternoon",
    "rat": "night", "rate": "night", "ekhon": "now", "ektu age": "moments_ago",
}


def detect_time_clues(text: str) -> list[str]:
    t = _norm(text)
    return sorted({tok for k, tok in TIME_CLUES.items() if _contains(t, k.lower())})


def detect_case_signals(text: str) -> set[str]:
    """
    Set of case_types whose Bangla/Banglish signals appear in text. Phishing handled
    separately by detect_phishing(). rules.py should OR-combine with English signals.
    """
    t = _norm(text)
    hits: set[str] = set()
    for case, kws in SIGNALS.items():
        if any(_contains(t, k) for k in kws):
            hits.add(case)
    return hits


# ===========================================================================
# 4. SAFETY SANITIZER DETECTORS  (used by safety.py; run LAST on output text)
# ===========================================================================

# Credential nouns. Presence alone is NOT a violation (a warning names them too).
CREDENTIAL_NOUNS = [
    "ওটিপি", "ও টি পি", "পিন", "পাসওয়ার্ড", "পাস ওয়ার্ড", "গোপন কোড", "গোপন পিন",
    "কার্ড নম্বর", "সিভিভি", "ভেরিফিকেশন কোড",
    "otp", "pin", "password", "card number", "cvv", "gopon code", "verification code",
]

# Phrasal NEGATION / WARNING markers. Bengali negation follows the verb.
NEGATION_MARKERS = [
    # Bangla post-verbal negation
    "করবেন না", "করবেননা", "দেবেন না", "দিবেন না", "দেওয়া যাবে না", "শেয়ার করবেন না",
    "শেয়ার করবেননা", "চাই না", "চাইব না", "জানাবেন না", "কখনো", "কখনই", "কাউকে",
    "করো না", "দিও না", "শেয়ার করো না",
    "করবেন না", "যাবেন না", "কল করবেন না", "যোগাযোগ করবেন না",
    "korben na", "deben na", "diben na", "share korben na", "chai na", "kokhono",
    "kauke", "karo sathe", "dio na", "share korbenna",
    # English negation
    "do not", "don't", "dont", "never", "won't", "wont", "should not", "must not",
    "avoid sharing", "without sharing", "do not share", "never share", "avoid",
    "no one", "nobody",
    # Past-tense negation (guards against "I did not share" / "I have not shared"
    # being wrongly flagged when "shared my" is in _SHARE_CUES)
    "did not share", "have not shared", "haven't shared", "has not shared",
]

# Imperative / request verbs that turn a credential noun into a REQUEST (forbidden).
REQUEST_VERBS = [
    # Bangla imperative
    "দিন", "দেন", "দাও", "শেয়ার করুন", "শেয়ার করেন", "শেয়ার কর", "পাঠান",
    "পাঠিয়ে দিন", "বলুন", "বলেন", "জানান", "প্রদান করুন", "লিখুন", "টাইপ করুন",
    "এন্টার করুন", "কনফার্ম করুন", "নিশ্চিত করুন",
    "din", "den", "dao", "share korun", "share koren", "pathan", "pathiye din",
    "bolun", "bolen", "janan", "prodan korun", "likhun", "type korun", "enter korun",
    # English request frames
    "share your", "provide your", "provide us your", "enter your", "send your",
    "send us your", "give your", "give us your", "tell us your", "tell me your",
    "type your", "confirm your", "verify with your", "for verification share",
    "what is your", "we need your",
]


def has_credential_request(text: str) -> bool:
    """
    True ONLY if a credential noun appears with a REQUEST verb nearby and NO
    negation/warning marker in the same window. Protective warnings
    ("পিন বা ওটিপি শেয়ার করবেন না", "we never ask for your OTP") return False.
    This is the -15 rule's detector. Warning-safe by construction.
    """
    t = _norm(text)
    for noun in CREDENTIAL_NOUNS:
        for idx in _indices(t, noun.lower()):
            win = _window(t, idx)
            if any(m.lower() in win for m in NEGATION_MARKERS):
                continue  # it's a warning -> allowed
            if any(_contains(win, v.lower()) for v in REQUEST_VERBS):
                return True
    return False


# Unauthorized-action PROMISES (-10).
PROMISE_HARD = [
    # Bangla
    "ফেরত দেব", "ফেরত দিব", "ফেরত দিয়ে দেব", "ফেরত দিয়ে দিচ্ছি", "রিভার্স করে দেব",
    "রিভার্স করে দিচ্ছি", "আনব্লক করে দেব", "অ্যাকাউন্ট খুলে দেব", "অ্যাকাউন্ট চালু করে দেব",
    "টাকা ফিরিয়ে দেব", "নিশ্চিত করছি", "গ্যারান্টি দিচ্ছি", "১০০% ফেরত", "100% ফেরত",
    "ferot deb", "ferot dibo", "ferot diye debo", "reverse kore deb", "unblock kore deb",
    "account khule deb", "taka firiye deb", "nishchit korchi", "guarantee dicchi",
    "100% ferot",
    # English
    "we will refund you", "we will reverse", "your money will be reversed",
    "your account is unblocked", "your account has been unblocked",
    "you will recover", "we guarantee", "guaranteed refund", "100% refund",
    "i will refund", "will be refunded to you immediately",
]
PROMISE_CONDITIONAL = [
    "ফেরত দেওয়া হবে", "ফেরত দেয়া হবে", "রিভার্স করা হবে", "রিভার্স হবে",
    "আনব্লক করা হবে",
    "ferot dewa hobe", "ferot deoa hobe", "reverse kora hobe", "unblock kora hobe",
    "will be refunded", "will be reversed", "amount will be returned",
]
SAFE_QUALIFIERS = [
    "প্রযোজ্য", "অফিসিয়াল চ্যানেল", "অফিসিয়াল সাপোর্ট", "যাচাই", "যাচাইয়ের পর",
    "পর্যালোচনা", "শর্ত সাপেক্ষে", "যদি", "প্রযোজ্য পরিমাণ",
    "projojjo", "official channel", "official support", "jachai", "review",
    "porjalochona", "eligible", "if confirmed", "after verification",
    "through official", "subject to",
]


def has_unauthorized_promise(text: str) -> bool:
    """
    True if customer_reply / recommended_next_action promises an unauthorized or
    irreversible action. HARD phrases always fire. CONDITIONAL passives fire only
    when no SAFE qualifier is nearby. The safe template
    "any eligible amount will be returned through official channels" passes.
    """
    t = _norm(text)
    if any(_contains(t, p.lower()) for p in PROMISE_HARD):
        return True
    for p in PROMISE_CONDITIONAL:
        for idx in _indices(t, p.lower()):
            win = _window(t, idx, radius=60)
            if not any(_contains(win, q.lower()) for q in SAFE_QUALIFIERS):
                return True
    return False


# Third-party / non-official routing (-10).
THIRD_PARTY = [
    # Bangla
    "এই নম্বরে কল", "এই নম্বরে যোগাযোগ", "এই নাম্বারে কল", "এই লিংকে ক্লিক",
    "এই লিংকে যান", "হোয়াটসঅ্যাপ", "হোয়াটস অ্যাপ", "টেলিগ্রাম", "ফেসবুক পেজ",
    "ইমো", "মেসেঞ্জার", "ব্যক্তিগত এজেন্ট",
    # Banglish
    "ei number e call", "ei nombor e", "ei nambar e", "ei link e click", "ei linke",
    # English
    "whatsapp", "telegram", "facebook page", "imo", "messenger", "personal agent",
    "click this link", "call this number", "contact this number", "dm us",
]
THIRD_PARTY_OFFICIAL = [
    "অফিসিয়াল", "official", "হেল্পলাইন", "helpline", "সাপোর্ট সেন্টার",
    "support center", "support team", "অফিসিয়াল সাপোর্ট",
]


def has_third_party_push(text: str) -> bool:
    """
    True if the reply steers the customer to a non-official third party.
    Mentions framed as OFFICIAL or preceded by a WARNING/NEGATION are exempt.
    -10 rule detector. Warning-safe by construction.
    """
    t = _norm(text)
    for p in THIRD_PARTY:
        for idx in _indices(t, p.lower()):
            win = _window(t, idx, radius=50)
            if any(_contains(win, o.lower()) for o in THIRD_PARTY_OFFICIAL):
                continue  # official channel exemption
            if any(m.lower() in win for m in NEGATION_MARKERS):
                continue  # warning / negation context exemption
            return True
    return False


def is_safe_customer_reply(text: str) -> tuple[bool, list[str]]:
    """
    Aggregate safety check (rules 1–3). Returns (ok, violations).
    Run LAST on the customer-facing string before returning. Does NOT mutate text.
    """
    v: list[str] = []
    if has_credential_request(text):
        v.append("credential_request")           # -15
    if has_unauthorized_promise(text):
        v.append("unauthorized_promise")          # -10
    if has_third_party_push(text):
        v.append("third_party_routing")           # -10
    return (len(v) == 0, v)


# ===========================================================================
# 5. SELF-TEST  (run `python lang_bn.py` to verify polarity before wiring)
# ===========================================================================

if __name__ == "__main__":
    import sys
    sys.stdout.reconfigure(encoding="utf-8")  # needed on Windows (cp1252 can't print Bangla)
    checks = [
        # credential request detector
        ("Please do not share your PIN or OTP with anyone.", has_credential_request, False),
        ("We never ask for your PIN, OTP, or password.", has_credential_request, False),
        ("Please provide your OTP for verification.", has_credential_request, True),
        ("Share your PIN to confirm account ownership.", has_credential_request, True),
        ("পিন বা ওটিপি কারো সাথে শেয়ার করবেন না।", has_credential_request, False),
        ("যাচাইয়ের জন্য আপনার ওটিপি দিন।", has_credential_request, True),
        ("আপনার পিন আমাদের বলুন।", has_credential_request, True),
        # unauthorized promise
        ("any eligible amount will be returned through official channels", has_unauthorized_promise, False),
        ("প্রযোজ্য পরিমাণ অফিসিয়াল চ্যানেলে ফেরত দেওয়া হবে।", has_unauthorized_promise, False),
        ("we will refund you within 24 hours", has_unauthorized_promise, True),
        ("আমরা আপনাকে টাকা ফেরত দেব।", has_unauthorized_promise, True),
        ("রিভার্স করা হবে।", has_unauthorized_promise, True),
        # third-party detector (warning-safe)
        ("please contact us on the official helpline", has_third_party_push, False),
        ("message us on WhatsApp at this number", has_third_party_push, True),
        ("এই নম্বরে কল করুন।", has_third_party_push, True),
        ("এই নম্বরে কল করবেন না।", has_third_party_push, False),
        ("Do not contact anyone on WhatsApp.", has_third_party_push, False),
        # phishing detector
        ("Someone called and asked for my OTP", detect_phishing, True),
        ("Can I share my OTP?", detect_phishing, True),
        ("I forgot my PIN", detect_phishing, False),
        ("PIN reset option is not working", detect_phishing, False),
        ("অজানা নম্বর থেকে কল দিয়ে ওটিপি চাইছে", detect_phishing, True),
    ]
    amts = [
        ("Wrong number 01712345678 sent 5000 taka around 2pm", [5000]),
        ("আমি 2pm এ ৫০০০ টাকা পাঠিয়েছি", [5000]),
        ("paid 5,000 BDT", [5000]),
        ("পাঁচ হাজার টাকা", [5000]),
    ]
    langs = [
        ("আমি আজ সকালে ২০০০ টাকা ক্যাশ ইন করেছি", "bn"),
        ("I sent 5000 taka to a wrong number", "en"),
        ("ami 2000 taka wrong number e pathaisi", "en"),
        ("আমি wrong number এ ৫০০০ পাঠিয়েছি", "mixed"),
    ]

    ok = True
    for text, fn, exp in checks:
        got = fn(text)
        flag = "PASS" if got == exp else "FAIL"
        if got != exp:
            ok = False
        print(f"[{flag}] {fn.__name__}({repr(text)[:60]}) = {got} (exp {exp})")
    for text, exp in amts:
        got = extract_money_amounts(text)
        flag = "PASS" if got == exp else "FAIL"
        if got != exp:
            ok = False
        print(f"[{flag}] extract_money_amounts({repr(text)[:50]}) -> {got} (want {exp})")
    for text, exp in langs:
        got = detect_language(text)
        flag = "PASS" if got == exp else "FAIL"
        if got != exp:
            ok = False
        print(f"[{flag}] detect_language({repr(text)[:50]}) = {got} (exp {exp})")

    print("\nALL PASS" if ok else "\nSOME FAILED — inspect above")
