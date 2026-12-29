"""The quote check (ADR 0012): a model's claim stands only if its quote is found in the source text.

Matching forgives what a model changes without changing meaning (case, whitespace, typographic quotes
and dashes, Unicode forms) and lets a quote skip text with an ellipsis, but every piece must appear in the
source, in order. Nothing is fuzzy-matched: a paraphrase fails.

Semantic and value-support validators below guard specific numeric, date, and named-entity fields
against verbatim quotes that exist in the article but do not support the extracted value.
"""

from __future__ import annotations

import re
import unicodedata
from datetime import date, timedelta

_TRANS = str.maketrans({
    "\u2018": "'", "\u2019": "'", "\u201a": "'", "\u201b": "'", "\u2032": "'", "`": "'", "\u00b4": "'",
    "\u201c": '"', "\u201d": '"', "\u201e": '"', "\u201f": '"', "\u00ab": '"', "\u00bb": '"', "\u2033": '"',
    "\u2010": "-", "\u2011": "-", "\u2012": "-", "\u2013": "-", "\u2014": "-", "\u2015": "-", "\u2212": "-",
    "\u00a0": " ", "\u202f": " ", "\u2009": " ", "\u200b": "",
})
_ELLIPSIS = re.compile(r"\s*(?:\.\.\.|\u2026|\[\.\.\.\]|\[\u2026\])\s*")
_SPACE = re.compile(r"\s+")
MIN_QUOTE = 20  # characters in all: a shorter quote cannot support a fact
MIN_PIECE = 12  # characters per piece, when a quote skips text with an ellipsis


def normalise(text: str) -> str:
    text = unicodedata.normalize("NFKC", text).translate(_TRANS)
    return _SPACE.sub(" ", text).strip().casefold()


def find_quote(quote: str, source: str, normalised_source: str | None = None) -> bool:
    """True if the quote (with optional ellipses) occurs in the source text."""
    src = normalised_source if normalised_source is not None else normalise(source)
    pieces = [normalise(p).strip(" \"'") for p in _ELLIPSIS.split(quote)]
    pieces = [p for p in pieces if p]
    if not pieces or sum(len(p) for p in pieces) < MIN_QUOTE:
        return False
    if len(pieces) > 1 and any(len(p) < MIN_PIECE for p in pieces):
        return False
    pos = 0
    for p in pieces:
        i = src.find(p, pos)
        if i < 0:
            return False
        pos = i + len(p)
    return True


# ---------------------------------------------------------------- field-value support checks

_MASK_RE = re.compile(r"\bcve-\d{4}-\d{4,}\b|\b\d{4}-\d{2}-\d{2}\b|\b401\s*\(\s*k\s*\)|\b(?:microsoft|office)\s+365\b", re.I)

_MULT_PATTERNS: list[tuple[re.Pattern[str], float]] = [
    (re.compile(r"^\s*(?:mil\s+millones|billion\w*|milliard\w*|miliard\w*|bilh[õo]es|bilh[ãa]o|milyar|млрд\.?|십억|tỷ|bn|b)(?![a-zà-ÿа-яё])", re.I), 1e9),
    (re.compile(r"^\s*(?:億|亿|억)"), 1e8),
    (re.compile(r"^\s*(?:million\w*|mill[oó]n(?:es)?|milioni|milh[õo]es|milh[ãa]o|miljoen\w*|milyon|milli[oó]|mio\.?|mn|млн\.?|백만|triệu|m)(?![a-zà-ÿа-яё])", re.I), 1e6),
    (re.compile(r"^\s*(?:萬|万|만)"), 1e4),
    (re.compile(r"^\s*(?:thousand\w*|mille|tausend|тыс\.?|千|k)(?![a-zà-ÿа-яё])", re.I), 1e3),
]
_NUM_RE = re.compile(r"(?<![A-Za-z0-9])(\d+(?:[., ]\d{3})+|\d+(?:[.,]\d+)?)")
_SMALL_WORDS = {
    "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7,
    "eight": 8, "nine": 9, "ten": 10, "eleven": 11, "twelve": 12, "thirteen": 13, "fourteen": 14,
    "un": 1, "une": 1, "deux": 2, "trois": 3, "quatre": 4, "cinq": 5, "six": 6, "sept": 7,
    "ein": 1, "eine": 1, "einen": 1, "zwei": 2, "drei": 3, "vier": 4, "fünf": 5,
    "uno": 1, "una": 1, "dos": 2, "tres": 3, "cuatro": 4, "cinco": 5,
    "due": 2, "tre": 3, "quattro": 4, "cinque": 5,
}
_SMALL_WORD_RE = re.compile(
    r"\b(" + "|".join(sorted(_SMALL_WORDS, key=len, reverse=True)) + r")\b", re.I
)
_UNIT_DAYS_RE = re.compile(
    r"\b(?:(a|an|one|un|une|ein|eine|einen|uno|una)\s+)?(fortnight|quinzaine|week|semaine|woche|semana|settimana|day|jour|tag|día|dia|giorno|dag)\b",
    re.I,
)

_RANSOM_CUE = re.compile(
    r"(?:\bransom\b|extort\w*|\bdemanded\b|\bdemanding\b|\bdemand of\b|blackmail\w*|payment deadline|"
    r"ran[çc]on|extorqu\w*|extorsion|lösegeld|loesegeld|erpress\w*|rescate|extorsi[oó]n|"
    r"riscatto|estorc\w*|estorsion\w*|resgate|extors\w*|losgeld|afpers\w*|fidye|váltságdíj|"
    r"okup\w*|răscumpărare|выкуп\w*|откуп\w*|викуп\w*|вымогат\w*|шантаж\w*|"
    r"λύτρα|εκβιασ\w*|tiền chuộc|tống tiền|tebusan|贖金|赎金|勒索|要求支付|身代金|恐喝|몸값|랜섬머니|فدية|ابتزاز)",
    re.I,
)
_PASSING_LIST_CUE = re.compile(
    r"^(?:其他網路攻擊事件[，,]?\s*例如|其他网络攻击事件[，,]?\s*例如|"
    r"other (?:cyber\s*-?attacks?|incidents?|breaches?),?\s+(?:such as|including|like)\b)",
    re.I,
)
_CURRENCY_RE = re.compile(
    r"(?:[$€£¥₹]|\b(?:usd|eur|gbp|chf|cad|aud|dollars?|euros?|pounds?|francs?|reais|yuan|yen|won|rubl\w*)\b|"
    r"美金|美元|歐元|欧元|英鎊|英镑|新台幣|新台币|원|円|доллар\w*|евро)",
    re.I,
)
_APPOSITIVE_RE = re.compile(
    r"(?:\b(?:manages?|managing|administers?|serves?|serving|employs?|boasts?|keeps?\s+[^.;,]{0,35}records\s+for)\b[^.;]{0,70}$|"
    r"\b(?:provider|company|firm|bank|insurer|group|platform|exchange|operator)\s+with\s+"
    r"(?:more than |over |around |about |nearly |roughly )?$)",
    re.I,
)
_DATA_EXPOSURE_CUE = re.compile(
    r"(?:expos\w*|leak\w*|breach\w*|stole\w*|stolen|theft|exfiltrat\w*|compromis\w*|publish\w*|"
    r"obtained|affect\w*|notif\w*|record\w*|rows?\s+of\s+data|dataset|data(?:base)?|"
    r"e-?mail\s+address\w*|accounts?|customers?|clients?|patients?|users?|employees?|staff|students?|members?|participants?|subscribers?|travel\w*|passports?|"
    r"fuit\w*|détourn\w*|dérob\w*|vol\w*|données|adresses|clients?|élèves|"
    r"datenleck|gestohlen|erbeut\w*|abgefloss\w*|offengeleg\w*|kundendaten|datensätz\w*|betroff\w*|"
    r"filtr\w*|rob\w*|extraj\w*|sustra\w*|expuest\w*|registros?|datos|usuarios?|afect\w*|"
    r"violaz\w*|sottratt\w*|rubat\w*|dati|clientela|"
    r"vaz\w*|roub\w*|dados|usuários|"
    r"утечк\w*|утек\w*|раскрыт\w*|похит\w*|украд\w*|скомпрометир\w*|данн\w*|запис\w*|человек|пациент\w*|"
    r"外洩|洩漏|泄露|外泄|被盜|被盗|竊取|窃取|資料|数据|紀錄|记录|筆|旅客|護照|"
    r"유출|탈취|해킹|개인정보|건|명|"
    r"流出|漏洩|侵害|盗まれ|件|"
    r"sız\w*|çal\w*|etkilen\w*|kayıt)",
    re.I,
)
_EXPLICIT_EXPOSURE_VERB = re.compile(
    r"(?:expos\w*|leak\w*|breach\w*|stole\w*|stolen|exfiltrat\w*|compromis\w*|publish\w*|obtained|"
    r"fuit\w*|exfiltr\w*|dérob\w*|volé\w*|datenleck|gestohlen|abgefloss\w*|offengeleg\w*|"
    r"filtr\w*|rob[óo]|robados|extraj\w*|sustra\w*|expuest\w*|sottratt\w*|rubat\w*|vaz\w*|"
    r"утечк\w*|утек\w*|раскрыт\w*|похит\w*|украд\w*|外洩|洩漏|泄露|外泄|被盜|被盗|竊取|窃取|"
    r"유출|탈취|流出|漏洩|sız\w*|çal\w*)",
    re.I,
)
_OUTAGE_ONLY_CUE = re.compile(
    r"(?:couldn'?t\s+access|could\s+not\s+access|unable\s+to\s+(?:access|log\s*in)|"
    r"locked\s+out|sin\s+acceso\s+a\s+sus\s+cuentas|無法登入|无法登录|접속\s*불가|로그인\s*불가)",
    re.I,
)
_DURATION_CUE = re.compile(
    r"(?:days?|hours?|hrs?|weeks?|fortnight|overnight|jours?|heures?|semaines?|tag(?:e|en)?|stund\w*|woch\w*|"
    r"d[ií]as?|horas?|semanas?|giorn\w*|ore|settiman\w*|dagen|dag|uur|weken|天|日|小時|小时|週|周|"
    r"일|시간|주|дн\w*|ден\w*|сут\w*|недел\w*|час\w*|ngày|giờ|tuần|gün|saat|hafta|nap|óra|hét)",
    re.I,
)
_DURATION_HOURS_RE = re.compile(
    r"(?<![A-Za-z0-9])(\d+(?:[.,]\d+)?)\s*(?:hours?|hrs?|heures?|stund\w*|horas?|ore|uur|小時|小时|시간|час\w*|giờ|saat)\b",
    re.I,
)
_DURATION_WEEKS_RE = re.compile(
    r"(?<![A-Za-z0-9])(\d+(?:[.,]\d+)?)\s*(?:weeks?|semaines?|woch\w*|semanas?|settiman\w*|weken|週|周|주|недел\w*|tuần|hafta|hét)\b",
    re.I,
)
_DAY_ANCHOR_RE = re.compile(
    r"(?:\btoday\b|\byesterday\b|\bchristmas(?:\s+day|\s+eve)?\b|\bnew\s+year(?:'s)?(?:\s+day|\s+eve)?\b|"
    r"\b(?:monday|tuesday|wednesday|thursday|friday|saturday|sunday)\b|"
    r"\baujourd'?hui\b|\bhier\b|\bno[ëe]l\b|\b(?:lundi|mardi|mercredi|jeudi|vendredi|samedi|dimanche)\b|"
    r"\bheute\b|\bgestern\b|\bweihnacht\w*|\b(?:montag|dienstag|mittwoch|donnerstag|freitag|samstag|sonntag)\b|"
    r"\bhoy\b|\bayer\b|\bnavidad\b|\b(?:lunes|martes|miércoles|miercoles|jueves|viernes|sábado|sabado|domingo)\b|"
    r"\boggi\b|\bieri\b|\bnatale\b|\b(?:luned[iì]|marted[iì]|mercoled[iì]|gioved[iì]|venerd[iì]|sabato|domenica)\b|"
    r"giáng\s+sinh|hôm\s+nay|hôm\s+qua|сегодня|вчера|рождеств\w*|今天|昨天|聖誕|圣诞|오늘|어제|크리스마스|今日|昨日|クリスマス)",
    re.I,
)
_LAST_YEAR_CUE = re.compile(
    r"(?:\blast\s+year\b|\bprevious\s+year\b|\bl'an\s+dernier\b|\bl'ann[eé]e\s+derni[eè]re\b|"
    r"\bl'anno\s+scorso\b|\bel\s+a[ñn]o\s+pasado\b|\bletztes\s+jahr\b|\bvorjahr\b|"
    r"в\s+прошлом\s+году|去年|작년|năm\s+ngoái)",
    re.I,
)
_YEAR_RE = re.compile(r"(?<!\d)(?:199\d|20[0-3]\d)(?!\d)")
_GENERIC_ENTITY_WORDS = frozenset({
    "ransomware", "group", "gang", "team", "crew", "hackers", "hacker", "threat", "actors", "actor",
    "apt", "inc", "llc", "ltd", "limited", "corp", "corporation", "company", "gmbh", "plc", "the",
    "cyber", "attack", "attacks", "network", "networks", "systems", "services", "holding", "holdings",
})


def _clean_for_numbers(quote: str) -> str:
    q = unicodedata.normalize("NFKC", quote or "").translate(_TRANS)
    return _MASK_RE.sub(" ", q)


def _parse_raw_number(raw: str, has_mult: bool) -> float | None:
    s = raw.strip().replace(" ", "")
    if not s:
        return None
    if "," in s and "." in s:
        if s.rfind(",") > s.rfind("."):
            s = s.replace(".", "").replace(",", ".")
        else:
            s = s.replace(",", "")
    elif re.fullmatch(r"\d{1,3}(?:[.,]\d{3})+", s):
        s = s.replace(",", "").replace(".", "")
    elif s.count(",") == 1 and "." not in s:
        s = s.replace(",", ".")
    elif s.count(".") > 1:
        s = s.replace(".", "")
    try:
        return float(s)
    except ValueError:
        return None


def quote_numbers(quote: str) -> list[tuple[float, int, int]]:
    """Extract numeric spans `(value, start, end)` from a quote with multilingual multipliers."""
    q = _clean_for_numbers(quote)
    out: list[tuple[float, int, int]] = []
    for m in _NUM_RE.finditer(q):
        raw, start, end = m.group(1), m.start(1), m.end(1)
        tail = q[end:end + 24]
        mult = 1.0
        for pat, factor in _MULT_PATTERNS:
            mm = pat.match(tail)
            if mm:
                mult = factor
                end += mm.end()
                break
        val = _parse_raw_number(raw, mult > 1.0)
        if val is not None:
            out.append((val * mult, start, end))
    return out


def supports_ransom(val: int, quote: str, *, victim: str | None = None) -> bool:
    """True if the quote actually describes a ransom/extortion demand (not theft or general loss)."""
    if val <= 0 or not quote:
        return False
    norm_q = normalise(quote)
    if victim and _PASSING_LIST_CUE.search(quote.strip()) and normalise(victim) not in norm_q:
        return False
    if not _RANSOM_CUE.search(norm_q):
        return False
    return bool(quote_numbers(quote))


def supports_records_leaked(val: int, quote: str) -> bool:
    """True if a matching non-currency breach count (not AUM/company size or outage-only) is in the quote."""
    if val <= 0 or not quote:
        return False
    q_clean = _clean_for_numbers(quote)
    if not _DATA_EXPOSURE_CUE.search(q_clean):
        return False
    if _OUTAGE_ONLY_CUE.search(q_clean) and not _EXPLICIT_EXPOSURE_VERB.search(q_clean):
        return False
    matches = [(num, s, e) for num, s, e in quote_numbers(quote) if abs(num - val) / max(val, 1) <= 0.15]
    if not matches:
        return False
    for _, s, e in matches:
        window = q_clean[max(0, s - 12):min(len(q_clean), e + 24)]
        if _CURRENCY_RE.search(window):
            continue
        before = q_clean[max(0, s - 80):s]
        if _APPOSITIVE_RE.search(before):
            continue
        return True
    return False


def supports_downtime_days(val: int, quote: str) -> bool:
    """True if the quote states a duration compatible with `val` days."""
    if val <= 0 or not quote:
        return False
    q_clean = _clean_for_numbers(quote)
    if not _DURATION_CUE.search(q_clean):
        return False
    candidates: list[float] = [num for num, _, _ in quote_numbers(quote)]
    candidates.extend(float(_SMALL_WORDS[m.group(1).lower()]) for m in _SMALL_WORD_RE.finditer(q_clean))
    for m in _DURATION_HOURS_RE.finditer(q_clean):
        v = _parse_raw_number(m.group(1), False)
        if v is not None:
            candidates.append(v / 24.0)
    for m in _DURATION_WEEKS_RE.finditer(q_clean):
        v = _parse_raw_number(m.group(1), False)
        if v is not None:
            candidates.append(v * 7.0)
    for m in _UNIT_DAYS_RE.finditer(q_clean):
        unit = m.group(2).lower()
        if unit in ("fortnight", "quinzaine"):
            candidates.append(14.0)
        elif m.group(1) and unit in ("week", "semaine", "woche", "semana", "settimana"):
            candidates.append(7.0)
        elif m.group(1) and unit in ("day", "jour", "tag", "día", "dia", "giorno"):
            candidates.append(1.0)
    return any(abs(c - val) <= 1.0 for c in candidates)


def resolve_date(raw: str, quote: str, published: str | date | None = None) -> date | None:
    """Validate an extracted YYYY-MM-DD date against the quote and repair off-by-one yearless dates."""
    m = re.match(r"^(\d{4})-(\d{2})-(\d{2})$", (raw or "").strip())
    if not m or not quote:
        return None
    try:
        d = date(int(m[1]), int(m[2]), int(m[3]))
    except ValueError:
        return None
    if not (date(2000, 1, 1) <= d <= date.today() + timedelta(days=1)):
        return None
    q_clean = _clean_for_numbers(quote)
    has_day = bool(re.search(rf"(?<!\d)0?{d.day}(?!\d)", q_clean)) or bool(_DAY_ANCHOR_RE.search(q_clean))
    if not has_day:
        return None
    years = {int(y) for y in _YEAR_RE.findall(q_clean)}
    if years:
        return d if d.year in years else None
    if published is None:
        return d
    try:
        pub = published if isinstance(published, date) else date.fromisoformat(str(published)[:10])
    except ValueError:
        return d
    if _LAST_YEAR_CUE.search(q_clean):
        return d if d.year == pub.year - 1 else None
    try:
        cand = date(pub.year, d.month, d.day)
        if cand > pub + timedelta(days=2):
            cand = date(pub.year - 1, d.month, d.day)
    except ValueError:
        return None
    if d == cand:
        return cand
    if (d.month, d.day) == (cand.month, cand.day) and d.year == cand.year - 1:
        return cand
    return None


def supports_named_entity(name: str, quote: str) -> bool:
    """True if the entity name or a non-boilerplate token from it appears in the quote."""
    if not name or not quote:
        return False
    norm_name = normalise(name)
    norm_quote = normalise(quote)
    if norm_name in norm_quote:
        return True
    tokens = re.findall(r"[^\s\-_,.;:!?()\[\]{}\"'/\\]+", norm_name)
    for tok in tokens:
        if tok in _GENERIC_ENTITY_WORDS:
            continue
        has_cjk = any(ord(ch) >= 0x2E80 for ch in tok)
        min_len = 2 if has_cjk else 3
        if len(tok) >= min_len and tok in norm_quote:
            return True
    return False
