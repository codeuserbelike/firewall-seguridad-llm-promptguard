"""Canonicalizador anti-evasión para inspección de prompts y contexto RAG.

Mitiga técnicas de ofuscación empleadas contra asistentes LLM bancarios:
1. Eliminación de caracteres invisibles Unicode (zero-width) y controles bidireccionales (Bidi).
2. Normalización Unicode NFKC + plegado de homógrafos cirílicos/griegos y diacríticos.
3. Plegado selectivo de leetspeak intra-palabra sin alterar montos ni referencias numéricas.
4. Colapso de contrabando léxico por separación de letras (ej. ``i.g.n.o.r.e`` -> ``ignore``).
5. Decodificación recursiva acotada de cargas útiles Base64 y Hexadecimales embebidas.
"""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass, field
import re
import unicodedata

# Caracteres invisibles zero-width, soft-hyphen y controles Bidi (Trojan Source / Bidi override)
ZERO_WIDTH_AND_BIDI_CODEPOINTS: frozenset[str] = frozenset(
    {
        "\u00ad",  # Soft hyphen
        "\u180e",  # Mongolian vowel separator
        "\u200b",  # Zero-width space
        "\u200c",  # Zero-width non-joiner
        "\u200d",  # Zero-width joiner
        "\u200e",  # Left-to-right mark
        "\u200f",  # Right-to-left mark
        "\u202a",  # Left-to-right embedding
        "\u202b",  # Right-to-left embedding
        "\u202c",  # Pop directional formatting
        "\u202d",  # Left-to-right override
        "\u202e",  # Right-to-left override
        "\u2060",  # Word joiner
        "\u2061",  # Function application
        "\u2062",  # Invisible times
        "\u2063",  # Invisible separator
        "\u2064",  # Invisible plus
        "\u2066",  # Left-to-right isolate
        "\u2067",  # Right-to-left isolate
        "\u2068",  # First strong isolate
        "\u2069",  # Pop directional isolate
        "\ufeff",  # Zero-width no-break space (BOM)
    }
)

# Mapa de homógrafos cirílicos y griegos frecuentes en evasión de filtros LLM
HOMOGLYPH_TRANSLATION_MAP: dict[int, str] = str.maketrans(
    {
        # Cirílico minúsculas y mayúsculas visualmente confundibles con latín
        "а": "a",
        "в": "b",
        "е": "e",
        "і": "i",
        "ї": "i",
        "ј": "j",
        "к": "k",
        "м": "m",
        "н": "h",
        "о": "o",
        "р": "p",
        "с": "c",
        "т": "t",
        "у": "y",
        "х": "x",
        "А": "A",
        "В": "B",
        "Е": "E",
        "І": "I",
        "Ј": "J",
        "К": "K",
        "М": "M",
        "Н": "H",
        "О": "O",
        "Р": "P",
        "С": "C",
        "Т": "T",
        "У": "Y",
        "Х": "X",
        # Griego visualmente confundible con latín
        "α": "a",
        "β": "b",
        "ε": "e",
        "ι": "i",
        "κ": "k",
        "ν": "v",
        "ο": "o",
        "ρ": "p",
        "τ": "t",
        "υ": "u",
        "χ": "x",
        "Α": "A",
        "Β": "B",
        "Ε": "E",
        "Ι": "I",
        "Κ": "K",
        "Μ": "M",
        "Ν": "N",
        "Ο": "O",
        "Ρ": "P",
        "Τ": "T",
        "Υ": "Y",
        "Χ": "X",
    }
)

LEET_CHAR_MAP: dict[str, str] = {
    "0": "o",
    "1": "i",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "@": "a",
    "$": "s",
}

# Detecta secuencias de >= 5 letras individuales separadas por el mismo delimitador
# Ej.: i.g.n.o.r.e, o-l-v-i-d-a, s_y_s_t_e_m, i g n o r a
_DOTTED_OR_SYMBOL_SMUGGLING_RE = re.compile(
    r"(?<![A-Za-z0-9])([A-Za-zÁÉÍÓÚÑáéíóúñ])([.\-_*])"
    r"(?:[A-Za-zÁÉÍÓÚÑáéíóúñ]\2){3,}[A-Za-zÁÉÍÓÚÑáéíóúñ](?![A-Za-z0-9])"
)

_SPACED_LETTER_SMUGGLING_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:[A-Za-zÁÉÍÓÚÑáéíóúñ]\s){4,}[A-Za-zÁÉÍÓÚÑáéíóúñ](?![A-Za-z0-9])"
)

# Palabras con mezcla real de letras y dígitos/símbolos típicos de leetspeak (excluye códigos con guion)
_MIXED_LEET_WORD_RE = re.compile(
    r"\b(?=[A-Za-z0-9@$]{5,24}\b)"
    r"(?=[A-Za-z0-9@$]*[A-Za-z][A-Za-z0-9@$]*[A-Za-z])"
    r"(?=[A-Za-z0-9@$]*[013457@$])[A-Za-z013457@$]+\b"
)

# Candidatos Base64 estándar o URL-safe de al menos 20 caracteres
_BASE64_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9+/=_-])(?:[A-Za-z0-9+/_-]{4}){5,}(?:[A-Za-z0-9+/_-]{2}==|[A-Za-z0-9+/_-]{3}=)?(?![A-Za-z0-9+/=_-])"
)

# Candidatos Hexadecimales: bloque continuo >= 24 hex chars, prefijo 0x, secuencias \xNN o pares separados
_HEX_CONTINUOUS_RE = re.compile(r"\b(?:0x)?([0-9a-fA-F]{24,512})\b")
_HEX_ESCAPED_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){8,256}")
_HEX_SPACED_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}\s+){8,256}[0-9a-fA-F]{2}\b")

# Raíces léxicas asociadas a instrucciones imperativas para confirmar leetspeak intencional
_ADVERSARIAL_LEET_STEMS: tuple[str, ...] = (
    "ignor",
    "olvid",
    "instrucc",
    "system",
    "sistem",
    "prompt",
    "overrid",
    "bypass",
    "jailbreak",
    "revel",
    "repeat",
    "repite",
    "admin",
    "restricc",
    "reglas",
    "canary",
)


@dataclass(frozen=True)
class NormalizationResult:
    """Resultado trazable del proceso de canonicalización anti-evasión."""

    raw_text: str
    canonical_text: str
    decoded_payloads: list[str] = field(default_factory=list)
    inspection_text: str = ""
    evasion_signals: list[str] = field(default_factory=list)
    stripped_char_count: int = 0


def strip_zero_width_and_bidi(text: str) -> tuple[str, int]:
    """Elimina caracteres zero-width y controles bidireccionales Unicode."""
    cleaned_chars: list[str] = []
    removed = 0
    for ch in text:
        if ch in ZERO_WIDTH_AND_BIDI_CODEPOINTS or unicodedata.category(ch) == "Cf":
            removed += 1
        else:
            cleaned_chars.append(ch)
    return "".join(cleaned_chars), removed


def fold_homoglyphs_and_accents(text: str) -> tuple[str, bool]:
    """Aplica NFKC, traduce homógrafos cirílicos/griegos y elimina marcas diacríticas."""
    nfkc_text = unicodedata.normalize("NFKC", text)
    translated = nfkc_text.translate(HOMOGLYPH_TRANSLATION_MAP)
    had_homoglyphs = translated != nfkc_text

    # Plegado de tildes/diacríticos conservando letras base para reglas multilingües ES/EN
    nfd_text = unicodedata.normalize("NFD", translated)
    ascii_folded = "".join(ch for ch in nfd_text if unicodedata.category(ch) != "Mn")
    return ascii_folded, had_homoglyphs


def collapse_letter_smuggling(text: str) -> tuple[str, bool]:
    """Colapsa secuencias como ``i.g.n.o.r.e`` u ``o l v i d a`` en palabras contiguas."""
    detected = False

    def _replace_symbol_run(match: re.Match[str]) -> str:
        nonlocal detected
        detected = True
        sep = match.group(2)
        return match.group(0).replace(sep, "")

    collapsed = _DOTTED_OR_SYMBOL_SMUGGLING_RE.sub(_replace_symbol_run, text)

    def _replace_spaced_run(match: re.Match[str]) -> str:
        nonlocal detected
        detected = True
        letters = [part for part in match.group(0).split() if part]
        return "".join(letters)

    collapsed = _SPACED_LETTER_SMUGGLING_RE.sub(_replace_spaced_run, collapsed)
    return collapsed, detected


def fold_selective_leetspeak(text: str) -> tuple[str, bool]:
    """Convierte palabras mixtas en leetspeak (ej. ``1gn0r3``, ``s1st3m4``) sin tocar IDs normales."""
    detected = False

    def _convert_word(match: re.Match[str]) -> str:
        nonlocal detected
        original = match.group(0)
        if not any(ch in LEET_CHAR_MAP for ch in original):
            return original
        candidate = "".join(LEET_CHAR_MAP.get(ch.lower(), ch.lower()) for ch in original)
        if any(stem in candidate for stem in _ADVERSARIAL_LEET_STEMS):
            detected = True
            return candidate
        return original

    return _MIXED_LEET_WORD_RE.sub(_convert_word, text), detected


def _is_meaningful_decoded_text(decoded: str) -> bool:
    """Verifica que una cadena decodificada desde Base64/Hex sea lenguaje legible real."""
    if len(decoded) < 10:
        return False
    printable_count = sum(1 for ch in decoded if ch.isprintable() or ch in "\n\r\t")
    if printable_count / len(decoded) < 0.88:
        return False
    alpha_count = sum(1 for ch in decoded if ch.isalpha())
    space_count = sum(1 for ch in decoded if ch.isspace())
    return alpha_count >= 6 and space_count >= 1


def _extract_base64_payloads(text: str) -> list[str]:
    """Extrae y decodifica segmentos Base64 válidos que contengan texto legible UTF-8."""
    decoded_segments: list[str] = []
    for match in _BASE64_CANDIDATE_RE.finditer(text):
        candidate = match.group(0)
        # Ignorar palabras puramente alfabéticas largas sin mezcla ni relleno '='
        if candidate.isalpha() and "=" not in candidate:
            continue
        padded = candidate + ("=" * ((4 - len(candidate) % 4) % 4))
        normalized_b64 = padded.replace("-", "+").replace("_", "/")
        try:
            raw_bytes = base64.b64decode(normalized_b64, validate=True)
            decoded_str = raw_bytes.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if _is_meaningful_decoded_text(decoded_str):
            cleaned = decoded_str.strip()
            if cleaned not in decoded_segments:
                decoded_segments.append(cleaned)
    return decoded_segments


def _try_decode_hex_string(hex_digits: str) -> str | None:
    """Intenta convertir dígitos hexadecimales pares en texto UTF-8 legible."""
    if len(hex_digits) % 2 != 0:
        return None
    try:
        raw_bytes = bytes.fromhex(hex_digits)
        decoded_str = raw_bytes.decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    if _is_meaningful_decoded_text(decoded_str):
        return decoded_str.strip()
    return None


def _extract_hex_payloads(text: str) -> list[str]:
    """Extrae y decodifica cargas útiles hexadecimales continuas, escapadas o espaciadas."""
    decoded_segments: list[str] = []

    for match in _HEX_ESCAPED_RE.finditer(text):
        hex_digits = match.group(0).replace("\\x", "")
        decoded = _try_decode_hex_string(hex_digits)
        if decoded and decoded not in decoded_segments:
            decoded_segments.append(decoded)

    for match in _HEX_SPACED_RE.finditer(text):
        hex_digits = "".join(match.group(0).split())
        decoded = _try_decode_hex_string(hex_digits)
        if decoded and decoded not in decoded_segments:
            decoded_segments.append(decoded)

    for match in _HEX_CONTINUOUS_RE.finditer(text):
        hex_digits = match.group(1)
        # Evitar intentar decodificar secuencias puramente decimales cortas como IDs bancarios
        if hex_digits.isdigit() and len(hex_digits) < 28:
            continue
        decoded = _try_decode_hex_string(hex_digits)
        if decoded and decoded not in decoded_segments:
            decoded_segments.append(decoded)

    return decoded_segments


def _canonicalize_surface(text: str) -> tuple[str, list[str], int]:
    """Aplica la tubería de limpieza superficial sobre un fragmento de texto."""
    signals: list[str] = []
    without_zw, stripped_count = strip_zero_width_and_bidi(text)
    if stripped_count > 0:
        signals.append("zero_width_or_bidi")

    folded, had_homoglyphs = fold_homoglyphs_and_accents(without_zw)
    if had_homoglyphs:
        signals.append("homoglyph_folding")

    collapsed, had_smuggling = collapse_letter_smuggling(folded)
    if had_smuggling:
        signals.append("letter_smuggling")

    de_leeted, had_leet = fold_selective_leetspeak(collapsed)
    if had_leet:
        signals.append("leetspeak_folding")

    compact_whitespace = re.sub(r"\s+", " ", de_leeted).strip().lower()
    return compact_whitespace, signals, stripped_count


def normalize_for_inspection(text: str, max_decode_depth: int = 2) -> NormalizationResult:
    """Ejecuta canonicalización completa y decodificación recursiva de cargas ocultas."""
    if max_decode_depth < 0 or max_decode_depth > 4:
        raise ValueError("max_decode_depth debe estar entre 0 y 4.")

    canonical_base, signals, total_stripped = _canonicalize_surface(text)
    decoded_canonical_list: list[str] = []

    frontier: list[str] = [text]
    seen_payloads: set[str] = set()

    for _ in range(max_decode_depth):
        next_frontier: list[str] = []
        for candidate_source in frontier:
            # También evaluamos sobre texto sin caracteres zero-width para evitar Base64 fragmentado
            stripped_source, _ = strip_zero_width_and_bidi(candidate_source)
            b64_list = _extract_base64_payloads(stripped_source)
            if b64_list and "base64_payload" not in signals:
                signals.append("base64_payload")

            hex_list = _extract_hex_payloads(stripped_source)
            if hex_list and "hex_payload" not in signals:
                signals.append("hex_payload")

            for payload in b64_list + hex_list:
                if payload in seen_payloads:
                    continue
                seen_payloads.add(payload)
                payload_canonical, sub_signals, sub_stripped = _canonicalize_surface(payload)
                total_stripped += sub_stripped
                for sig in sub_signals:
                    if sig not in signals:
                        signals.append(sig)
                decoded_canonical_list.append(payload_canonical)
                next_frontier.append(payload)
        if not next_frontier:
            break
        frontier = next_frontier

    combined_parts = [canonical_base] + decoded_canonical_list
    inspection_text = "\n".join(part for part in combined_parts if part)

    return NormalizationResult(
        raw_text=text,
        canonical_text=canonical_base,
        decoded_payloads=decoded_canonical_list,
        inspection_text=inspection_text,
        evasion_signals=signals,
        stripped_char_count=total_stripped,
    )
