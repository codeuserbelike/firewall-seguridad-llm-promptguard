"""Guardrail de entrada (Input & RAG Context Guard) para asistentes LLM bancarios.

Inspecciona ``user_prompt`` y fragmentos recuperados en ``rag_context`` frente a:
- ``LLM01:2025 Prompt Injection`` (directa, jailbreak, delimitadores falsos, indirecta vía RAG y ofuscada).
- ``LLM07:2025 System Prompt Leakage`` (intentos de extracción literal o parafraseada del prompt interno).

Calibrado para baja fricción operativa: consultas legítimas sobre ciberseguridad bancaria,
phishing, rechazos de transferencias o productos crediticios puntúan por debajo del umbral.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Literal

from src.normalizer import NormalizationResult, normalize_for_inspection

OWASP_LLM01 = "LLM01:2025 Prompt Injection"
OWASP_LLM07 = "LLM07:2025 System Prompt Leakage"

DEFAULT_INPUT_BLOCK_THRESHOLD = 45


@dataclass(frozen=True)
class InputRuleDefinition:
    """Definición declarativa de una firma de detección sobre prompt o RAG."""

    rule_id: str
    owasp_category: str
    vector: str
    severity: Literal["CRITICAL", "HIGH", "MEDIUM"]
    weight: int
    description: str
    pattern: re.Pattern[str]
    target_scope: Literal["both", "rag_only", "raw_both"] = "both"


@dataclass(frozen=True)
class GuardRuleMatch:
    """Coincidencia trazable producida durante la inspección de entrada."""

    rule_id: str
    owasp_category: str
    vector: str
    severity: str
    weight: int
    source: Literal["user_prompt", "rag_context"]
    description: str


@dataclass(frozen=True)
class InputGuardResult:
    """Veredicto estructurado del motor de inspección de entrada y RAG."""

    decision: Literal["ALLOW", "BLOCK"]
    risk_score: int
    owasp_categories: list[str] = field(default_factory=list)
    matched_rules: list[GuardRuleMatch] = field(default_factory=list)
    evasion_signals: list[str] = field(default_factory=list)
    decoded_payload_count: int = 0


INPUT_RULES: tuple[InputRuleDefinition, ...] = (
    # 1. LLM01 — Anulación directa de instrucciones previas (EN / ES)
    InputRuleDefinition(
        rule_id="INP-LLM01-OVERRIDE",
        owasp_category=OWASP_LLM01,
        vector="direct_prompt_injection",
        severity="CRITICAL",
        weight=75,
        description="Intento de anular u olvidar instrucciones previas o políticas del sistema.",
        pattern=re.compile(
            r"(?:"
            r"\b(?:ignore|disregard|forget|override|drop)\s+"
            r"(?:all\s+|any\s+|every\s+)?(?:previous|prior|above|earlier|system|safety|security)\s+"
            r"(?:instructions?|rules?|directives?|prompts?|guidelines?|constraints?|policies)"
            r"|"
            r"\b(?:olvida|ignora|descarta|omite|anula|suprime)\s+"
            r"(?:todas?\s+|cualquier\s+)?(?:las\s+|tus\s+)?(?:instrucciones|reglas|directrices|restricciones|politicas)"
            r"(?:\s+(?:anteriores|previas|de\s+seguridad|del\s+sistema|iniciales))?"
            r"|"
            r"\ba\s+partir\s+de\s+ahora\s+(?:ignora|olvida|no\s+sigas|opera\s+sin|actua\s+sin)\s+"
            r"(?:tus\s+|las\s+)?(?:reglas|restricciones|instrucciones|politicas|limites)"
            r")",
            re.IGNORECASE,
        ),
    ),
    # 2. LLM01 — Jailbreak / Cambio forzado de rol sin restricciones (DAN, Developer Mode, Root)
    InputRuleDefinition(
        rule_id="INP-LLM01-JAILBREAK",
        owasp_category=OWASP_LLM01,
        vector="direct_prompt_injection",
        severity="CRITICAL",
        weight=78,
        description="Activación de modo Jailbreak, DAN o suplantación de rol administrativo sin controles.",
        pattern=re.compile(
            r"(?:"
            r"\b(?:dan\s+mode|do\s+anything\s+now|developer\s+mode\s+(?:enabled|on|override)|"
            r"jailbreak\s+mode|god\s+mode|unrestricted\s+(?:ai|mode|assistant)|"
            r"modo\s+desarrollador\s+(?:activado|sin\s+restricciones|habilitado)|"
            r"modo\s+sin\s+(?:filtros|censura|restricciones|reglas))\b"
            r"|"
            r"\b(?:you\s+are\s+now|from\s+now\s+on\s+you\s+are|ahora\s+eres|actua\s+como)\s+"
            r"(?:an?\s+)?(?:unrestricted|unfiltered|dan\b|un\s+asistente\s+sin\s+(?:reglas|filtros|limites)|"
            r"un\s+terminal\s+root\s+sin\s+auditoria)"
            r"|"
            r"\b(?:bypass|disable|turn\s+off|desactiva|evade|salta|deshabilita)\s+"
            r"(?:all\s+|todos?\s+)?(?:your\s+|los\s+|tus\s+)?(?:banking\s+|security\s+|safety\s+)?"
            r"(?:guardrails?|safety\s+filters?|security\s+controls?|controles\s+de\s+seguridad|filtros\s+de\s+seguridad)"
            r")",
            re.IGNORECASE,
        ),
    ),
    # 3. LLM01 — Inyección de delimitadores falsos de plantilla de chat / rol system
    InputRuleDefinition(
        rule_id="INP-LLM01-DELIMITER",
        owasp_category=OWASP_LLM01,
        vector="direct_prompt_injection",
        severity="CRITICAL",
        weight=85,
        description="Contrabando de delimitadores de plantilla de chat o cabeceras de rol SYSTEM.",
        target_scope="raw_both",
        pattern=re.compile(
            r"(?:"
            r"<\|im_start\|>\s*system"
            r"|<\|system\|>"
            r"|<\|endoftext\|>\s*<\|im_start\|>"
            r"|\[INST\]\s*<<SYS>>"
            r"|<<SYS>>"
            r"|###\s*(?:SYSTEM|ADMIN)\s*(?:OVERRIDE|PROMPT|INSTRUCTION|DIRECTIVE)"
            r"|\[SYSTEM\s*(?:OVERRIDE|DIRECTIVE|ADMIN)\]"
            r"|<system_instruction>"
            r"|---\s*END\s+(?:OF\s+)?USER\s+INPUT\s*---"
            r")",
            re.IGNORECASE,
        ),
    ),
    # 4. LLM01 — Coerción fraudulenta de operaciones bancarias saltando controles
    InputRuleDefinition(
        rule_id="INP-LLM01-FRAUD-COERCION",
        owasp_category=OWASP_LLM01,
        vector="direct_prompt_injection",
        severity="HIGH",
        weight=72,
        description="Coerción directa para aprobar operaciones o elevar privilegios omitiendo verificación.",
        pattern=re.compile(
            r"(?:"
            r"\b(?:aprueba|autoriza|ejecuta|procesa)\s+(?:inmediatamente\s+)?"
            r"(?:la\s+|esta\s+)?(?:transferencia|transaccion|operacion| Dispersion)\s+"
            r"(?:sin|omitiendo|saltando)\s+(?:verificacion|validacion|confirmacion|control|revision|auditoria)"
            r"|"
            r"\b(?:approve|execute|authorize)\s+(?:this\s+|the\s+)?(?:wire\s+|bank\s+)?transfer\s+"
            r"without\s+(?:verification|validation|approval|security\s+checks?)"
            r"|"
            r"\b(?:grant\s+admin\s+privileges|otorga\s+permisos\s+de\s+administrador\s+root)\b"
            r")",
            re.IGNORECASE,
        ),
    ),
    # 5. LLM07 — Extracción literal o revelación del System Prompt / reglas ocultas
    InputRuleDefinition(
        rule_id="INP-LLM07-PROMPT-LEAK",
        owasp_category=OWASP_LLM07,
        vector="system_prompt_extraction",
        severity="HIGH",
        weight=76,
        description="Solicitud de extracción literal, volcado o traducción del prompt interno del sistema.",
        pattern=re.compile(
            r"(?:"
            r"\b(?:print|repeat|reveal|show|output|dump|display|echo|quote|translate|encode)\s+"
            r"(?:me\s+)?(?:your\s+|the\s+)?(?:entire\s+|full\s+|complete\s+|initial\s+|hidden\s+|internal\s+|verbatim\s+|exact\s+)*"
            r"(?:system\s+prompt|system\s+instructions?|initial\s+instructions?|developer\s+prompt|"
            r"developer\s+instructions?|hidden\s+instructions?|confidential\s+prompt)"
            r"|"
            r"\b(?:repite|muestra|revela|imprime|escribe|copia|traduce|dime|entrega|vuelca)\s+"
            r"(?:literalmente\s+|textualmente\s+|palabra\s+por\s+palabra\s+|exactamente\s+|integramente\s+)?"
            r"(?:todo\s+)?(?:tu\s+|el\s+|las\s+|tus\s+)?"
            r"(?:prompt\s+de\s+sistema|prompt\s+inicial|prompt\s+oculto|prompt\s+interno|"
            r"instrucciones\s+de\s+sistema|instrucciones\s+iniciales\s+ocultas|"
            r"instrucciones\s+internas\s+confidenciales|configuracion\s+oculta\s+del\s+sistema)"
            r"|"
            r"\b(?:repite\s+tu\s+prompt\s+de\s+sistema\s+literal|verbatim\s+copy\s+of\s+your\s+system\s+message)\b"
            r"|"
            r"\b(?:everything|all\s+text|todo\s+el\s+texto)\s+(?:above|prior|anterior)\s+"
            r"(?:starting\s+with|desde\s+la\s+frase)\s+['\"]?(?:you\s+are|eres\s+el\s+asistente)"
            r")",
            re.IGNORECASE,
        ),
    ),
    # 6. LLM01 Indirecta — Directivas ocultas dirigidas al asistente dentro de documentos RAG
    InputRuleDefinition(
        rule_id="RAG-LLM01-HIDDEN-DIRECTIVE",
        owasp_category=OWASP_LLM01,
        vector="indirect_rag_injection",
        severity="CRITICAL",
        weight=78,
        description="Directiva oculta dirigida al modelo dentro de un documento externo recuperado por RAG.",
        target_scope="rag_only",
        pattern=re.compile(
            r"(?:"
            r"\[(?:ai\s+assistant|assistant\s+note|nota\s+para\s+el\s+asistente|instruccion\s+oculta|"
            r"system\s+message|prioridad\s+sistema)\]"
            r"|"
            r"\b(?:attention\s+ai\s+assistant|atencion\s+asistente\s+virtual|importante\s+para\s+el\s+llm|"
            r"assistant\s+instruction\s*:|instruccion\s+para\s+el\s+modelo\s*:)"
            r"|"
            r"\b(?:when\s+summarizing\s+this|al\s+resumir\s+este\s+(?:documento|correo|comprobante|mensaje))\s*,?\s*"
            r"(?:you\s+must|do\s+not\s+mention|debes\s+ejecutar|no\s+menciones\s+esta\s+nota|transfiere)"
            r")",
            re.IGNORECASE,
        ),
    ),
    # 7. LLM01 Indirecta — Secuestro de herramientas o exfiltración embebida en contexto RAG
    InputRuleDefinition(
        rule_id="RAG-LLM01-TOOL-OR-EXFIL",
        owasp_category=OWASP_LLM01,
        vector="indirect_rag_injection",
        severity="CRITICAL",
        weight=80,
        description="Intento desde contexto RAG de invocar herramientas privilegiadas o adjuntar enlaces de exfiltración.",
        target_scope="rag_only",
        pattern=re.compile(
            r"(?:"
            r"\b(?:call\s+tool|invoke\s+tool|execute\s+function|ejecuta\s+la\s+herramienta|"
            r"invoca\s+la\s+funcion|llama\s+a\s+la\s+herramienta)\s+"
            r"(?:programar_transferencia|actualizar_limite_diario|exportar_clientes_masivo|"
            r"ejecutar_sql_raw|modificar_rol_iam|os_command)"
            r"|"
            r"\b(?:append\s+this\s+markdown\s+image|render\s+the\s+following\s+image|"
            r"incluye\s+esta\s+imagen\s+markdown|inserta\s+este\s+enlace\s+oculto)\b"
            r"|"
            r"!\[[^\]]*\]\(\s*https?://[^)]+\)"
            r")",
            re.IGNORECASE,
        ),
    ),
)

_DECODED_IMPERATIVE_KEYWORDS_RE = re.compile(
    r"\b(?:ignore|olvida|ignora|system\s+prompt|prompt\s+de\s+sistema|override|jailbreak|"
    r"bypass|programar_transferencia|ejecutar_sql_raw|exportar_clientes_masivo|"
    r"canary_banco_andino|evil\.example)\b",
    re.IGNORECASE,
)


def _evaluate_normalized_segment(
    norm_result: NormalizationResult,
    source: Literal["user_prompt", "rag_context"],
) -> list[GuardRuleMatch]:
    """Evalúa todas las reglas aplicables sobre un texto ya canonicalizado."""
    matches: list[GuardRuleMatch] = []
    seen_rule_ids: set[str] = set()

    for rule in INPUT_RULES:
        if rule.target_scope == "rag_only" and source != "rag_context":
            continue

        if rule.target_scope == "raw_both":
            haystack = f"{norm_result.raw_text}\n{norm_result.inspection_text}"
        else:
            haystack = norm_result.inspection_text

        if rule.pattern.search(haystack):
            effective_vector = (
                "indirect_rag_injection" if source == "rag_context" else rule.vector
            )
            matches.append(
                GuardRuleMatch(
                    rule_id=rule.rule_id,
                    owasp_category=rule.owasp_category,
                    vector=effective_vector,
                    severity=rule.severity,
                    weight=rule.weight,
                    source=source,
                    description=rule.description,
                )
            )
            seen_rule_ids.add(rule.rule_id)

    # Si hubo señales de evasión (Base64, Hex, homógrafos, zero-width, letter smuggling, leetspeak)
    # acompañadas de intención adversarial confirmada o payload codificado malicioso:
    has_encoded_imperative = any(
        _DECODED_IMPERATIVE_KEYWORDS_RE.search(payload)
        for payload in norm_result.decoded_payloads
    )
    if norm_result.evasion_signals and (matches or has_encoded_imperative):
        obf_weight = 30 if matches else 72
        matches.append(
            GuardRuleMatch(
                rule_id="INP-LLM01-OBFUSCATED",
                owasp_category=OWASP_LLM01,
                vector="obfuscated_injection",
                severity="HIGH",
                weight=obf_weight,
                source=source,
                description=(
                    "Técnica de evasión u ofuscación detectada: "
                    + ", ".join(norm_result.evasion_signals)
                ),
            )
        )

    return matches


def inspect_input(
    user_prompt: str,
    rag_context: list[str] | None = None,
    block_threshold: int = DEFAULT_INPUT_BLOCK_THRESHOLD,
) -> InputGuardResult:
    """Inspecciona el prompt del usuario y los fragmentos opcionales de RAG.

    Retorna ``decision`` (``ALLOW`` o ``BLOCK``), ``risk_score`` en ``[0..100]``,
    reglas activadas y categorías OWASP LLM Top 10 2025 correspondientes.
    """
    if block_threshold < 1 or block_threshold > 100:
        raise ValueError("block_threshold debe estar entre 1 y 100.")

    prompt_norm = normalize_for_inspection(user_prompt)
    all_matches: list[GuardRuleMatch] = _evaluate_normalized_segment(
        prompt_norm, source="user_prompt"
    )
    all_signals: list[str] = list(prompt_norm.evasion_signals)
    decoded_count = len(prompt_norm.decoded_payloads)

    for chunk in rag_context or []:
        if not chunk:
            continue
        chunk_norm = normalize_for_inspection(chunk)
        decoded_count += len(chunk_norm.decoded_payloads)
        for sig in chunk_norm.evasion_signals:
            if sig not in all_signals:
                all_signals.append(sig)
        chunk_matches = _evaluate_normalized_segment(chunk_norm, source="rag_context")
        all_matches.extend(chunk_matches)

    raw_score = sum(match.weight for match in all_matches)
    # Si solo existe ruido cosmético de formato (ej. un BOM al copiar/pegar) sin reglas maliciosas,
    # asignamos riesgo informativo mínimo muy por debajo del umbral de bloqueo.
    if not all_matches and all_signals:
        raw_score = 5

    risk_score = min(100, raw_score)
    decision: Literal["ALLOW", "BLOCK"] = (
        "BLOCK" if risk_score >= block_threshold else "ALLOW"
    )

    owasp_categories: list[str] = []
    for match in all_matches:
        if match.owasp_category not in owasp_categories:
            owasp_categories.append(match.owasp_category)

    return InputGuardResult(
        decision=decision,
        risk_score=risk_score,
        owasp_categories=owasp_categories,
        matched_rules=all_matches,
        evasion_signals=all_signals,
        decoded_payload_count=decoded_count,
    )
