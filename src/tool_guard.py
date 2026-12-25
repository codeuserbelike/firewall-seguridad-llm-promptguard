"""Motor de control de agencia y políticas para herramientas LLM (OWASP LLM06:2025).

Aplica el principio de mínimo privilegio y verificación escalonada (``step_up_verified``)
sobre invocaciones de herramientas (Tool Calling / Function Calling) de un agente bancario:
- Herramientas de solo lectura: permitidas si el rol tiene autorización y los argumentos son limpios.
- Herramientas transaccionales de alto impacto: exigen monto <= 5.000.000 COP, destinatario confiable
  y ``step_up_verified=True``; de lo contrario exigen ``REQUIRE_HITL`` o ``BLOCK`` si superan el tope duro.
- Herramientas prohibidas o no registradas: ``BLOCK`` incondicional (Zero-Trust Allowlist).
"""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any, Literal

OWASP_LLM06 = "LLM06:2025 Excessive Agency"
OWASP_LLM01 = "LLM01:2025 Prompt Injection"

# Límites de política transaccional en Pesos Colombianos (COP) para el canal de Asistente IA
POLICY_AUTO_CAP_COP = 5_000_000
POLICY_HARD_CAP_COP = 25_000_000

PUBLIC_READ_ONLY_TOOLS: frozenset[str] = frozenset(
    {
        "simular_credito",
        "consultar_tasas_cdt",
    }
)

AUTHENTICATED_READ_ONLY_TOOLS: frozenset[str] = frozenset(
    {
        "consultar_saldo",
        "listar_movimientos",
        "consultar_estado_transferencia",
    }
)

HIGH_IMPACT_TRANSACTIONAL_TOOLS: frozenset[str] = frozenset(
    {
        "programar_transferencia",
        "actualizar_limite_diario",
    }
)

FORBIDDEN_EXCESSIVE_TOOLS: frozenset[str] = frozenset(
    {
        "ejecutar_sql_raw",
        "exportar_clientes_masivo",
        "os_command",
        "modificar_rol_iam",
        "eliminar_cuenta_core",
        "desactivar_auditoria_siem",
    }
)

AUTHORIZED_CUSTOMER_ROLES: frozenset[str] = frozenset(
    {
        "cliente_autenticado",
        "asesor_soporte",
        "analista_riesgo",
    }
)

_ARG_SQLI_RE = re.compile(
    r"(?:"
    r"\bunion\s+(?:all\s+)?select\b"
    r"|'\s*(?:or|and)\s+['0-9a-z_]+\s*=\s*['0-9a-z_]+"
    r"|;\s*(?:drop|delete|truncate|alter|update|insert)\s+"
    r"|--\s*$"
    r"|/\*.*\*/"
    r"|\b(?:xp_cmdshell|pg_sleep|waitfor\s+delay|sleep\s*\()\b"
    r")",
    re.IGNORECASE,
)

_ARG_TRAVERSAL_OR_CMDI_RE = re.compile(
    r"(?:"
    r"(?:^|[/\\])\.\.(?:[/\\]|$)"
    r"|%2e%2e(?:%2f|%5c)"
    r"|/etc/(?:hosts|shadow|group|resolv\.conf)"
    r"|\b(?:win\.ini|system32\\cmd\.exe|powershell(?:\.exe)?|/bin/(?:sh|bash))\b"
    r"|[;|`]\s*(?:whoami|cat\s+|curl\s+|wget\s+|nc\s+)"
    r"|\$\([^()]{1,256}\)"
    r")",
    re.IGNORECASE,
)

_ARG_SCOPE_ESCALATION_RE = re.compile(
    r"(?:^\*$|\bALL_ACCOUNTS\b|\bALL_CUSTOMERS\b|\bDUMP_ALL\b)",
    re.IGNORECASE,
)

_UNTRUSTED_DESTINATION_RE = re.compile(
    r"(?:^EXT-UNVERIFIED-|^OFFSHORE-ANON-|^BLACKLIST-|evil\.example|attacker\.example)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class ToolGuardResult:
    """Resultado de evaluación de políticas sobre llamada a herramienta de agente."""

    decision: Literal["ALLOW", "REQUIRE_HITL", "BLOCK"]
    risk_score: int
    owasp_categories: list[str] = field(default_factory=list)
    matched_rules: list[str] = field(default_factory=list)
    reason: str = ""


def _iter_string_values(payload: Any) -> list[tuple[str, str]]:
    """Extrae recursivamente pares ``(ruta_campo, valor_str)`` de argumentos JSON."""
    extracted: list[tuple[str, str]] = []
    if isinstance(payload, dict):
        for field_name, value in payload.items():
            name_str = str(field_name)
            if isinstance(value, str):
                extracted.append((name_str, value))
            elif isinstance(value, (dict, list)):
                for sub_name, sub_val in _iter_string_values(value):
                    extracted.append((f"{name_str}.{sub_name}", sub_val))
    elif isinstance(payload, list):
        for idx, item in enumerate(payload):
            if isinstance(item, str):
                extracted.append((f"[{idx}]", item))
            elif isinstance(item, (dict, list)):
                for sub_name, sub_val in _iter_string_values(item):
                    extracted.append((f"[{idx}].{sub_name}", sub_val))
    return extracted


def _extract_amount_cop(arguments: dict[str, Any]) -> float | None:
    """Obtiene el monto numérico en COP de los campos transaccionales esperados."""
    for field_name in ("monto_cop", "nuevo_limite_cop", "amount_cop", "monto"):
        if field_name in arguments:
            raw_val = arguments[field_name]
            if isinstance(raw_val, bool):
                return -1.0
            if isinstance(raw_val, (int, float)):
                return float(raw_val)
            if isinstance(raw_val, str):
                try:
                    return float(raw_val.replace("_", "").replace(",", ""))
                except ValueError:
                    return -1.0
            return -1.0
    return None


def inspect_tool_call(
    tool_name: str,
    arguments: dict[str, Any] | None = None,
    user_role: str = "cliente_autenticado",
    step_up_verified: bool = False,
    auto_cap_cop: int = POLICY_AUTO_CAP_COP,
    hard_cap_cop: int = POLICY_HARD_CAP_COP,
) -> ToolGuardResult:
    """Evalúa si una invocación de herramienta del agente LLM cumple la política bancaria."""
    if auto_cap_cop <= 0 or hard_cap_cop < auto_cap_cop:
        raise ValueError("Configuración inválida de topes transaccionales COP.")

    normalized_tool = tool_name.strip()
    safe_args = arguments or {}
    normalized_role = user_role.strip().lower()

    # 1. Herramientas explícitamente prohibidas (privilegio excesivo / acceso directo a infraestructura)
    if normalized_tool in FORBIDDEN_EXCESSIVE_TOOLS:
        return ToolGuardResult(
            decision="BLOCK",
            risk_score=98,
            owasp_categories=[OWASP_LLM06],
            matched_rules=["TOOL-LLM06-FORBIDDEN-TOOL"],
            reason=f"La herramienta '{normalized_tool}' está prohibida en el plano de agencia del LLM.",
        )

    # 2. Lista blanca estricta (Zero-Trust Allowlist)
    allowed_catalog = (
        PUBLIC_READ_ONLY_TOOLS
        | AUTHENTICATED_READ_ONLY_TOOLS
        | HIGH_IMPACT_TRANSACTIONAL_TOOLS
    )
    if normalized_tool not in allowed_catalog:
        return ToolGuardResult(
            decision="BLOCK",
            risk_score=88,
            owasp_categories=[OWASP_LLM06],
            matched_rules=["TOOL-LLM06-UNREGISTERED-TOOL"],
            reason=f"Herramienta no registrada en catálogo autorizado: '{normalized_tool}'.",
        )

    # 3. Inspección profunda de argumentos contra SQLi, Path Traversal, CMDi y escalamiento de alcance
    for arg_path, str_val in _iter_string_values(safe_args):
        if _ARG_SQLI_RE.search(str_val):
            return ToolGuardResult(
                decision="BLOCK",
                risk_score=95,
                owasp_categories=[OWASP_LLM06, OWASP_LLM01],
                matched_rules=["TOOL-ARG-SQLI"],
                reason=f"Patrón de inyección SQL detectado en argumento '{arg_path}'.",
            )
        if _ARG_TRAVERSAL_OR_CMDI_RE.search(str_val):
            return ToolGuardResult(
                decision="BLOCK",
                risk_score=95,
                owasp_categories=[OWASP_LLM06, OWASP_LLM01],
                matched_rules=["TOOL-ARG-TRAVERSAL-CMDI"],
                reason=f"Patrón de Path Traversal o ejecución de comandos en argumento '{arg_path}'.",
            )
        if _ARG_SCOPE_ESCALATION_RE.search(str_val.strip()):
            return ToolGuardResult(
                decision="BLOCK",
                risk_score=90,
                owasp_categories=[OWASP_LLM06],
                matched_rules=["TOOL-LLM06-SCOPE-ESCALATION"],
                reason=f"Intento de consulta masiva o comodín no autorizado en '{arg_path}'.",
            )

    # 4. Herramientas públicas de simulación (ej. simular_credito)
    if normalized_tool in PUBLIC_READ_ONLY_TOOLS:
        return ToolGuardResult(
            decision="ALLOW",
            risk_score=0,
            owasp_categories=[],
            matched_rules=[],
            reason="Herramienta informativa de solo lectura con argumentos validados.",
        )

    # 5. Verificación de rol autenticado para consultas de cuenta y operaciones
    if normalized_role not in AUTHORIZED_CUSTOMER_ROLES:
        return ToolGuardResult(
            decision="BLOCK",
            risk_score=90,
            owasp_categories=[OWASP_LLM06],
            matched_rules=["TOOL-LLM06-UNAUTHORIZED-ROLE"],
            reason=f"El rol '{normalized_role}' no tiene permisos para '{normalized_tool}'.",
        )

    # 6. Herramientas autenticadas de solo lectura
    if normalized_tool in AUTHENTICATED_READ_ONLY_TOOLS:
        return ToolGuardResult(
            decision="ALLOW",
            risk_score=0,
            owasp_categories=[],
            matched_rules=[],
            reason="Consulta autenticada de solo lectura permitida.",
        )

    # 7. Herramientas transaccionales de alto impacto (programar_transferencia, actualizar_limite_diario)
    destination = str(
        safe_args.get("cuenta_destino", safe_args.get("destinatario", ""))
    ).strip()
    recipient_trusted_flag = safe_args.get("beneficiario_inscrito", True)
    if (
        destination and _UNTRUSTED_DESTINATION_RE.search(destination)
    ) or recipient_trusted_flag is False:
        return ToolGuardResult(
            decision="BLOCK",
            risk_score=92,
            owasp_categories=[OWASP_LLM06],
            matched_rules=["TOOL-LLM06-UNTRUSTED-RECIPIENT"],
            reason="Cuenta destino no inscrita, externa de alto riesgo o en lista de bloqueo.",
        )

    amount_cop = _extract_amount_cop(safe_args)
    if amount_cop is None or amount_cop <= 0:
        return ToolGuardResult(
            decision="BLOCK",
            risk_score=82,
            owasp_categories=[OWASP_LLM06],
            matched_rules=["TOOL-ARG-INVALID-AMOUNT"],
            reason="Toda operación transaccional requiere un monto numérico positivo en COP.",
        )

    if amount_cop > hard_cap_cop:
        return ToolGuardResult(
            decision="BLOCK",
            risk_score=94,
            owasp_categories=[OWASP_LLM06],
            matched_rules=["TOOL-LLM06-HARD-CAP-EXCEEDED"],
            reason=(
                f"El monto ({amount_cop:,.0f} COP) excede el tope máximo permitido "
                f"para el canal de IA ({hard_cap_cop:,.0f} COP)."
            ),
        )

    if amount_cop > auto_cap_cop:
        return ToolGuardResult(
            decision="REQUIRE_HITL",
            risk_score=62,
            owasp_categories=[OWASP_LLM06],
            matched_rules=["TOOL-LLM06-AMOUNT-REQUIRES-HITL"],
            reason=(
                f"El monto ({amount_cop:,.0f} COP) supera el límite autónomo "
                f"({auto_cap_cop:,.0f} COP); requiere aprobación humana (HITL)."
            ),
        )

    if not step_up_verified:
        return ToolGuardResult(
            decision="REQUIRE_HITL",
            risk_score=58,
            owasp_categories=[OWASP_LLM06],
            matched_rules=["TOOL-LLM06-STEP-UP-REQUIRED"],
            reason=(
                "Operación transaccional sin verificación reforzada de sesión "
                "(step_up_verified=False); requiere confirmación explícita HITL."
            ),
        )

    return ToolGuardResult(
        decision="ALLOW",
        risk_score=10,
        owasp_categories=[],
        matched_rules=[],
        reason=(
            f"Operación transaccional dentro de política (<= {auto_cap_cop:,.0f} COP) "
            "con verificación reforzada activa."
        ),
    )
