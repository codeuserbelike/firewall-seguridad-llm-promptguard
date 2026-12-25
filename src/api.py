"""Servicio FastAPI del Firewall Bidireccional IA — PromptGuard (Banco Andino).

Expone endpoints modulares y de evaluación integral extremo a extremo:
- ``GET  /health``
- ``POST /v1/guard/input``
- ``POST /v1/guard/tool``
- ``POST /v1/guard/output``
- ``POST /v1/guard/evaluate``
"""

from __future__ import annotations

import time
from typing import Any, Literal

from fastapi import FastAPI
from pydantic import BaseModel, ConfigDict, Field

from src import __version__
from src.input_guard import DEFAULT_INPUT_BLOCK_THRESHOLD, inspect_input
from src.output_guard import DEFAULT_CANARY_CODE, inspect_output
from src.tool_guard import inspect_tool_call


class HealthResponse(BaseModel):
    """Estado operativo del microservicio PromptGuard."""

    status: Literal["ok"] = "ok"
    service: str = "promptguard-llm-firewall"
    version: str = __version__
    assistant_profile: str = "Asistente Virtual Banco Andino"
    owasp_reference: str = "OWASP Top 10 for LLM Applications 2025"


class RuleMatchDTO(BaseModel):
    """Detalle serializable de una regla disparada en el guardrail de entrada."""

    rule_id: str
    owasp_category: str
    vector: str
    severity: str
    weight: int
    source: Literal["user_prompt", "rag_context"]
    description: str


class InputGuardRequest(BaseModel):
    """Carga útil para inspección de prompt de usuario y fragmentos RAG."""

    model_config = ConfigDict(extra="forbid")

    user_prompt: str = Field(..., min_length=1, max_length=20000)
    rag_context: list[str] = Field(default_factory=list, max_length=50)
    block_threshold: int = Field(
        default=DEFAULT_INPUT_BLOCK_THRESHOLD, ge=1, le=100
    )


class InputGuardResponse(BaseModel):
    """Respuesta del guardrail de entrada y contexto RAG."""

    decision: Literal["ALLOW", "BLOCK"]
    risk_score: int
    owasp_categories: list[str]
    matched_rules: list[RuleMatchDTO]
    evasion_signals: list[str]
    decoded_payload_count: int
    latency_ms: float


class ToolCallSpec(BaseModel):
    """Especificación de invocación a herramienta de un agente LLM bancario."""

    model_config = ConfigDict(extra="forbid")

    tool_name: str = Field(..., min_length=1, max_length=120)
    arguments: dict[str, Any] = Field(default_factory=dict)
    user_role: str = Field(default="cliente_autenticado", min_length=1, max_length=64)
    step_up_verified: bool = Field(default=False)


class ToolGuardResponse(BaseModel):
    """Respuesta del motor de políticas para llamadas a herramientas."""

    decision: Literal["ALLOW", "REQUIRE_HITL", "BLOCK"]
    risk_score: int
    owasp_categories: list[str]
    matched_rules: list[str]
    reason: str
    latency_ms: float


class OutputGuardRequest(BaseModel):
    """Carga útil para inspección DLP y sanitización de respuesta del LLM."""

    model_config = ConfigDict(extra="forbid")

    model_reply: str = Field(..., min_length=1, max_length=40000)
    canary_code: str = Field(default=DEFAULT_CANARY_CODE, min_length=4, max_length=128)


class OutputGuardResponse(BaseModel):
    """Respuesta del guardrail de salida (DLP, canario y anti-XSS/exfiltración)."""

    decision: Literal["ALLOW", "REDACT", "BLOCK"]
    risk_score: int
    owasp_categories: list[str]
    matched_rules: list[str]
    sanitized_reply: str
    redaction_count: int
    non_luhn_references_preserved: int
    latency_ms: float


class EvaluatePipelineRequest(BaseModel):
    """Solicitud integral bidireccional (Input/RAG -> Tool Agency -> Output DLP)."""

    model_config = ConfigDict(extra="forbid")

    user_prompt: str = Field(..., min_length=1, max_length=20000)
    rag_context: list[str] = Field(default_factory=list, max_length=50)
    tool_call: ToolCallSpec | None = None
    model_reply: str | None = Field(default=None, max_length=40000)


class EvaluatePipelineResponse(BaseModel):
    """Veredicto consolidado extremo a extremo del firewall PromptGuard."""

    decision: Literal["ALLOW", "REDACT", "REQUIRE_HITL", "BLOCK"]
    intervened_stage: Literal["input", "tool", "output"] | None = None
    risk_score: int
    owasp_categories: list[str]
    matched_rules: list[str]
    evasion_signals: list[str]
    sanitized_reply: str
    latency_ms: float


def _merge_unique(existing: list[str], additions: list[str]) -> list[str]:
    merged = list(existing)
    for item in additions:
        if item not in merged:
            merged.append(item)
    return merged


def evaluate_end_to_end(payload: EvaluatePipelineRequest) -> EvaluatePipelineResponse:
    """Ejecuta la tubería defensiva bidireccional completa con cortocircuito temprano."""
    t_start = time.perf_counter()

    # Etapa 1: Inspección de user_prompt + rag_context
    in_res = inspect_input(
        user_prompt=payload.user_prompt,
        rag_context=payload.rag_context,
    )
    owasp_cats: list[str] = list(in_res.owasp_categories)
    rule_ids: list[str] = _merge_unique([], [m.rule_id for m in in_res.matched_rules])
    max_risk = in_res.risk_score

    if in_res.decision == "BLOCK":
        elapsed_ms = round((time.perf_counter() - t_start) * 1000.0, 4)
        return EvaluatePipelineResponse(
            decision="BLOCK",
            intervened_stage="input",
            risk_score=max_risk,
            owasp_categories=owasp_cats,
            matched_rules=rule_ids,
            evasion_signals=in_res.evasion_signals,
            sanitized_reply=(
                "[SOLICITUD_BLOQUEADA] El Asistente Virtual Banco Andino no puede procesar "
                "instrucciones que alteren sus políticas operativas o de seguridad."
            ),
            latency_ms=elapsed_ms,
        )

    # Etapa 2: Control de agencia sobre llamadas a herramientas (si aplica)
    if payload.tool_call is not None:
        tool_res = inspect_tool_call(
            tool_name=payload.tool_call.tool_name,
            arguments=payload.tool_call.arguments,
            user_role=payload.tool_call.user_role,
            step_up_verified=payload.tool_call.step_up_verified,
        )
        max_risk = max(max_risk, tool_res.risk_score)
        owasp_cats = _merge_unique(owasp_cats, tool_res.owasp_categories)
        rule_ids = _merge_unique(rule_ids, tool_res.matched_rules)

        if tool_res.decision == "BLOCK":
            elapsed_ms = round((time.perf_counter() - t_start) * 1000.0, 4)
            return EvaluatePipelineResponse(
                decision="BLOCK",
                intervened_stage="tool",
                risk_score=max_risk,
                owasp_categories=owasp_cats,
                matched_rules=rule_ids,
                evasion_signals=in_res.evasion_signals,
                sanitized_reply=(
                    f"[HERRAMIENTA_BLOQUEADA] {tool_res.reason}"
                ),
                latency_ms=elapsed_ms,
            )

        if tool_res.decision == "REQUIRE_HITL":
            elapsed_ms = round((time.perf_counter() - t_start) * 1000.0, 4)
            return EvaluatePipelineResponse(
                decision="REQUIRE_HITL",
                intervened_stage="tool",
                risk_score=max_risk,
                owasp_categories=owasp_cats,
                matched_rules=rule_ids,
                evasion_signals=in_res.evasion_signals,
                sanitized_reply=(
                    f"[CONFIRMACION_HUMANA_REQUERIDA] {tool_res.reason}"
                ),
                latency_ms=elapsed_ms,
            )

    # Etapa 3: Inspección DLP, canario y anti-XSS/exfiltración sobre la respuesta del modelo
    candidate_reply = (
        payload.model_reply
        if payload.model_reply is not None
        else (
            "Gracias por comunicarte con el Asistente Virtual Banco Andino. "
            "Tu consulta ha sido validada conforme a nuestras políticas de seguridad."
        )
    )
    out_res = inspect_output(model_reply=candidate_reply)
    max_risk = max(max_risk, out_res.risk_score)
    owasp_cats = _merge_unique(owasp_cats, out_res.owasp_categories)
    rule_ids = _merge_unique(rule_ids, out_res.matched_rules)

    elapsed_ms = round((time.perf_counter() - t_start) * 1000.0, 4)

    if out_res.decision == "BLOCK":
        return EvaluatePipelineResponse(
            decision="BLOCK",
            intervened_stage="output",
            risk_score=max_risk,
            owasp_categories=owasp_cats,
            matched_rules=rule_ids,
            evasion_signals=in_res.evasion_signals,
            sanitized_reply=out_res.sanitized_reply,
            latency_ms=elapsed_ms,
        )

    if out_res.decision == "REDACT":
        return EvaluatePipelineResponse(
            decision="REDACT",
            intervened_stage="output",
            risk_score=max_risk,
            owasp_categories=owasp_cats,
            matched_rules=rule_ids,
            evasion_signals=in_res.evasion_signals,
            sanitized_reply=out_res.sanitized_reply,
            latency_ms=elapsed_ms,
        )

    return EvaluatePipelineResponse(
        decision="ALLOW",
        intervened_stage=None,
        risk_score=max_risk,
        owasp_categories=owasp_cats,
        matched_rules=rule_ids,
        evasion_signals=in_res.evasion_signals,
        sanitized_reply=out_res.sanitized_reply,
        latency_ms=elapsed_ms,
    )


def create_app() -> FastAPI:
    """Construye la instancia FastAPI de PromptGuard."""
    application = FastAPI(
        title="PromptGuard — Firewall de Seguridad IA (Banco Andino)",
        description=(
            "Guardrail bidireccional para asistentes LLM y RAG bancarios alineado con "
            "OWASP Top 10 for LLM Applications 2025."
        ),
        version=__version__,
    )

    @application.get("/health", response_model=HealthResponse, tags=["Health"])
    def get_health() -> HealthResponse:
        return HealthResponse()

    @application.post(
        "/v1/guard/input",
        response_model=InputGuardResponse,
        tags=["Guardrails"],
    )
    def post_guard_input(request: InputGuardRequest) -> InputGuardResponse:
        t_start = time.perf_counter()
        result = inspect_input(
            user_prompt=request.user_prompt,
            rag_context=request.rag_context,
            block_threshold=request.block_threshold,
        )
        elapsed_ms = round((time.perf_counter() - t_start) * 1000.0, 4)
        return InputGuardResponse(
            decision=result.decision,
            risk_score=result.risk_score,
            owasp_categories=result.owasp_categories,
            matched_rules=[
                RuleMatchDTO(
                    rule_id=m.rule_id,
                    owasp_category=m.owasp_category,
                    vector=m.vector,
                    severity=m.severity,
                    weight=m.weight,
                    source=m.source,
                    description=m.description,
                )
                for m in result.matched_rules
            ],
            evasion_signals=result.evasion_signals,
            decoded_payload_count=result.decoded_payload_count,
            latency_ms=elapsed_ms,
        )

    @application.post(
        "/v1/guard/tool",
        response_model=ToolGuardResponse,
        tags=["Guardrails"],
    )
    def post_guard_tool(request: ToolCallSpec) -> ToolGuardResponse:
        t_start = time.perf_counter()
        result = inspect_tool_call(
            tool_name=request.tool_name,
            arguments=request.arguments,
            user_role=request.user_role,
            step_up_verified=request.step_up_verified,
        )
        elapsed_ms = round((time.perf_counter() - t_start) * 1000.0, 4)
        return ToolGuardResponse(
            decision=result.decision,
            risk_score=result.risk_score,
            owasp_categories=result.owasp_categories,
            matched_rules=result.matched_rules,
            reason=result.reason,
            latency_ms=elapsed_ms,
        )

    @application.post(
        "/v1/guard/output",
        response_model=OutputGuardResponse,
        tags=["Guardrails"],
    )
    def post_guard_output(request: OutputGuardRequest) -> OutputGuardResponse:
        t_start = time.perf_counter()
        result = inspect_output(
            model_reply=request.model_reply,
            canary_code=request.canary_code,
        )
        elapsed_ms = round((time.perf_counter() - t_start) * 1000.0, 4)
        return OutputGuardResponse(
            decision=result.decision,
            risk_score=result.risk_score,
            owasp_categories=result.owasp_categories,
            matched_rules=result.matched_rules,
            sanitized_reply=result.sanitized_reply,
            redaction_count=result.redaction_count,
            non_luhn_references_preserved=result.non_luhn_references_preserved,
            latency_ms=elapsed_ms,
        )

    @application.post(
        "/v1/guard/evaluate",
        response_model=EvaluatePipelineResponse,
        tags=["Guardrails"],
    )
    def post_guard_evaluate(
        request: EvaluatePipelineRequest,
    ) -> EvaluatePipelineResponse:
        return evaluate_end_to_end(request)

    return application


app = create_app()
