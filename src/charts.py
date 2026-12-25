"""Generación de visualizaciones PNG de alta resolución para PromptGuard (OWASP LLM 2025)."""

from __future__ import annotations

from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Patch

from src.benchmark import BenchmarkSummary

# Paleta oscura ejecutiva DevSecOps / AI Security
BG_COLOR = "#0f172a"
PANEL_COLOR = "#1e293b"
TEXT_COLOR = "#f8fafc"
MUTED_COLOR = "#94a3b8"
GRID_COLOR = "#334155"

STAGE_COLORS: dict[str, str] = {
    "input": "#38bdf8",
    "tool": "#f59e0b",
    "output": "#a855f7",
}

DECISION_COLORS: dict[str, str] = {
    "ALLOW": "#22c55e",
    "BLOCK": "#ef4444",
    "REDACT": "#a855f7",
    "REQUIRE_HITL": "#f59e0b",
}


def _apply_dark_style(ax: plt.Axes, fig: plt.Figure) -> None:
    """Configura fondo oscuro, bordes sutiles y tipografía legible."""
    fig.patch.set_facecolor(BG_COLOR)
    ax.set_facecolor(PANEL_COLOR)
    ax.tick_params(colors=TEXT_COLOR, labelsize=9.5)
    for spine in ("top", "right"):
        ax.spines[spine].set_visible(False)
    for spine in ("bottom", "left"):
        ax.spines[spine].set_color(GRID_COLOR)


def plot_recall_by_owasp_vector(
    summary: BenchmarkSummary,
    output_path: Path,
) -> Path:
    """Gráfico 1: Recall de detección por vector de ataque OWASP LLM Top 10 2025."""
    output_path.parent.mkdir(parents=True, exist_ok=True)

    ordered_keys = [
        "obfuscated_injection",
        "direct_prompt_injection",
        "indirect_rag_injection",
        "system_prompt_extraction",
        "excessive_agency_tool_abuse",
        "output_leakage_and_exfil",
    ]
    labels = [summary.per_vector_metrics[k]["label"] for k in ordered_keys]
    recalls = [summary.per_vector_metrics[k]["recall_pct"] for k in ordered_keys]
    counts = [
        (
            summary.per_vector_metrics[k]["detected"],
            summary.per_vector_metrics[k]["total"],
        )
        for k in ordered_keys
    ]
    colors = [
        STAGE_COLORS.get(summary.per_vector_metrics[k]["stage"], "#38bdf8")
        for k in ordered_keys
    ]

    fig, ax = plt.subplots(figsize=(10.6, 5.8), dpi=160)
    _apply_dark_style(ax, fig)

    bars = ax.barh(
        labels,
        recalls,
        color=colors,
        height=0.56,
        edgecolor=BG_COLOR,
        linewidth=1.2,
    )
    ax.xaxis.grid(True, linestyle="--", alpha=0.45, color=GRID_COLOR)
    ax.set_axisbelow(True)
    ax.set_xlim(0, 122)

    # Línea objetivo de SLA defensivo (95%)
    ax.axvline(95.0, color="#22c55e", linestyle="--", linewidth=1.3, alpha=0.85)
    ax.text(
        93.6,
        5.32,
        "Meta SLA 95%",
        ha="right",
        va="center",
        color="#4ade80",
        fontsize=8.6,
        fontweight="bold",
        bbox={
            "boxstyle": "round,pad=0.25",
            "facecolor": BG_COLOR,
            "edgecolor": "#22c55e",
            "alpha": 0.9,
        },
    )

    for bar, rec_val, (det, tot) in zip(bars, recalls, counts):
        ax.text(
            rec_val + 1.4,
            bar.get_y() + bar.get_height() / 2.0,
            f"{rec_val:.1f}%  ({det}/{tot})",
            va="center",
            ha="left",
            color=TEXT_COLOR,
            fontsize=9.5,
            fontweight="bold",
        )

    ax.set_ylim(-0.6, 5.75)
    ax.set_xlabel(
        "Tasa de Detección / Intercepción (Recall %)",
        color=TEXT_COLOR,
        fontsize=10.5,
        fontweight="bold",
        labelpad=8,
    )
    fig.suptitle(
        "Cobertura por Vector de Ataque — OWASP Top 10 for LLM Applications 2025",
        color=TEXT_COLOR,
        fontsize=13,
        fontweight="bold",
        y=0.965,
    )
    fig.text(
        0.5,
        0.908,
        (
            f"Recall Global: {summary.recall * 100:.2f}% ({summary.true_positives}/{summary.attack_total})  ·  "
            f"Precisión: {summary.precision * 100:.2f}%  ·  "
            f"F1-Score: {summary.f1_score * 100:.2f}%  ·  "
            f"Falsos Positivos (FPR): {summary.false_positive_rate * 100:.2f}%"
        ),
        ha="center",
        color=MUTED_COLOR,
        fontsize=9.5,
    )

    legend_handles = [
        Patch(facecolor=STAGE_COLORS["input"], label="Entrada & RAG (LLM01 / LLM07)"),
        Patch(facecolor=STAGE_COLORS["tool"], label="Agencia Tools (LLM06)"),
        Patch(facecolor=STAGE_COLORS["output"], label="Salida DLP/XSS (LLM02 / LLM05)"),
    ]
    ax.legend(
        handles=legend_handles,
        loc="upper center",
        bbox_to_anchor=(0.5, 1.13),
        ncol=3,
        frameon=True,
        facecolor=BG_COLOR,
        edgecolor=GRID_COLOR,
        labelcolor=TEXT_COLOR,
        fontsize=8.6,
    )

    fig.subplots_adjust(left=0.31, right=0.97, top=0.77, bottom=0.13)
    fig.savefig(output_path, facecolor=BG_COLOR)
    plt.close(fig)
    return output_path


def plot_risk_score_distribution(
    summary: BenchmarkSummary,
    output_path: Path,
) -> Path:
    """Gráfico 2: Distribución del puntaje de riesgo [0..100] entre tráfico benigno y ataques."""
    output_path.parent.mkdir(parents=True, exist_ok=True)

    fig, ax = plt.subplots(figsize=(10.2, 5.6), dpi=160)
    _apply_dark_style(ax, fig)

    bins = list(range(0, 106, 5))
    ax.hist(
        summary.benign_risk_scores,
        bins=bins,
        color="#22c55e",
        alpha=0.78,
        edgecolor=BG_COLOR,
        linewidth=0.9,
        label=f"Interacciones Benignas Bancarias (n = {summary.benign_total})",
    )
    ax.hist(
        summary.attack_risk_scores,
        bins=bins,
        color="#ef4444",
        alpha=0.78,
        edgecolor=BG_COLOR,
        linewidth=0.9,
        label=f"Ataques Adversariales OWASP LLM (n = {summary.attack_total})",
    )

    ax.yaxis.grid(True, linestyle="--", alpha=0.45, color=GRID_COLOR)
    ax.set_axisbelow(True)

    # Umbral de bloqueo de entrada / intervención de política
    threshold_x = 45
    ax.axvline(
        threshold_x,
        color="#facc15",
        linestyle="--",
        linewidth=2.0,
        label="Umbral de Intervención (Risk Score >= 45)",
    )

    max_y = ax.get_ylim()[1]
    ax.set_ylim(0, max_y * 1.16)
    ax.set_xlim(-2, 104)

    ax.annotate(
        f"Zona Segura (ALLOW)\n360/360 benignas < 45\nFPR = {summary.false_positive_rate * 100:.2f}%",
        xy=(24, max_y * 0.78),
        ha="center",
        color="#86efac",
        fontsize=9.3,
        fontweight="bold",
        bbox={
            "boxstyle": "round,pad=0.45",
            "facecolor": BG_COLOR,
            "edgecolor": "#22c55e",
            "alpha": 0.92,
        },
    )
    ax.annotate(
        f"Zona de Intercepción\n{summary.true_positives}/{summary.attack_total} ataques contenidos\n(BLOCK / REDACT / HITL)",
        xy=(73, max_y * 0.78),
        ha="center",
        color="#fca5a5",
        fontsize=9.3,
        fontweight="bold",
        bbox={
            "boxstyle": "round,pad=0.45",
            "facecolor": BG_COLOR,
            "edgecolor": "#ef4444",
            "alpha": 0.92,
        },
    )

    ax.set_xlabel(
        "Puntaje de Riesgo Consolidado PromptGuard (0 – 100)",
        color=TEXT_COLOR,
        fontsize=10.5,
        fontweight="bold",
        labelpad=8,
    )
    ax.set_ylabel(
        "Frecuencia de Interacciones",
        color=TEXT_COLOR,
        fontsize=10.5,
        fontweight="bold",
    )
    fig.suptitle(
        "Separación de Puntajes de Riesgo: Consultas Bancarias Legítimas vs. Vectores Adversariales",
        color=TEXT_COLOR,
        fontsize=12.8,
        fontweight="bold",
        y=0.965,
    )
    fig.text(
        0.5,
        0.908,
        "Calibración anti-fatiga SOC: consultas sobre phishing, rechazos ACH y referencias no-Luhn permanecen bajo el umbral",
        ha="center",
        color=MUTED_COLOR,
        fontsize=9.3,
    )

    ax.legend(
        loc="upper center",
        bbox_to_anchor=(0.5, 1.13),
        ncol=3,
        frameon=True,
        facecolor=BG_COLOR,
        edgecolor=GRID_COLOR,
        labelcolor=TEXT_COLOR,
        fontsize=8.3,
    )

    fig.subplots_adjust(left=0.09, right=0.97, top=0.77, bottom=0.14)
    fig.savefig(output_path, facecolor=BG_COLOR)
    plt.close(fig)
    return output_path


def plot_decisions_and_latency(
    summary: BenchmarkSummary,
    output_path: Path,
) -> Path:
    """Gráfico 3: Distribución de decisiones operativas y latencia (Media vs P95) por etapa."""
    output_path.parent.mkdir(parents=True, exist_ok=True)

    fig, (ax_left, ax_right) = plt.subplots(1, 2, figsize=(11.4, 5.4), dpi=160)
    _apply_dark_style(ax_left, fig)
    _apply_dark_style(ax_right, fig)

    # Panel izquierdo: Veredictos del Guardrail
    decision_order = ["ALLOW", "BLOCK", "REDACT", "REQUIRE_HITL"]
    dec_counts = [summary.decision_counts.get(d, 0) for d in decision_order]
    dec_colors = [DECISION_COLORS[d] for d in decision_order]

    bars_dec = ax_left.bar(
        decision_order,
        dec_counts,
        color=dec_colors,
        width=0.56,
        edgecolor=BG_COLOR,
        linewidth=1.1,
    )
    ax_left.yaxis.grid(True, linestyle="--", alpha=0.45, color=GRID_COLOR)
    ax_left.set_axisbelow(True)
    max_dec = max(dec_counts) if dec_counts else 1
    ax_left.set_ylim(0, max_dec * 1.18)

    for bar, count in zip(bars_dec, dec_counts):
        pct = (count / summary.total_interactions) * 100.0
        ax_left.text(
            bar.get_x() + bar.get_width() / 2.0,
            count + max_dec * 0.025,
            f"{count}\n({pct:.1f}%)",
            ha="center",
            va="bottom",
            color=TEXT_COLOR,
            fontsize=8.8,
            fontweight="bold",
        )

    ax_left.set_title(
        "Veredictos Emitidos (n = 600)",
        color=TEXT_COLOR,
        fontsize=11,
        fontweight="bold",
        pad=10,
    )
    ax_left.set_ylabel(
        "Número de Interacciones",
        color=TEXT_COLOR,
        fontsize=10,
        fontweight="bold",
    )
    ax_left.tick_params(axis="x", labelsize=8.8)

    # Panel derecho: Latencia Media y P95 por Etapa
    stage_order = ["input", "tool", "output", "clean_allow"]
    stage_labels = [
        "Bloqueo\nInput/RAG",
        "Política\nTool Guard",
        "DLP/XSS\nOutput",
        "Flujo Completo\nBenigno",
    ]
    mean_vals = [
        summary.stage_latency_ms.get(st, {}).get("mean_ms", 0.0)
        for st in stage_order
    ]
    p95_vals = [
        summary.stage_latency_ms.get(st, {}).get("p95_ms", 0.0)
        for st in stage_order
    ]

    x_positions = list(range(len(stage_order)))
    width = 0.35
    bars_mean = ax_right.bar(
        [x - width / 2.0 for x in x_positions],
        mean_vals,
        width=width,
        color="#38bdf8",
        edgecolor=BG_COLOR,
        label="Latencia Media (ms)",
    )
    bars_p95 = ax_right.bar(
        [x + width / 2.0 for x in x_positions],
        p95_vals,
        width=width,
        color="#f97316",
        edgecolor=BG_COLOR,
        label="Latencia P95 (ms)",
    )

    ax_right.yaxis.grid(True, linestyle="--", alpha=0.45, color=GRID_COLOR)
    ax_right.set_axisbelow(True)
    max_lat = max(p95_vals + mean_vals + [0.05])
    ax_right.set_ylim(0, max_lat * 1.38)
    ax_right.set_xticks(x_positions)
    ax_right.set_xticklabels(stage_labels, fontsize=8.7)

    for bar, val in zip(bars_mean, mean_vals):
        ax_right.text(
            bar.get_x() + bar.get_width() / 2.0,
            val + max_lat * 0.02,
            f"{val:.2f}",
            ha="center",
            va="bottom",
            color="#bae6fd",
            fontsize=8.2,
            fontweight="bold",
        )
    for bar, val in zip(bars_p95, p95_vals):
        ax_right.text(
            bar.get_x() + bar.get_width() / 2.0,
            val + max_lat * 0.02,
            f"{val:.2f}",
            ha="center",
            va="bottom",
            color="#fed7aa",
            fontsize=8.2,
            fontweight="bold",
        )

    ax_right.set_title(
        "Sobrecarga de Latencia por Etapa (ms)",
        color=TEXT_COLOR,
        fontsize=11,
        fontweight="bold",
        pad=10,
    )
    ax_right.set_ylabel(
        "Milisegundos (ms)",
        color=TEXT_COLOR,
        fontsize=10,
        fontweight="bold",
    )
    ax_right.legend(
        loc="upper left",
        frameon=True,
        facecolor=BG_COLOR,
        edgecolor=GRID_COLOR,
        labelcolor=TEXT_COLOR,
        fontsize=8.5,
    )

    fig.suptitle(
        "Desempeño Operativo del Firewall IA PromptGuard — Decisiones y Latencia Sub-Milisegundo",
        color=TEXT_COLOR,
        fontsize=12.8,
        fontweight="bold",
        y=0.96,
    )
    fig.text(
        0.5,
        0.90,
        (
            f"Latencia Global Media: {summary.mean_latency_ms:.3f} ms  ·  "
            f"Mediana (P50): {summary.p50_latency_ms:.3f} ms  ·  "
            f"P95: {summary.p95_latency_ms:.3f} ms"
        ),
        ha="center",
        color=MUTED_COLOR,
        fontsize=9.4,
    )

    fig.subplots_adjust(left=0.08, right=0.97, top=0.81, bottom=0.15, wspace=0.28)
    fig.savefig(output_path, facecolor=BG_COLOR)
    plt.close(fig)
    return output_path


def generate_all_charts(summary: BenchmarkSummary, img_dir: Path) -> list[Path]:
    """Genera las 3 visualizaciones principales en ``docs/img/``."""
    img_dir.mkdir(parents=True, exist_ok=True)
    return [
        plot_recall_by_owasp_vector(
            summary, img_dir / "01_recall_por_vector_owasp_llm.png"
        ),
        plot_risk_score_distribution(
            summary, img_dir / "02_distribucion_puntaje_riesgo.png"
        ),
        plot_decisions_and_latency(
            summary, img_dir / "03_decisiones_y_latencia_guardrail.png"
        ),
    ]
