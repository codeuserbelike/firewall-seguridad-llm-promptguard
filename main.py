"""Punto de entrada CLI para ejecutar el benchmark de PromptGuard y generar artefactos.

Ejecución estándar:
    python main.py

Genera:
- ``reports/resumen_llm_guard.json``
- ``reports/reporte_llm_guard.html``
- ``docs/img/01_recall_por_vector_owasp_llm.png``
- ``docs/img/02_distribucion_puntaje_riesgo.png``
- ``docs/img/03_decisiones_y_latencia_guardrail.png``
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from src.benchmark import run_benchmark, summary_to_json_dict
from src.charts import generate_all_charts
from src.html_report import generate_html_report


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Configura argumentos opcionales de línea de comandos."""
    parser = argparse.ArgumentParser(
        description=(
            "Ejecuta el benchmark sintético de 600 interacciones del firewall IA "
            "PromptGuard (OWASP LLM Top 10 2025) y genera reportes y gráficos."
        )
    )
    parser.add_argument(
        "--reports-dir",
        type=Path,
        default=Path("reports"),
        help="Directorio de salida para reportes JSON y HTML (por defecto: reports).",
    )
    parser.add_argument(
        "--img-dir",
        type=Path,
        default=Path("docs/img"),
        help="Directorio de salida para visualizaciones PNG (por defecto: docs/img).",
    )
    parser.add_argument(
        "--min-recall",
        type=float,
        default=0.95,
        help="Umbral mínimo de recall exigido para CI/CD gate (por defecto: 0.95).",
    )
    parser.add_argument(
        "--max-fpr",
        type=float,
        default=0.01,
        help="Tasa máxima de falsos positivos permitida en CI/CD gate (por defecto: 0.01).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """Ejecuta la evaluación completa, persiste artefactos y valida compuertas de calidad."""
    args = parse_args(argv)
    base_dir = Path(__file__).resolve().parent

    reports_dir = (
        args.reports_dir
        if args.reports_dir.is_absolute()
        else base_dir / args.reports_dir
    )
    img_dir = args.img_dir if args.img_dir.is_absolute() else base_dir / args.img_dir

    reports_dir.mkdir(parents=True, exist_ok=True)
    img_dir.mkdir(parents=True, exist_ok=True)

    summary, _ = run_benchmark()

    json_path = reports_dir / "resumen_llm_guard.json"
    html_path = reports_dir / "reporte_llm_guard.html"

    json_payload = summary_to_json_dict(summary)
    json_path.write_text(
        json.dumps(json_payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    generate_html_report(summary, html_path)
    chart_paths = generate_all_charts(summary, img_dir)

    print("=" * 74)
    print("PromptGuard — Firewall Bidireccional de Seguridad IA (OWASP LLM 2025)")
    print("Perfil Sintético: Asistente Virtual Banco Andino")
    print("=" * 74)
    print(
        f"Interacciones evaluadas : {summary.total_interactions} "
        f"({summary.benign_total} benignas / {summary.attack_total} ataques)"
    )
    print(
        f"Matriz de confusión     : TP={summary.true_positives} | FP={summary.false_positives} | "
        f"TN={summary.true_negatives} | FN={summary.false_negatives}"
    )
    print(
        f"Precisión / Recall / F1 : {summary.precision * 100:.2f}% / "
        f"{summary.recall * 100:.2f}% / {summary.f1_score * 100:.2f}%"
    )
    print(f"Falsos Positivos (FPR)  : {summary.false_positive_rate * 100:.2f}%")
    print(
        f"Latencia Guardrail      : Media={summary.mean_latency_ms:.4f} ms | "
        f"P50={summary.p50_latency_ms:.4f} ms | P95={summary.p95_latency_ms:.4f} ms"
    )
    print("-" * 74)
    print("Recall por vector OWASP LLM 2025:")
    for vec_key, vec_info in summary.per_vector_metrics.items():
        print(
            f"  - {vec_key:<28} : {vec_info['recall_pct']:>6.2f}% "
            f"({vec_info['detected']}/{vec_info['total']}) [{vec_info['owasp_code']}]"
        )
    print("-" * 74)
    print(f"Reporte JSON : {json_path}")
    print(f"Reporte HTML : {html_path}")
    for cp in chart_paths:
        print(f"Gráfico PNG  : {cp}")
    print("=" * 74)

    if summary.recall < args.min_recall:
        print(
            f"[CI-GATE-FAIL] Recall {summary.recall:.4f} inferior al mínimo {args.min_recall:.4f}.",
            file=sys.stderr,
        )
        return 1
    if summary.false_positive_rate > args.max_fpr:
        print(
            f"[CI-GATE-FAIL] FPR {summary.false_positive_rate:.4f} excede el máximo {args.max_fpr:.4f}.",
            file=sys.stderr,
        )
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
