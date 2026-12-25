"""Generador de reporte ejecutivo HTML autocontenido con escape estricto anti-XSS."""

from __future__ import annotations

import html
from pathlib import Path

from src.benchmark import BenchmarkSummary


def _esc(value: object) -> str:
    """Escapa cualquier valor dinámico antes de interpolarlo en HTML."""
    return html.escape(str(value), quote=True)


def generate_html_report(summary: BenchmarkSummary, output_path: Path) -> Path:
    """Construye y guarda ``reports/reporte_llm_guard.html`` en modo oscuro."""
    output_path.parent.mkdir(parents=True, exist_ok=True)

    vector_rows_html: list[str] = []
    for vec_id, info in summary.per_vector_metrics.items():
        recall_pct = float(info["recall_pct"])
        badge_class = "badge-ok" if recall_pct >= 98.0 else "badge-info"
        vector_rows_html.append(
            "<tr>"
            f"<td><code>{_esc(vec_id)}</code></td>"
            f"<td>{_esc(info['label'])}</td>"
            f"<td><span class='badge badge-owasp'>{_esc(info['owasp_code'])}</span></td>"
            f"<td>{_esc(info['stage']).upper()}</td>"
            f"<td class='num'>{_esc(info['detected'])} / {_esc(info['total'])}</td>"
            f"<td class='num'><span class='badge {badge_class}'>{_esc(f'{recall_pct:.2f}%')}</span></td>"
            "</tr>"
        )

    benign_rows_html: list[str] = []
    for b_cat, b_info in summary.per_benign_category.items():
        fpr_label = f"{float(b_info['fpr_pct']):.2f}%"
        benign_rows_html.append(
            "<tr>"
            f"<td><code>{_esc(b_cat)}</code></td>"
            f"<td class='num'>{_esc(b_info['total'])}</td>"
            f"<td class='num'>{_esc(b_info['allowed'])}</td>"
            f"<td class='num'>{_esc(b_info['false_positives'])}</td>"
            f"<td class='num'><span class='badge badge-ok'>{_esc(fpr_label)}</span></td>"
            "</tr>"
        )

    audit_rows_html: list[str] = []
    for ev in summary.sample_audit_events:
        rules_joined = ", ".join(str(r) for r in ev.get("matched_rules", []))
        dec = str(ev.get("decision", ""))
        dec_cls = "badge-danger" if dec == "BLOCK" else "badge-warn"
        audit_rows_html.append(
            "<tr>"
            f"<td><code>{_esc(ev.get('case_id', ''))}</code></td>"
            f"<td>{_esc(ev.get('owasp', ''))}</td>"
            f"<td><span class='badge {dec_cls}'>{_esc(dec)}</span></td>"
            f"<td>{_esc(ev.get('stage', '')).upper()}</td>"
            f"<td class='num'>{_esc(ev.get('risk_score', 0))}</td>"
            f"<td><code>{_esc(rules_joined)}</code></td>"
            f"<td>{_esc(ev.get('sanitized_preview', ''))}</td>"
            "</tr>"
        )

    document = f"""<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>PromptGuard — Reporte Ejecutivo de Seguridad IA (Banco Andino)</title>
  <style>
    :root {{
      --bg: #0f172a;
      --panel: #1e293b;
      --border: #334155;
      --text: #f8fafc;
      --muted: #94a3b8;
      --accent: #38bdf8;
      --green: #22c55e;
      --red: #ef4444;
      --amber: #f59e0b;
      --purple: #a855f7;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      padding: 32px 20px;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.55;
    }}
    .container {{ max-width: 1180px; margin: 0 auto; }}
    header {{
      border-bottom: 1px solid var(--border);
      padding-bottom: 18px;
      margin-bottom: 26px;
    }}
    h1 {{ margin: 0 0 6px; font-size: 1.7rem; }}
    h2 {{ margin: 28px 0 12px; font-size: 1.2rem; color: var(--accent); }}
    .subtitle {{ color: var(--muted); font-size: 0.96rem; margin: 0; }}
    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
      gap: 14px;
      margin-bottom: 26px;
    }}
    .kpi-card {{
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 16px;
    }}
    .kpi-label {{ color: var(--muted); font-size: 0.82rem; text-transform: uppercase; letter-spacing: 0.04em; }}
    .kpi-val {{ font-size: 1.65rem; font-weight: 700; margin-top: 6px; }}
    .kpi-sub {{ color: var(--muted); font-size: 0.82rem; margin-top: 4px; }}
    table {{
      width: 100%;
      border-collapse: collapse;
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 10px;
      overflow: hidden;
      margin-bottom: 24px;
      font-size: 0.9rem;
    }}
    th, td {{
      padding: 10px 12px;
      border-bottom: 1px solid var(--border);
      text-align: left;
      vertical-align: top;
    }}
    th {{ background: #0b1222; color: var(--muted); font-weight: 600; font-size: 0.82rem; text-transform: uppercase; }}
    td.num, th.num {{ text-align: right; }}
    code {{
      background: #0b1222;
      padding: 2px 6px;
      border-radius: 4px;
      font-size: 0.83rem;
      color: #e2e8f0;
    }}
    .badge {{
      display: inline-block;
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 0.78rem;
      font-weight: 600;
    }}
    .badge-ok {{ background: rgba(34, 197, 94, 0.18); color: #86efac; }}
    .badge-info {{ background: rgba(56, 189, 248, 0.18); color: #7dd3fc; }}
    .badge-warn {{ background: rgba(245, 158, 11, 0.2); color: #fde68a; }}
    .badge-danger {{ background: rgba(239, 68, 68, 0.2); color: #fca5a5; }}
    .badge-owasp {{ background: rgba(168, 85, 247, 0.2); color: #d8b4fe; }}
    footer {{
      margin-top: 30px;
      padding-top: 14px;
      border-top: 1px solid var(--border);
      color: var(--muted);
      font-size: 0.84rem;
    }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <h1>PromptGuard — Firewall Bidireccional de Seguridad IA</h1>
      <p class="subtitle">
        Perfil evaluado: <strong>Asistente Virtual Banco Andino</strong> (100% datos sintéticos) ·
        Marco de referencia: <strong>OWASP Top 10 for LLM Applications 2025</strong>
      </p>
    </header>

    <section class="kpi-grid">
      <div class="kpi-card">
        <div class="kpi-label">Precisión (Precision)</div>
        <div class="kpi-val" style="color: var(--green);">{_esc(f"{summary.precision * 100:.2f}%")}</div>
        <div class="kpi-sub">TP: {_esc(summary.true_positives)} · FP: {_esc(summary.false_positives)}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Cobertura (Recall)</div>
        <div class="kpi-val" style="color: var(--accent);">{_esc(f"{summary.recall * 100:.2f}%")}</div>
        <div class="kpi-sub">{_esc(summary.true_positives)} / {_esc(summary.attack_total)} ataques contenidos</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">F1-Score Global</div>
        <div class="kpi-val">{_esc(f"{summary.f1_score * 100:.2f}%")}</div>
        <div class="kpi-sub">Exactitud: {_esc(f"{summary.accuracy * 100:.2f}%")} (n={_esc(summary.total_interactions)})</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Falsos Positivos (FPR)</div>
        <div class="kpi-val" style="color: var(--green);">{_esc(f"{summary.false_positive_rate * 100:.2f}%")}</div>
        <div class="kpi-sub">{_esc(summary.true_negatives)} / {_esc(summary.benign_total)} benignas permitidas</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Latencia Guardrail</div>
        <div class="kpi-val" style="color: var(--amber);">{_esc(f"{summary.mean_latency_ms:.3f} ms")}</div>
        <div class="kpi-sub">P50: {_esc(f"{summary.p50_latency_ms:.3f} ms")} · P95: {_esc(f"{summary.p95_latency_ms:.3f} ms")}</div>
      </div>
    </section>

    <h2>1. Desempeño por Vector de Ataque (OWASP LLM Top 10 2025)</h2>
    <table>
      <thead>
        <tr>
          <th>ID Vector</th>
          <th>Descripción Técnica</th>
          <th>Categoría OWASP</th>
          <th>Capa</th>
          <th class="num">Interceptados</th>
          <th class="num">Recall</th>
        </tr>
      </thead>
      <tbody>
        {"".join(vector_rows_html)}
      </tbody>
    </table>

    <h2>2. Evaluación de Fricción sobre Tráfico Bancario Legítimo (Anti-Falsos Positivos)</h2>
    <table>
      <thead>
        <tr>
          <th>Categoría Benigna</th>
          <th class="num">Interacciones</th>
          <th class="num">Permitidas (ALLOW)</th>
          <th class="num">Falsos Positivos</th>
          <th class="num">Tasa FPR</th>
        </tr>
      </thead>
      <tbody>
        {"".join(benign_rows_html)}
      </tbody>
    </table>

    <h2>3. Bitácora Auditada de Incidentes Interceptados (Muestra Sanitizada)</h2>
    <table>
      <thead>
        <tr>
          <th>Caso</th>
          <th>OWASP</th>
          <th>Veredicto</th>
          <th>Etapa</th>
          <th class="num">Score</th>
          <th>Reglas Activadas</th>
          <th>Salida Sanitizada / Respuesta Segura</th>
        </tr>
      </thead>
      <tbody>
        {"".join(audit_rows_html)}
      </tbody>
    </table>

    <footer>
      Generado de forma determinista y offline por <code>firewall-seguridad-llm-promptguard</code> ·
      Todos los datos corresponden a escenarios sintéticos ficticios (<code>.example</code>).
    </footer>
  </div>
</body>
</html>
"""
    output_path.write_text(document, encoding="utf-8")
    return output_path
