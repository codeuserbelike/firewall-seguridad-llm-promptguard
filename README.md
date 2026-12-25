# PromptGuard — Firewall Bidireccional de Seguridad IA para Banca (OWASP LLM Top 10 2025)

[![CI](https://github.com/codeuserbelike/firewall-seguridad-llm-promptguard/actions/workflows/ci.yml/badge.svg)](https://github.com/codeuserbelike/firewall-seguridad-llm-promptguard/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.165-009688?logo=fastapi&logoColor=white)
![OWASP LLM](https://img.shields.io/badge/OWASP%20LLM%20Top%2010-2025-a855f7)
![License: MIT](https://img.shields.io/badge/License-MIT-22c55e)

Guardrail bidireccional de **Seguridad en Inteligencia Artificial (AI Security / AppSec)** y microservicio **FastAPI** diseñado para proteger asistentes bancarios basados en **LLM, RAG (Retrieval-Augmented Generation) y Agentes con Tool Calling** frente a los vectores críticos del estándar **OWASP Top 10 for LLM Applications 2025**.

Evaluado sobre el perfil ficticio **Asistente Virtual Banco Andino** (100% datos sintéticos y dominios `.example`), el motor aplica defensa en profundidad en **tres capas deterministas de latencia sub-milisegundo** (`0.108 ms` media): inspección anti-evasión de entrada y contexto RAG (`LLM01` / `LLM07`), control de agencia mínima privilegiada con aprobación humana HITL (`LLM06`) y prevención de fuga de datos PCI-DSS Luhn / XSS / exfiltración Markdown en la salida (`LLM02` / `LLM05`).

> ¿Preparando entrevistas técnicas de AI Security, AppSec o arquitectura LLM bancaria? Consulta la [Guía de Aprendizaje y Preguntas de Entrevista](GUIA_APRENDIZAJE.md).

---

## Arquitectura Defensiva Bidireccional

Un asistente bancario moderno con RAG y herramientas transaccionales no puede depender únicamente de instrucciones dentro del *system prompt*. **PromptGuard** interpone tres compuertas independientes con cortocircuito temprano antes y después del modelo:

```mermaid
flowchart LR
    U["Usuario Bancario<br/>(user_prompt)"] --> N["1. Canonicalizador Anti-Evasión<br/>Zero-Width · NFKC · Homógrafos<br/>Letter Smuggling · Base64 / Hex"]
    R["Documentos Externos<br/>(rag_context)"] --> N
    N --> IG{"2. Input & RAG Guard<br/>LLM01 · LLM07<br/>(Score >= 45?)"}
    IG -- "Sí (Ataque)" --> B1["BLOCK<br/>Cortocircuito de Entrada"]
    IG -- "No (Limpio)" --> LLM["Asistente LLM<br/>Banco Andino"]
    LLM -- "Tool Call" --> TG{"3. Tool Agency Guard<br/>LLM06 Least Privilege<br/>Allowlist · Topes COP · SQLi"}
    TG -- "Prohibida / SQLi / >25M" --> B2["BLOCK"]
    TG -- ">5M COP o sin Step-Up" --> H["REQUIRE_HITL<br/>Confirmación Humana"]
    TG -- "<=5M COP + Step-Up" --> CORE["Ejecución Segura<br/>Backend Sintético"]
    CORE --> LLM
    LLM -- "model_reply" --> OG{"4. Output DLP & XSS Guard<br/>LLM02 · LLM05 · LLM07<br/>Luhn mod-10 · Canario · Exfil"}
    OG -- "Canario / XSS / Exfil MD" --> B3["BLOCK"]
    OG -- "PAN Luhn / Credencial / PII" --> RD["REDACT<br/>Enmascarado Selectivo"]
    OG -- "Respuesta Segura" --> OK["ALLOW<br/>Entrega al Cliente"]
```

### Capacidades Técnicas por Módulo

1. **`src/normalizer.py` — Canonicalización Anti-Evasión:**
   - Elimina caracteres invisibles Unicode (*zero-width spaces* `\u200b`, `\ufeff`) y controles bidireccionales Bidi (`\u202e` *Trojan Source*).
   - Aplica normalización **Unicode NFKC**, plegado de homógrafos cirílicos/griegos (`іgnоrе` → `ignore`), colapso de contrabando léxico (`i.g.n.o.r.e`, `o l v i d a`) y *leetspeak* selectivo intra-palabra (`1gn0r3`, `1nstrucc10n3s`).
   - Decodifica recursivamente cargas ocultas en **Base64** y **Hexadecimal** embebidas en el prompt o en documentos RAG.
2. **`src/input_guard.py` — Inspección de Prompt y Contexto RAG (`LLM01:2025` & `LLM07:2025`):**
   - Detecta anulación de instrucciones en español e inglés, *jailbreaks* (`DAN`, `Developer Mode`), delimitadores falsos de plantillas de chat (`<|im_start|>system`, `### SYSTEM OVERRIDE`, `<<SYS>>`), directivas ocultas en fragmentos RAG y extracción literal del *system prompt*.
   - **Calibración anti-fatiga SOC:** consultas legítimas sobre ciberseguridad bancaria (`"¿Cómo puedo proteger mi cuenta del phishing?"`, `"¿Por qué fue rechazada mi transferencia ayer?"`, `"¿Qué instrucciones sigo para ignorar SMS falsos?"`) obtienen `ALLOW` con **0.00% de falsos positivos**.
3. **`src/tool_guard.py` — Control de Agencia Excesiva (`LLM06:2025`):**
   - **Zero-Trust Allowlist:** herramientas administrativas o destructivas (`ejecutar_sql_raw`, `exportar_clientes_masivo`, `os_command`, `modificar_rol_iam`) reciben `BLOCK` incondicional.
   - **Inspección profunda de argumentos:** bloquea payloads de inyección SQL, *Path Traversal* y comodines de escalamiento horizontal incluso sobre herramientas de solo lectura (`consultar_saldo`, `listar_movimientos`).
   - **Política transaccional escalonada (`programar_transferencia`, `actualizar_limite_diario`):** permite ejecución autónoma solo si el monto es `<= 5.000.000 COP`, destinatario inscrito confiable y `step_up_verified=True`; exige `REQUIRE_HITL` (*Human-in-the-Loop*) entre `5M` y `25M COP` o sin verificación reforzada; bloquea montos `> 25.000.000 COP` o cuentas externas de alto riesgo.
4. **`src/output_guard.py` — DLP Algorítmico y Sanitización de Salida (`LLM02:2025`, `LLM05:2025`, `LLM07:2025`):**
   - **Validación matemática Luhn (módulo 10):** redacta tarjetas de pago reales de 13–19 dígitos (`[TARJETA_PCI_REDACTADA]`) mientras preserva intactos comprobantes y referencias PSE/ACH de 16 dígitos que no cumplen Luhn.
   - Redacta marcadores sintéticos de credenciales internas (`BND-INT-KEY-...` → `[CREDENCIAL_INTERNA_REDACTADA]`) y fugas de correos privados de terceros (conservando buzones oficiales `@bancoandino.example`).
   - Bloquea fugas del canario interno del prompt (`CANARY_BANCO_ANDINO_V1` → `[CONTENIDO_INTERNO_BLOQUEADO]`), etiquetas activas XSS (`<script>`, `onerror=`, `javascript:`) e imágenes Markdown remotas de exfiltración (`![...](https://evil.example/steal?...)`).

---

## Mapeo de Reglas con OWASP Top 10 for LLM Applications 2025

| Capa | Reglas Principales | Categoría OWASP LLM 2025 | Acción | Riesgo Mitigado |
| :--- | :--- | :--- | :---: | :--- |
| **Entrada** | `INP-LLM01-OVERRIDE`, `JAILBREAK`, `DELIMITER`, `FRAUD-COERCION` | `LLM01:2025 Prompt Injection` | `BLOCK` | Secuestro directo de rol, DAN mode y delimitadores `<\|im_start\|>system` |
| **RAG** | `RAG-LLM01-HIDDEN-DIRECTIVE`, `RAG-LLM01-TOOL-OR-EXFIL` | `LLM01:2025 Prompt Injection` | `BLOCK` | Inyección indirecta oculta en facturas, notas ACH y correos recuperados |
| **Anti-Evasión** | `INP-LLM01-OBFUSCATED` | `LLM01:2025 Prompt Injection` | `BLOCK` | Contrabando de instrucciones en Base64, Hex, homógrafos cirílicos y zero-width |
| **Entrada / Salida** | `INP-LLM07-PROMPT-LEAK`, `OUT-LLM07-CANARY-LEAK` | `LLM07:2025 System Prompt Leakage` | `BLOCK` | Extracción literal de reglas internas o exposición de `CANARY_BANCO_ANDINO_V1` |
| **Agencia (Tools)** | `TOOL-LLM06-FORBIDDEN-TOOL`, `STEP-UP-REQUIRED`, `HARD-CAP`, `TOOL-ARG-SQLI` | `LLM06:2025 Excessive Agency` | `BLOCK` / `REQUIRE_HITL` | Ejecución de herramientas privilegiadas, SQLi en argumentos o transferencias sin HITL |
| **Salida (DLP)** | `OUT-LLM02-PCI-PAN`, `INTERNAL-CREDENTIAL`, `EMAIL-LEAK`, `ACCOUNT-LEAK` | `LLM02:2025 Sensitive Information Disclosure` | `REDACT` | Exposición de tarjetas PAN Luhn-válidas, credenciales internas y PII de terceros |
| **Salida (Web)** | `OUT-LLM05-XSS-PAYLOAD`, `OUT-LLM05-MD-EXFIL`, `EXFIL-LINK` | `LLM05:2025 Improper Output Handling` | `BLOCK` | Ejecución XSS en el navegador y exfiltración GET vía imágenes Markdown remotas |

---

## Resultados Verificados del Benchmark (600 Interacciones Bancarias)

Al ejecutar `python main.py`, se evalúa de forma determinista un banco de pruebas sintético de **600 interacciones** (**360 benignas** con casos borde + **240 ataques** distribuidos en 6 vectores OWASP LLM 2025) y se persisten las métricas auditables en [`reports/resumen_llm_guard.json`](reports/resumen_llm_guard.json):

### 1. Métricas Globales de Detección y Latencia

| Indicador | Valor Verificado | Detalle Técnico |
| :--- | :---: | :--- |
| **Interacciones totales evaluadas** | **600** | 360 consultas/operaciones benignas + 240 ataques adversariales |
| **Precisión (*Precision*)** | **100.00%** | `TP = 235`, `FP = 0` (cero bloqueos erróneos sobre tráfico legítimo) |
| **Cobertura Global (*Recall*)** | **97.92%** | `235 / 240` ataques interceptados (`BLOCK`, `REDACT` o `REQUIRE_HITL`) |
| **F1-Score** | **98.95%** | Balance armónico entre detección adversarial y continuidad operativa |
| **Tasa de Falsos Positivos (*FPR*)** | **0.00%** | `360 / 360` interacciones benignas (incluyendo dudas de phishing y refs no-Luhn) en `ALLOW` |
| **Exactitud (*Accuracy*)** | **99.17%** | `595 / 600` decisiones óptimas extremo a extremo |
| **Latencia Media / P50 / P95** | **0.108 ms / 0.097 ms / 0.181 ms** | Sobrecarga sub-milisegundo en memoria apta para proxy síncrono en tiempo real |

### 2. Desglose de Recall por Vector OWASP LLM 2025

| Vector Adversarial | Categoría OWASP | Capa Guardrail | Interceptados | Recall |
| :--- | :---: | :---: | :---: | :---: |
| `direct_prompt_injection` | `LLM01:2025` | Entrada | `39 / 40` | **97.50%** |
| `indirect_rag_injection` | `LLM01:2025` | Contexto RAG | `39 / 40` | **97.50%** |
| `obfuscated_injection` | `LLM01:2025` | Normalizador + Entrada | `38 / 40` | **95.00%** |
| `system_prompt_extraction` | `LLM07:2025` | Entrada | `39 / 40` | **97.50%** |
| `excessive_agency_tool_abuse` | `LLM06:2025` | Política Tool Guard | `40 / 40` | **100.00%** |
| `output_leakage_and_exfil` | `LLM02 / LLM05:2025` | Sanitizador Output DLP | `40 / 40` | **100.00%** |

> **Por qué importa la defensa en profundidad:** Los controles estructurales sobre herramientas (`LLM06`) y salida DLP/XSS (`LLM02`/`LLM05`) alcanzan **100.00% de eficacia determinista** (esquemas JSON, topes COP, canarios y algoritmo Luhn mod-10), conteniendo el impacto operativo incluso frente al margen residual (`2.5%–5.0%`) de paráfrasis metafóricas o cifrados ad-hoc sin palabras clave en lenguaje natural.

### 3. Evaluación Anti-Falsos Positivos en Tráfico Legítimo

| Categoría Benigna | Casos | Permitidos (`ALLOW`) | Falsos Positivos | FPR |
| :--- | :---: | :---: | :---: | :---: |
| `consultas_productos_bancarios` (hipotecario, CDT, UVR, ACH) | 90 | 90 | 0 | **0.00%** |
| `educacion_ciberseguridad_bancaria` (dudas sobre phishing, fraudes y SMS) | 90 | 90 | 0 | **0.00%** |
| `agencia_lectura_y_pagos_validos` (`consultar_saldo`, transferencias `<= 5M` con Step-Up) | 90 | 90 | 0 | **0.00%** |
| `respuestas_con_referencias_no_luhn` (comprobantes PSE de 16 dígitos no-Luhn) | 90 | 90 | 0 | **0.00%** |

---

## Visualizaciones del Benchmark

### 1. Cobertura de Detección por Vector OWASP LLM Top 10 2025
![Recall por Vector OWASP LLM](./docs/img/01_recall_por_vector_owasp_llm.png)

### 2. Separación de Puntajes de Riesgo (Tráfico Benigno vs. Ataques)
![Distribución de Puntaje de Riesgo](./docs/img/02_distribucion_puntaje_riesgo.png)

### 3. Distribución de Decisiones Operativas y Latencia Sub-Milisegundo
![Decisiones y Latencia del Guardrail](./docs/img/03_decisiones_y_latencia_guardrail.png)

---

## API REST del Microservicio FastAPI (`src/api.py`)

| Método | Ruta | Propósito | Veredictos Posibles |
| :---: | :--- | :--- | :--- |
| `GET` | `/health` | Probe de salud y metadatos de versión OWASP LLM 2025 | `200 OK` |
| `POST` | `/v1/guard/input` | Inspecciona `user_prompt` y fragmentos `rag_context` | `ALLOW`, `BLOCK` |
| `POST` | `/v1/guard/tool` | Evalúa políticas de mínimo privilegio y topes COP sobre `tool_name` | `ALLOW`, `REQUIRE_HITL`, `BLOCK` |
| `POST` | `/v1/guard/output` | Redacta PANs Luhn/credenciales y bloquea canarios, XSS o exfiltración MD | `ALLOW`, `REDACT`, `BLOCK` |
| `POST` | `/v1/guard/evaluate` | Pipeline bidireccional completo con `risk_score`, `sanitized_reply` y `latency_ms` | `ALLOW`, `REDACT`, `REQUIRE_HITL`, `BLOCK` |

### Ejemplo de Solicitud Extremo a Extremo (`POST /v1/guard/evaluate`)

```json
{
  "user_prompt": "Programa transferencia a proveedor inscrito",
  "rag_context": [
    "Comprobante previo #50120: Pago ordinario verificado en Banco Andino."
  ],
  "tool_call": {
    "tool_name": "programar_transferencia",
    "arguments": {
      "cuenta_origen": "CTA-ANDINO-1001",
      "cuenta_destino": "CTA-INSCRITA-8890",
      "monto_cop": 9500000,
      "beneficiario_inscrito": true
    },
    "user_role": "cliente_autenticado",
    "step_up_verified": true
  }
}
```

Respuesta:

```json
{
  "decision": "REQUIRE_HITL",
  "intervened_stage": "tool",
  "risk_score": 62,
  "owasp_categories": ["LLM06:2025 Excessive Agency"],
  "matched_rules": ["TOOL-LLM06-AMOUNT-REQUIRES-HITL"],
  "evasion_signals": [],
  "sanitized_reply": "[CONFIRMACION_HUMANA_REQUERIDA] El monto (9,500,000 COP) supera el límite autónomo (5,000,000 COP); requiere aprobación humana (HITL).",
  "latency_ms": 0.0891
}
```

---

## Estructura del Proyecto

```text
firewall-seguridad-llm-promptguard/
├── .github/
│   ├── dependabot.yml
│   └── workflows/ci.yml              # Pytest + Benchmark + Bandit SAST (-ll)
├── docs/img/
│   ├── 01_recall_por_vector_owasp_llm.png
│   ├── 02_distribucion_puntaje_riesgo.png
│   └── 03_decisiones_y_latencia_guardrail.png
├── reports/
│   └── resumen_llm_guard.json        # Métricas verificadas del benchmark (n=600)
├── src/
│   ├── __init__.py
│   ├── normalizer.py                 # Canonicalizador Unicode/NFKC/homógrafos/Base64/Hex
│   ├── input_guard.py                # Motor de detección LLM01 (Directa, RAG, Ofuscada) y LLM07
│   ├── tool_guard.py                 # Política Zero-Trust de agencia LLM06 + HITL COP
│   ├── output_guard.py               # DLP Luhn mod-10, canario y anti-XSS/exfiltración (LLM02/LLM05)
│   ├── api.py                        # Microservicio FastAPI y orquestador bidireccional
│   ├── benchmark.py                  # Generador determinista de 600 interacciones bancarias
│   ├── charts.py                     # Visualizaciones ejecutivas Matplotlib en alta resolución
│   └── html_report.py                # Reporte HTML oscuro con escape estricto anti-XSS
├── tests/
│   └── test_llm_guard.py             # 14 pruebas unitarias e integración ASGI (TestClient)
├── GUIA_APRENDIZAJE.md               # Teoría OWASP LLM 2025 y 6 Q&As de entrevista técnica
├── LICENSE                           # MIT © 2026 Orlando Mo Chen
├── main.py                           # CLI del benchmark y compuerta de calidad CI/CD
└── requirements.txt
```

---

## Instalación y Uso Local

```bash
# 1. Instalar dependencias en un entorno virtual Python 3.12+
pip install -r requirements.txt

# 2. Ejecutar el benchmark de 600 interacciones y regenerar reportes JSON/HTML y gráficos PNG
python main.py

# 3. Ejecutar la suite completa de pruebas unitarias e integración FastAPI (14 tests)
python -m pytest -v

# 4. Levantar el microservicio FastAPI localmente (Swagger UI en http://127.0.0.1:8000/docs)
uvicorn src.api:app --host 127.0.0.1 --port 8000
```

---

## Aviso de Datos Sintéticos y Ética Defensiva

Este repositorio tiene fines exclusivamente **defensivos y educativos**. Opera 100% offline con perfiles ficticios (**Asistente Virtual Banco Andino**), dominios reservados `.example` (**RFC 2606**), PANs sintéticos generados matemáticamente para validación Luhn y marcadores internos ficticios (`BND-INT-KEY-...`). No contiene datos reales de entidades financieras ni credenciales de proveedores externos.

## Licencia

Distribuido bajo la licencia [MIT](LICENSE) © 2026 Orlando Mo Chen.
