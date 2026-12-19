#!/var/ossec/framework/python/bin/python3
"""SmartSOC: Wazuh -> LLM local (Ollama) -> TheHive.

Wazuh ejecuta este script como integración personalizada:
    custom-thehive <alert_file> <api_key> <hook_url>

Lee la alerta, pide a un LLM local un triaje estructurado y crea una
alerta enriquecida (con observables) en TheHive.
"""
from __future__ import annotations  # el Python de Wazuh 4.7 es < 3.10 (sintaxis str | None)

import json
import os
import sys
from datetime import datetime, timezone

import requests

OLLAMA_URL = os.getenv("SMARTSOC_OLLAMA_URL", "http://172.17.0.1:11434/api/generate")
OLLAMA_MODEL = os.getenv("SMARTSOC_MODEL", "tinyllama")
OLLAMA_TIMEOUT = int(os.getenv("SMARTSOC_OLLAMA_TIMEOUT", "60"))
# IPs separadas por comas. Vacío = procesar todas (en el TFM se filtraba la IP del atacante de laboratorio).
SRC_ALLOWLIST = {ip.strip() for ip in os.getenv("SMARTSOC_SRC_FILTER", "").split(",") if ip.strip()}
# Agentes que siempre pasan a TheHive, separados por comas. Vacío = todos los agentes.
AGENT_ALLOWLIST = {a.strip() for a in os.getenv("SMARTSOC_AGENTS", "").split(",") if a.strip()}
# Los agentes fuera de la lista solo pasan si la alerta llega a este nivel (12 = "critica").
OTHER_AGENTS_MIN_LEVEL = int(os.getenv("SMARTSOC_OTHER_MIN_LEVEL", "12"))
VERIFY_TLS =os.getenv("SMARTSOC_VERIFY_TLS", "false").lower() == "true"
LOG_FILE = os.getenv("SMARTSOC_LOG", "/var/ossec/logs/integrations.log")

# Prompt, preparar_variables() y calcular_severidad() vienen de tests/alerta_triaje.py (banco de
# pruebas con LangChain). Un test comprueba que ambas copias coinciden.
SISTEMA_PROMPT = """Eres un analista de seguridad de la información. Tu tarea es analizar alertas de seguridad generadas por Wazuh

CRITERIOS DE SEVERIDAD:
Parte del nivel Wazuh de la alerta:
- baja: nivel Wazuh 1-3.
- media: nivel Wazuh 4-7.
- alta: nivel Wazuh 8-11.
- critica: nivel Wazuh 12-15.

Ajustes sobre ese punto de partida:
- Si la táctica MITRE es Defense Evasion, sube un nivel (máximo critica).
- Si concluyes que es un falso positivo, la severidad es baja.

CRITERIOS DE FALSO POSITIVO:
- True si la alerta es una firma genérica sobre binarios del sistema (p. ej. rootcheck
  sobre /usr/bin/*) sin otra actividad sospechosa, o si responde a una tarea legítima.
- False si hay indicios de un actor: IP origen externa, usuarios inexistentes,
  repeticiones en poco tiempo o cambios en la seguridad del equipo.

DEBES DEVOLVER:
- resumen: 2-3 frases en español sobre qué ha pasado y por qué importa.
- severidad: baja, media, alta o critica, según los criterios.
- tecnica_mitre: ID y nombre, p. ej. "T1110 Brute Force".
- acciones: entre 2 y 4 acciones concretas para el analista (p. ej. "Bloquear la IP origen", "Escalar a N2").
- falso_positivo: true o false.

EJEMPLOS (imita el estilo, no copies el contenido):

Ejemplo 1
Alerta: regla 5503 - PAM: User login failed. Nivel 5. Táctica: Credential Access.
- severidad: media
- tecnica_mitre: T1110 Brute Force
- acciones: ["Comprobar si el usuario existe en el equipo", "Buscar más fallos desde la misma IP en la última hora"]
- falso_positivo: false

Ejemplo 2
Alerta: regla 510 - Host-based anomaly detection event (rootcheck) sobre /usr/bin/diff. Nivel 7.
- severidad: baja
- tecnica_mitre: T1014 Rootkit
- acciones: ["Verificar el hash del binario con el paquete oficial (debsums)", "Cerrar como falso positivo si coincide"]
- falso_positivo: true

Ejemplo 3
Alerta: regla 5551 - PAM: Multiple failed logins in a small period of time. Nivel 10. Táctica: Credential Access.
- severidad: alta
- tecnica_mitre: T1110 Brute Force
- acciones: ["Bloquear la IP origen en el firewall", "Comprobar si hubo algún login correcto desde esa IP"]
- falso_positivo: false

"""

ALERTA_PROMPT = """Analiza la siguiente alerta de Wazuh.

Regla: {regla_id} - {regla_descripcion}
Nivel Wazuh (0-15): {nivel}
Grupos: {grupos}
Equipo afectado: {agente}
MITRE (según Wazuh): {mitre}
Log: {log}"""

# Esquema que Ollama obliga a cumplir al modelo.
TRIAGE_SCHEMA = {
    "type": "object",
    "properties": {
        "resumen": {"type": "string"},
        "severidad": {"type": "string", "enum": ["baja", "media", "alta", "critica"]},
        "tecnica_mitre": {"type": "string"},
        "acciones": {"type": "array", "items": {"type": "string"}, "minItems": 1},
        "falso_positivo": {"type": "boolean"},
    },
    "required": ["resumen", "severidad", "tecnica_mitre", "acciones", "falso_positivo"],
}

SEVERITY_MAP = {"baja": 1, "media": 2, "alta": 3, "critica": 4}


def log(msg: str) -> None:
    try:
        with open(LOG_FILE, "a") as f:
            f.write(f"{datetime.now(timezone.utc).isoformat()} [smartsoc] {msg}\n")
    except OSError:
        print(msg, file=sys.stderr)


def extract_src_ip(alert: dict) -> str | None:
    data = alert.get("data", {})
    eventdata = data.get("win", {}).get("eventdata", {})
    ip = (
        data.get("srcip")
        or eventdata.get("sourceAddress")
        or eventdata.get("sourceIp")
        or eventdata.get("ipAddress")      # 4624/4625/4769 (también en el replay ITDR)
    )
    if not ip or ip in ("-", "::1", "127.0.0.1"):
        return None
    return ip.removeprefix("::ffff:")    # IPv4 mapeada en IPv6 (4769)


def should_forward(alert: dict, agents: set[str] = AGENT_ALLOWLIST,
                   min_level: int = OTHER_AGENTS_MIN_LEVEL) -> bool:
    """Agentes de la lista: siempre. Resto: solo alertas de nivel >= min_level."""
    if not agents or alert.get("agent", {}).get("name") in agents:
        return True
    return int(alert.get("rule", {}).get("level", 0)) >= min_level


def preparar_variables(alerta: dict) -> dict:
    """Extrae de la alerta de Wazuh los datos que necesita el prompt."""
    regla = alerta.get("rule", {})
    mitre = regla.get("mitre", {})

    if mitre:
        mitre_txt = ", ".join(
            f"{id_} {tec}" for id_, tec in zip(mitre.get("id", []), mitre.get("technique", []))
        ) + f" (táctica: {', '.join(mitre.get('tactic', []))})"
    else:
        mitre_txt = "no indicado"

    return {
        "regla_id": regla.get("id", "desconocida"),
        "regla_descripcion": regla.get("description", ""),
        "nivel": regla.get("level", 0),
        "grupos": ", ".join(regla.get("groups", [])),
        "agente": alerta.get("agent", {}).get("name", "desconocido"),
        "mitre": mitre_txt,
        "log": alerta.get("full_log", "")[:4000],
    }


def calcular_severidad(alerta: dict, falso_positivo: bool) -> str:
    """Aplica la tabla de criterios sin depender del LLM."""
    regla = alerta.get("rule", {})
    nivel = int(regla.get("level", 0))
    escala = ["baja", "media", "alta", "critica"]

    if nivel >= 12:
        pos = 3
    elif nivel >= 8:
        pos = 2
    elif nivel >= 4:
        pos = 1
    else:
        pos = 0

    if "Defense Evasion" in regla.get("mitre", {}).get("tactic", []):
        pos = min(pos + 1, 3)   # sube uno, sin pasarse de "critica"

    # El LLM solo puede rebajar alertas que no lleguen a "alta": un falso positivo
    # mal juzgado no debe esconder un ataque real.
    if falso_positivo and pos < 2:
        return "baja"

    return escala[pos]


def ask_llm(alert: dict) -> dict:
    """Devuelve el triaje del LLM; si falla o no es JSON, degrada a texto libre."""
    payload = {
        "model": OLLAMA_MODEL,
        "system": SISTEMA_PROMPT,
        "prompt": ALERTA_PROMPT.format(**preparar_variables(alert)),
        "stream": False,
        "format": TRIAGE_SCHEMA,
        "options": {"temperature": 0},
    }
    try:
        r = requests.post(OLLAMA_URL, json=payload, timeout=OLLAMA_TIMEOUT)
        r.raise_for_status()
        raw = r.json().get("response", "")
    except Exception as e:  # el SOC no debe perder la alerta si la IA cae
        log(f"[WARN] LLM no disponible: {e}")
        return {"resumen": "IA local no disponible; revisar log manualmente.", "acciones": []}
    try:
        triage = json.loads(raw)
    except json.JSONDecodeError:
        triage = None
    if not isinstance(triage, dict):
        return {"resumen": raw.strip() or "IA local sin respuesta.", "acciones": []}
    return triage


def build_alert(alert: dict, triage: dict, src_ip: str | None) -> dict:
    rule = alert.get("rule", {})
    level = int(rule.get("level", 0))
    # La severidad la decide Python, no el LLM; "is True" ignora valores raros.
    falso_positivo = triage.get("falso_positivo") is True
    severity = SEVERITY_MAP[calcular_severidad(alert, falso_positivo)]
    acciones = "\n".join(f"- {a}" for a in triage.get("acciones", []) or []) or "- (sin sugerencias)"
    agent = alert.get("agent", {})

    description = (
        f"### Análisis IA ({OLLAMA_MODEL})\n{triage.get('resumen', '')}\n\n"
        f"**Técnica MITRE (sugerida):** {triage.get('tecnica_mitre') or 'desconocida'}\n\n"
        f"**¿Falso positivo? (opinión de la IA):** {'probable' if falso_positivo else 'no indicado'}\n\n"
        f"**Acciones recomendadas:**\n{acciones}\n\n"
        f"### Detalles Wazuh\n"
        f"* **Regla:** {rule.get('id')} – {rule.get('description')} (nivel {level})\n"
        f"* **Agente:** {agent.get('name')} ({agent.get('ip', 'n/a')})\n"
        f"* **IP origen:** {src_ip or 'n/a'}\n"
        f"* **Log:** `{alert.get('full_log', 'Sin registro detallado')}`\n\n"
        f"_Triaje generado automáticamente: validar antes de actuar._"
    )

    observables = []
    if src_ip:
        observables.append({"dataType": "ip", "data": src_ip, "message": "IP origen"})
    if agent.get("name"):
        observables.append({"dataType": "hostname", "data": agent["name"], "message": "Host afectado"})

    tags = ["wazuh", "smartsoc", f"rule:{rule.get('id')}"]
    tags += [f"mitre:{t}" for t in rule.get("mitre", {}).get("id", [])]
    if "itdr" in rule.get("groups", []):
        tags.append("itdr")

    return {
        "type": "SIEM-Alert",
        "source": "Wazuh-SmartSOC",
        "sourceRef": str(alert.get("id", datetime.now().timestamp())),
        "title": f"[Wazuh] {rule.get('description', 'Alerta de seguridad')} – {src_ip or agent.get('name', '')}",
        "description": description,
        "severity": severity,
        "tags": tags,
        "observables": observables,
    }


def main(argv: list[str]) -> int:
    if len(argv) < 4:
        print("Uso: custom-thehive <alert_file> <api_key> <hook_url>", file=sys.stderr)
        return 1
    alert_file, api_key, hook_url = argv[1], argv[2], argv[3].rstrip("/")

    try:
        with open(alert_file) as f:
            alert = json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        log(f"[ERROR] No se pudo leer la alerta: {e}")
        return 1

    src_ip = extract_src_ip(alert)
    if SRC_ALLOWLIST and src_ip not in SRC_ALLOWLIST:
        return 0
    if not should_forward(alert):
        return 0

    rule = alert.get("rule", {})
    triage = ask_llm(alert)
    payload = build_alert(alert, triage, src_ip)

    try:
        r = requests.post(
            f"{hook_url}/api/v1/alert",
            json=payload,
            headers={"Authorization": f"Bearer {api_key}"},
            verify=VERIFY_TLS,
            timeout=15,
        )
        log(f"[OK] TheHive status={r.status_code} src={src_ip} rule={rule.get('id')}")
        return 0 if r.ok else 1
    except requests.RequestException as e:
        log(f"[ERROR] Envío a TheHive: {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
