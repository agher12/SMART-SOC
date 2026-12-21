#!/var/ossec/framework/python/bin/python3
"""SmartSOC: Wazuh -> LLM local (Ollama) -> TheHive.

Wazuh ejecuta este script como integración personalizada:
    custom-thehive <alert_file> <api_key> <hook_url>

Lee la alerta, pide a un LLM local un triaje estructurado y crea una
alerta enriquecida (observables y campos personalizados) en TheHive.
Agrupa eventos repetidos (mismo agente, regla e IP) en una sola alerta y
promociona a caso las alertas graves que la IA no ve como falso positivo; si ya hay
un caso abierto de la misma regla y agente, la une a él. Las reglas de operación
(salud de Wazuh) no abren caso.
"""
from __future__ import annotations  # el Python de Wazuh 4.7 es < 3.10 (sintaxis str | None)

import json
import os
import re
import sys
import time
from datetime import datetime, timezone

import requests

try:
    import fcntl  # solo Linux (contenedor de Wazuh); en Windows los tests corren sin bloqueo
except ImportError:
    fcntl = None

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
# Agrupado: eventos con la misma clave (agente, regla, IP) dentro de esta ventana suman en la misma alerta.
GROUP_WINDOW = int(os.getenv("SMARTSOC_GROUP_WINDOW", "600"))
GROUP_STATE = os.getenv("SMARTSOC_GROUP_STATE", "/var/ossec/logs/smartsoc_grupos.json")
# Promoción automática a caso (plantilla de TheHive) de las alertas graves que no son FP según la IA.
AUTOCASE = os.getenv("SMARTSOC_AUTOCASE", "true").lower() == "true"
CASE_TEMPLATE = os.getenv("SMARTSOC_CASE_TEMPLATE", "SOC-Incidente")
AUTOCASE_SEVERITIES = {"alta", "critica"}
# ¿Puede la opinión de FP de la IA rebajar la severidad o evitar el caso automático? Por defecto no
# (evaluación del 21-12: recall de FP 0/14 y solo dijo FP cuando se lo ordenó una prompt injection).
# El FP se decide con las reglas de tuning (smartsoc_tuning.xml); la IA queda como opinión (fp-ia).
FP_IA_DECIDE = os.getenv("SMARTSOC_FP_IA_DECIDE", "false").lower() == "true"
# Grupos de reglas de operación (salud de Wazuh, no ataques): llegan a TheHive con la etiqueta
# "operacion", como mucho con severidad "media" y sin caso automático.
OPS_GROUPS = {g.strip() for g in os.getenv("SMARTSOC_OPS_GROUPS", "agent_flooding").split(",") if g.strip()}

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


def es_operacion(alert: dict, groups: set[str] = OPS_GROUPS) -> bool:
    """True si la regla es de salud de la plataforma (p. ej. cola del agente saturada)."""
    return bool(groups & set(alert.get("rule", {}).get("groups", [])))


def build_alert(alert: dict, triage: dict, src_ip: str | None) -> dict:
    rule = alert.get("rule", {})
    level = int(rule.get("level", 0))
    # La severidad la decide Python, no el LLM; "is True" ignora valores raros.
    falso_positivo = triage.get("falso_positivo") is True
    sev_final = calcular_severidad(alert, falso_positivo and FP_IA_DECIDE)
    operacion = es_operacion(alert)
    if operacion and SEVERITY_MAP[sev_final] > SEVERITY_MAP["media"]:
        sev_final = "media"
    severity = SEVERITY_MAP[sev_final]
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

    observables = extract_observables(alert, src_ip)

    tags = ["wazuh", "smartsoc", f"rule:{rule.get('id')}"]
    tags += [f"mitre:{t}" for t in rule.get("mitre", {}).get("id", [])]
    if "itdr" in rule.get("groups", []):
        tags.append("itdr")
    if operacion:
        tags.append("operacion")

    return {
        "type": "SIEM-Alert",
        "source": "Wazuh-SmartSOC",
        "sourceRef": str(alert.get("id", datetime.now().timestamp())),
        "title": f"[Wazuh] {rule.get('description', 'Alerta de seguridad')} – {src_ip or agent.get('name', '')}",
        "description": description,
        "severity": severity,
        "tags": tags,
        "observables": observables,
        "customFields": build_custom_fields(alert, triage, sev_final),
    }


def build_custom_fields(alert: dict, triage: dict, sev_final: str) -> dict:
    """Campos filtrables en TheHive: separa lo que dice la IA de lo que decide Python."""
    rule = alert.get("rule", {})
    campos = {
        "wazuh-regla": str(rule.get("id", "")),
        "wazuh-nivel": int(rule.get("level", 0)),
        "wazuh-agente": alert.get("agent", {}).get("name", ""),
        "severidad-final": sev_final,
        "fp-ia": triage.get("falso_positivo") is True,
        "eventos": 1,
    }
    if triage.get("severidad") in SEVERITY_MAP:
        campos["severidad-llm"] = triage["severidad"]
    tacticas = rule.get("mitre", {}).get("tactic", [])
    if tacticas:
        campos["mitre-tactica"] = ", ".join(tacticas)
    return campos


def extract_observables(alert: dict, src_ip: str | None) -> list[dict]:
    """IP, host, cuentas, proceso, fichero, hash y clave de registro, sin duplicados."""
    data = alert.get("data", {})
    ed = data.get("win", {}).get("eventdata", {})
    obs: list[dict] = []

    def add(tipo: str, valor, msg: str) -> None:
        valor = str(valor or "").strip()
        if valor and valor != "-" and not any(o["dataType"] == tipo and o["data"] == valor for o in obs):
            obs.append({"dataType": tipo, "data": valor, "message": msg})

    add("ip", src_ip, "IP origen")
    add("hostname", alert.get("agent", {}).get("name"), "Host afectado (agente Wazuh)")
    add("hostname", data.get("win", {}).get("system", {}).get("computer"), "Equipo del evento")
    for campo, msg in (("srcuser", "Cuenta origen"), ("dstuser", "Cuenta destino")):
        add("user-account", data.get(campo), msg)
    for campo, msg in (("targetUserName", "Cuenta objetivo"), ("subjectUserName", "Cuenta que actúa"),
                       ("user", "Usuario del proceso"), ("serviceName", "Servicio / cuenta con SPN"),
                       ("memberName", "Miembro añadido")):
        add("user-account", ed.get(campo), msg)
    add("filename", ed.get("image"), "Proceso")
    add("filename", ed.get("targetFilename"), "Fichero creado")
    add("registry", ed.get("targetObject"), "Clave de registro")
    m = re.search(r"SHA256=([0-9A-Fa-f]{64})", ed.get("hashes", ""))
    if m:
        add("hash", m.group(1).lower(), "SHA256 del proceso")
    return obs


def group_key(alert: dict, src_ip: str | None) -> str:
    return f"{alert.get('agent', {}).get('name', '')}|{alert.get('rule', {}).get('id', '')}|{src_ip or ''}"


def group_event(key: str, now: float | None = None, path: str = GROUP_STATE,
                window: int = GROUP_WINDOW) -> tuple[bool, dict]:
    """Registra el evento. Devuelve (es_nuevo, entrada). La entrada se reserva antes de llamar
    al LLM para que los eventos que llegan mientras tanto sumen en vez de crear otra alerta."""
    now = now or time.time()
    with open(path + ".lock", "w") as lock:
        if fcntl:
            fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            with open(path) as f:
                estado = json.load(f)
        except (OSError, json.JSONDecodeError):
            estado = {}
        estado = {k: v for k, v in estado.items() if now - v.get("last", 0) <= window}
        entrada = estado.get(key)
        nuevo = entrada is None
        if nuevo:
            entrada = {"count": 1, "first": now, "last": now, "id": None}
        else:
            entrada["count"] += 1
            entrada["last"] = now
        estado[key] = entrada
        with open(path, "w") as f:
            json.dump(estado, f)
    return nuevo, dict(entrada)


def group_set_id(key: str, alert_id: str, path: str = GROUP_STATE) -> int:
    """Guarda el ID de TheHive de la alerta del grupo y devuelve el contador actual."""
    with open(path + ".lock", "w") as lock:
        if fcntl:
            fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            with open(path) as f:
                estado = json.load(f)
        except (OSError, json.JSONDecodeError):
            return 1
        if key in estado:
            estado[key]["id"] = alert_id
            with open(path, "w") as f:
                json.dump(estado, f)
            return estado[key]["count"]
        return 1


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
    headers = {"Authorization": f"Bearer {api_key}"}
    key = group_key(alert, src_ip)
    try:
        nuevo, entrada = group_event(key)
    except OSError as e:  # sin estado, se procesa como siempre
        log(f"[WARN] Agrupado no disponible: {e}")
        nuevo, entrada = True, {"count": 1, "id": None}

    if not nuevo:
        # Evento repetido: no se llama al LLM, solo se actualiza el contador de la alerta existente.
        if entrada.get("id"):
            update_count(hook_url, headers, entrada["id"], entrada["count"])
        log(f"[GRUPO] {key} eventos={entrada['count']} alerta={entrada.get('id') or 'pendiente'}")
        return 0

    triage = ask_llm(alert)
    payload = build_alert(alert, triage, src_ip)

    try:
        r = requests.post(f"{hook_url}/api/v1/alert", json=payload, headers=headers,
                          verify=VERIFY_TLS, timeout=15)
        log(f"[OK] TheHive status={r.status_code} src={src_ip} rule={rule.get('id')}")
        if not r.ok:
            log(f"[ERROR] TheHive respondió: {r.text[:300]}")
            return 1
    except requests.RequestException as e:
        log(f"[ERROR] Envío a TheHive: {e}")
        return 1

    alert_id = r.json().get("_id")
    if alert_id:
        try:
            count = group_set_id(key, alert_id)
            if count > 1:  # llegaron repetidos mientras el LLM pensaba
                update_count(hook_url, headers, alert_id, count)
        except OSError:
            pass
        sev_final = payload["customFields"]["severidad-final"]
        fp_bloquea = FP_IA_DECIDE and payload["customFields"]["fp-ia"]
        if AUTOCASE and sev_final in AUTOCASE_SEVERITIES and not fp_bloquea:
            case_id = find_open_case(hook_url, headers, str(rule.get("id")),
                                     alert.get("agent", {}).get("name", ""))
            if case_id:
                merge_into_case(hook_url, headers, alert_id, case_id)
            else:
                promote_to_case(hook_url, headers, alert_id)
    return 0


def _custom_field(obj: dict, name: str):
    """Valor de un campo personalizado; TheHive lo devuelve como lista o como diccionario."""
    cf = obj.get("customFields") or {}
    if isinstance(cf, dict):
        return cf.get(name)
    return next((f.get("value") for f in cf if f.get("name") == name), None)


def find_open_case(hook_url: str, headers: dict, rule_id: str, agent: str) -> str | None:
    """Caso no cerrado de la misma regla y agente, para unir ahí la alerta en vez de abrir otro."""
    query = {"query": [
        {"_name": "listCase"},
        {"_name": "filter", "_and": [
            {"_eq": {"_field": "tags", "_value": f"rule:{rule_id}"}},
            {"_not": {"_eq": {"_field": "stage", "_value": "Closed"}}},
        ]},
        {"_name": "sort", "_fields": [{"_createdAt": "desc"}]},
        {"_name": "page", "from": 0, "to": 20},
    ]}
    try:
        r = requests.post(f"{hook_url}/api/v1/query", json=query, headers=headers,
                          verify=VERIFY_TLS, timeout=15)
        if not r.ok:
            log(f"[WARN] Búsqueda de caso abierto: {r.status_code} {r.text[:200]}")
            return None
        for case in r.json():
            if _custom_field(case, "wazuh-agente") == agent:
                return case.get("_id")
    except (requests.RequestException, ValueError) as e:
        log(f"[WARN] Búsqueda de caso abierto: {e}")
    return None


def merge_into_case(hook_url: str, headers: dict, alert_id: str, case_id: str) -> None:
    try:
        r = requests.post(f"{hook_url}/api/v1/alert/{alert_id}/merge/{case_id}", headers=headers,
                          verify=VERIFY_TLS, timeout=15)
        log(f"[CASO] alerta={alert_id} unida a caso={case_id} status={r.status_code}"
            + ("" if r.ok else f" {r.text[:200]}"))
        if not r.ok:  # si no se puede unir, mejor un caso duplicado que una alerta sin caso
            promote_to_case(hook_url, headers, alert_id)
    except requests.RequestException as e:
        log(f"[WARN] No se pudo unir {alert_id} al caso {case_id}: {e}")


def update_count(hook_url: str, headers: dict, alert_id: str, count: int) -> None:
    try:
        requests.patch(f"{hook_url}/api/v1/alert/{alert_id}", json={"customFields": {"eventos": count}},
                       headers=headers, verify=VERIFY_TLS, timeout=15)
    except requests.RequestException as e:
        log(f"[WARN] No se pudo actualizar el contador de {alert_id}: {e}")


def promote_to_case(hook_url: str, headers: dict, alert_id: str) -> None:
    try:
        r = requests.post(f"{hook_url}/api/v1/alert/{alert_id}/case", json={"caseTemplate": CASE_TEMPLATE},
                          headers=headers, verify=VERIFY_TLS, timeout=15)
        log(f"[CASO] alerta={alert_id} status={r.status_code}" + ("" if r.ok else f" {r.text[:200]}"))
    except requests.RequestException as e:
        log(f"[WARN] No se pudo crear el caso para {alert_id}: {e}")


if __name__ == "__main__":
    sys.exit(main(sys.argv))
