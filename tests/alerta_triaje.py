from typing import Literal
from pydantic import BaseModel, Field
from langchain_ollama import ChatOllama
from langchain_core.prompts import ChatPromptTemplate

class AnalisisAlerta(BaseModel):
    """Modelo de datos para el analisis de alertas de Wazuh"""

    resumen: str = Field(
        description="Explicación breve, en español, de qué ha pasado y por qué es relevante"
    )

    severidad: Literal["baja", "media", "alta", "critica"] = Field(
        description = "Gravedad real estimada del incidente" 
    )

    tecnica_mitre: str = Field(
        description="Técnica de MITRE ATT&CK con su ID, por ejemplo: 'T1562.001 Disable or Modify Tools'"
    )

    acciones: list[str] = Field(
        description = "Lista de las acciones que debe tomar el analista de seguridad. ejemplo: avisar a N2",
        min_length=1
    ) 

    falso_positivo: bool = Field(
    description="True si es probable que la alerta sea un falso positivo; False si parece un incidente real"
    )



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


CHAT_PROMPT = ChatPromptTemplate.from_messages([
    ("system", SISTEMA_PROMPT),
    ("human", ALERTA_PROMPT),   
])

def evaluador(alerta: dict) -> AnalisisAlerta:
    """Evalúa una alerta de Wazuh y devuelve un análisis estructurado."""
    modelo_base = ChatOllama(model="qwen2.5:3b", base_url="http://localhost:11434", temperature=0)
    modelo_estructurado = modelo_base.with_structured_output(AnalisisAlerta, method="json_schema")
    cadena_evaluacion = CHAT_PROMPT | modelo_estructurado
    analisis = cadena_evaluacion.invoke(preparar_variables(alerta))
    analisis.severidad = calcular_severidad(alerta, analisis.falso_positivo)
    return analisis
    

if __name__ == "__main__":
    alerta_ejemplo = {
        "rule": {
            "id": "5712",
            "description": "sshd: brute force trying to get access to the system.",
            "level": 10,
            "groups": ["sshd", "authentication_failures"],
            "mitre": {"id": ["T1110"], "technique": ["Brute Force"], "tactic": ["Credential Access"]},
        },
        "agent": {"name": "victima-ubuntu"},
        "full_log": "Failed password for invalid user admin from 192.168.56.20 port 52314 ssh2",
    }
    resultado = evaluador(alerta_ejemplo)
    print(resultado.model_dump_json(indent=2))

