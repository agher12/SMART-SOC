# Propuesta ITDR-0 · Módulo de detección de identidad (SMART-SOC v2.1)

- Fecha: 2026-12-19 · Propuesta por: usuario (hoja de ruta 2027–2028, proyecto Notion «ITDR: detección de identidad en SMART-SOC»)
- Decide: equipo SmartSOC (manager). Plazo: **antes del 2027-01-03**. Si no hay decisión, ITDR se hace sin conexión (reglas + triaje sobre JSON, sin TheHive).
- Alcance: 15 h, del 2026-12-18 al 2027-01-17. Tareas ITDR-1 a ITDR-5.

## 1. Qué se quiere detectar

| Caso | ATT&CK | Evento origen (Windows) | Prioridad / recorte |
|---|---|---|---|
| Password spraying | T1110.003 | 4625 / 4771: muchas cuentas, pocas claves, misma IP | 1 |
| Uso anómalo de cuenta de servicio | T1078.002 | 4624 tipo 2/10 de una cuenta `svc_*` o login fuera de su host habitual | 2 |
| Kerberoasting | T1558.003 | 4769 con cifrado RC4 (0x17) sobre una cuenta con SPN | 3 (se recorta en 2º lugar; si pasa de 1,5 h, queda como limitación) |
| Alta en grupo privilegiado | T1098 | 4728 / 4732 / 4756 en Domain Admins o en Administrators | 4 (se recorta en 1er lugar) |

Datos: EVTX-ATTACK-SAMPLES / Splunk Attack Data convertidos a JSON, o JSON sintético. **Sin VM nueva, sin DC y sin tenant** (16 GB de RAM, coste 0).

## 2. Propuesta técnica

### 2.1 Cómo entran los eventos: replay por el agente `victim` (recomendado)
- En victim, el agente lee un fichero JSON con `<localfile><log_format>json</log_format><location>/var/log/itdr/replay.json</location></localfile>`.
- Un script `scripts/itdr_replay.sh` (o `.py`) añade los eventos al fichero, una línea por evento, sin tocar nada más de la VM.
- Por qué no `wazuh-logtest`: solo **prueba** reglas y no genera alertas en `alerts.json`, así que nunca llega a la integración ni a TheHive. Se usa **solo** para desarrollar y depurar las reglas (ITDR-2).
- Por qué no PCBeto: en Windows no se pueden escribir eventos falsos en el log Security, y además está filtrado (`SMARTSOC_OTHER_MIN_LEVEL=12`).

### 2.2 Reglas
- Fichero versionado `wazuh/rules/itdr_rules.xml`, montado en el manager como `/var/ossec/etc/rules/itdr_rules.xml`. No toca `local_rules.xml` ni el volumen a mano.
- IDs 100200–100299, `<group>itdr,</group>` y `<mitre><id>…</id></mitre>` en cada regla.
- Como el decoder `json` deja los campos como `data.win.eventdata.*`, las reglas casan por campo (`<field name="win.system.eventID">^4769$</field>`) y no dependen de las reglas Windows de serie (así se evita el problema conocido del decoder de la 4769 en 4.7).
- Correlación con `frequency` / `timeframe` / `different_srcuser` para el spraying.
- Niveles: 10 base, **12 si la cuenta es privilegiada** (Domain Admins, Administrators o `svc_*` con permisos altos), para que el triaje refleje el radio de impacto.

### 2.3 Paso a TheHive
- Las alertas de victim pasan siempre por `should_forward` (`SMARTSOC_AGENTS=victim`) y por el `<level>10</level>` de la integración. **No hace falta cambiar el filtro.**
- `custom-thehive` añade el tag `itdr` cuando `rule.groups` contiene `itdr` (cambio pequeño, con test).
- Volumen bajo (como mucho ~10–20 eventos por replay), así que no satura la cola (~12 s por alerta). El agrupado de alertas repetidas sigue pendiente aparte.

### 2.4 Triaje: `AnalisisIdentidad`
- Ampliar el esquema del triaje (`tests/alerta_triaje.py` → `custom-thehive`) con un bloque opcional `identidad`: `cuenta`, `tipo_identidad` (humana / servicio / agente), `privilegiada` (bool, la calcula **Python** a partir de la lista de grupos y cuentas, no el LLM), `accion_iam` (p. ej., «deshabilitar cuenta», «rotar credencial», «revisar alta en grupo»).
- La acción IAM es **solo una recomendación** dentro del caso de TheHive: el módulo es de solo lectura y cualquier cambio sobre cuentas necesita aprobación humana.
- Evaluación: 10 alertas de identidad se suman al Dataset con la misma métrica (ITDR-4). Export `senales_identidad.json` para el Agente IAM (ITDR-5).

## 3. Lo que NO incluye
DC de evaluación, GOAD, tenant Entra, Keycloak, OAuth consent (T1528) ni respuesta activa sobre cuentas.

## 4. Decisiones que se piden a SmartSOC
1. Replay por fichero JSON en victim (sí / no; alternativa: solo sin conexión).
2. Reglas en `wazuh/rules/itdr_rules.xml` con bind mount en el compose (lo hace docker-expert).
3. Tag `itdr` en `custom-thehive` y bloque `identidad` en el triaje (ciber-expert).
4. Ninguna es crítica: no hay credenciales, ni gasto, ni puertos nuevos, ni datos fuera del lab.
