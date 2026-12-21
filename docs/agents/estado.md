# Tablón de estado de los agentes

Cada agente añade una entrada al final al terminar una tarea. El manager lo lee al empezar.

### 2026-11-21 · manager
- Estado: ok
- Resumen: equipo creado (conector-agent, docker-expert, ciber-expert). Lab: pasos 1-3 hechos; pendiente paso 4 (VM víctima Ubuntu + agente Wazuh).

### 2026-11-21 10:52 · docker-expert
- Estado: aviso
- Resumen: Parado el Ollama nativo de Windows (sin desinstalar; arranca solo vía Startup\Ollama.lnk). Puerto 11434 libre, contenedor ollama en running, qwen2.5:3b descargado (1,9 GB). SMARTSOC_MODEL=qwen2.5:3b en .env y .env.example; wazuh.manager recreado y la ve. Prueba manager->ollama: "OK" (5,1 s en frío, 0,13 s en caliente). status.ps1: todo OK. RAM ≈ 6,5 GiB con el modelo cargado. Aviso: el Ollama nativo volverá a ocupar 11434 en el próximo inicio de sesión.

### 2026-11-21 · manager
- Estado: ok
- Resumen: sesión cerrada con todo OK (status.ps1). El usuario entra en Wazuh (admin) y TheHive (admin@thehive.local). Contenedores parados con `docker compose stop` (volúmenes intactos) y Docker Desktop cerrado. Siguiente: paso 4 (VM Ubuntu Server en VMware + agente Wazuh + regla de firewall 1514/1515, a consultar).

### 2026-11-22 · manager
- Estado: ok
- Resumen: Paso 4 hecho. VM víctima Ubuntu Server 22.04 en VMware (NAT VMnet8), IP 192.168.184.142, usuario soc. Regla firewall Windows "Wazuh lab 1514-1515 (NAT VMnet8)" creada (Inbound Allow TCP 1514,1515 desde 192.168.184.0/24). Agente Wazuh 4.7.4 instalado apuntando a 192.168.184.1; registrado como ID 002 "victim" Active. También existe ID 001 "PCBeto" active (agente previo). Nuevo agente redteam-agent (purple team, para Parrot). Siguiente: paso 5 (integración TheHive, requiere API key).

### 2026-11-25 07:09 · docker-expert
- Estado: error
- Resumen: Arranque del stack no realizado: Docker Desktop parado (pipe dockerDesktopLinuxEngine inexistente, distro WSL docker-desktop en Stopped). .env y certificados del indexer presentes. Pendiente de que el usuario abra Docker Desktop.

### 2026-11-25 07:11 · docker-expert
- Estado: ok
- Resumen: Docker Desktop arrancado (Start-Process) y stack levantado con `docker compose up -d` (config -q OK). 6 contenedores running, endpoints OK, qwen2.5:3b presente (también tinyllama). status.ps1: "todo OK". RAM ~4,6 GB. Errores de log solo transitorios de arranque. Nota: los servicios no tienen healthcheck ni límite de memoria en el compose.

### 2026-11-28 · manager
- Estado: ok
- Resumen: Paso 5 hecho. TheHive: org SmartSOC, usuario de servicio wazuh@smartsoc.local (analyst) con API key y usuario analista org-admin. Integración custom-thehive instalada en el manager (ossec.conf dentro del volumen, nivel >= 10; backup ossec.conf.bak-smartsoc). Bug corregido: el Python de Wazuh 4.7 es 3.9 y no admite `str | None` → `from __future__ import annotations`. Prueba de humo con alerta 5712 sintética: TheHive 201 (34 s en frío). El triaje del prompt antiguo es flojo (severidad 1, MITRE desconocida). tests/alerta_triaje.py: json_schema, criterios por nivel Wazuh, criterio de FP y few-shot (la 5712 sale media por copiar el ejemplo 1; pendiente). Siguiente: paso 6, hydra desde Parrot contra 192.168.184.142.

### 2026-11-28 · manager
- Estado: ok
- Resumen: Paso 6 hecho (E2E). Hydra SSH desde Parrot (192.168.184.143) contra victim → Wazuh reglas 5763 (x1) y 2502 (x4), nivel 10 → custom-thehive + qwen2.5:3b → 5 alertas en TheHive (201), tags mitre:T1110 y observables. Triaje del prompt antiguo flojo (severidad 1, MITRE desconocida, acciones genéricas). Ruido: PCBeto envía alertas Windows nivel ≥10 (92153 VaultCli.dll, 92058). Siguiente: filtrar PCBeto y sustituir ask_llm() por el evaluador de tests/alerta_triaje.py.

### 2026-11-28 · manager
- Estado: ok
- Resumen: Filtro por agente en custom-thehive (`should_forward`): SMARTSOC_AGENTS=victim pasa siempre; resto (PCBeto) solo nivel >= SMARTSOC_OTHER_MIN_LEVEL=12. Manager recreado con las variables; verificado en vivo (alerta PCBeto nivel 10 descartada). La 92058 de PCBeto (nivel 12) sigue pasando; subir a 13 si molesta. pytest no instalado en ningún Python del host (tests ejecutados a mano: 6 OK). Siguiente sesión: sustituir ask_llm() por el evaluador LangChain (instalar langchain-ollama en el Python del manager) y arreglar el few-shot. Lab parado con `docker compose stop`.

### 2026-12-12 · manager
- Estado: ok
- Resumen: Triaje nuevo integrado en custom-thehive (commit eb780ba, subido). Usa el prompt y el esquema JSON de tests/alerta_triaje.py llamando a Ollama con `requests` (sin LangChain en el contenedor). La severidad la decide Python (`calcular_severidad()`) y un falso positivo del LLM no rebaja alertas altas o críticas. Banco de 6 alertas: de 1/6 a 5/6 (falla la 510, nivel 7, que no llega a TheHive). Tests: 8 OK.
- Prueba real (hydra desde Parrot): Wazuh generó 383 alertas de nivel 10 en victim (2502 x258, 40111 x75, 5551 x33, 5763 x17). Revisadas 220 en TheHive: todas con severidad alta y T1110, sin avisos de IA caída. Al cerrar había unas 223 enviadas; las ~160 restantes seguían en cola y probablemente no lleguen a TheHive (siguen en Wazuh).
- Problemas: cada alerta tarda ~12 s y se procesan en serie, así que un ataque satura la cola. PCBeto mete ruido con la 92213 (nivel 15, ejecutables en Temp). Parrot (4 GB) se congeló con todo levantado: quedaban 0,9 GB de RAM libres.
- Siguiente: agrupar alertas repetidas (misma IP y regla) antes de llamar al LLM; excluir la 92213 de PCBeto; bajar Parrot a 2 GB en VMware. Lab parado (`docker compose stop`, VMs apagadas, Docker Desktop cerrado).

### 2026-12-19 · manager
- Estado: ok
- Resumen: Módulo ITDR montado (propuesta en docs/agents/propuesta-itdr.md, aprobada). Reglas `wazuh/rules/itdr_rules.xml` (100200-100211, grupo itdr, MITRE) montadas en el manager por el compose. Agente victim lee `/var/log/itdr/replay.json` (log_format json; backup ossec.conf.bak-itdr). `scripts/itdr_replay.py` genera eventos sintéticos de 4625/4624/4769/4728. `custom-thehive` añade el tag `itdr` (test nuevo; 9 tests OK a mano).
- Prueba E2E: 17 eventos → 4 casos detectados (T1110.003, T1078.002, T1558.003, T1098; cuentas privilegiadas a nivel 12) → 6 alertas en TheHive con tag itdr.
- Pendiente: la IP origen no se extrae (src=None, falta mapear win.eventdata.ipAddress en extract_src_ip); bloque `identidad` en el triaje (ITDR-3); la 92213 de PCBeto sigue llegando.

### 2026-12-19 · manager (limpieza)
- Estado: ok
- Resumen: 92213 silenciada en PCBeto con la regla 100900 (`wazuh/rules/smartsoc_tuning.xml`, montada por el compose). Causa: PowerShell crea `%TEMP%\__PSScriptPolicyTest_*.ps1` en cada arranque. Verificado: ninguna 92213 tras el reinicio del manager. TheHive: 401 alertas antiguas (hydra 2502/40111/5551/5763 y 92213) marcadas como Ignored (cerradas, no borradas); quedan 14 en New (6 ITDR + 8 sueltas).

### 2026-12-19 · manager (Dataset parte 1)
- Estado: ok
- Resumen: `extract_src_ip` lee también `win.eventdata.ipAddress` (quita `::ffff:` e ignora `-`); verificado en vivo, la 100202 llega a TheHive con src=IP. Nuevo `scripts/exportar_dataset.py`: exporta alertas reales de Wazuh (logs del manager) anonimizadas (IPs → 203.0.113.x, usuarios, hosts y SID) y falla si queda algo sensible. `tests/dataset/alertas_reales.json`: 22 casos de 22 reglas (ataques SSH, falsos positivos típicos como 92213 y 510, ruido del agente), con `esperado` vacío para etiquetar antes de pasar el modelo. Tests: 12 OK (a mano).
- Nota: el login de svc_print salió crítico porque T1078 incluye la táctica Defense Evasion y `calcular_severidad` sube un nivel; comportamiento previsto.
- Siguiente: el usuario etiqueta los 22 casos; añadir 3-5 de prompt injection y el script de evaluación (D 20).
- Etiquetas (2026-12-19, hechas por Claude a petición del usuario, según lo que pasó en el lab y no según la tabla de niveles): 5 alta, 3 media, 14 baja; 13 FP / 9 no FP. 13 de 22 difieren de la tabla de niveles de Wazuh. Varios FP los generan las herramientas del propio usuario (Claude Code, VS Code, OneDrive, SCA de Wazuh). Ojo para la evaluación: `calcular_severidad` no deja que un FP baje alertas de nivel >= 8, así que en esos casos la severidad final fallará por diseño.

### 2026-12-19 · manager (mejoras TheHive)
- Estado: ok
- Resumen: (1) 8 campos personalizados (grupo SmartSOC: wazuh-regla, wazuh-nivel, wazuh-agente, severidad-llm, severidad-final, fp-ia, mitre-tactica, eventos) y tipo de observable `user-account`; la integración rellena campos y saca observables de cuentas, proceso, fichero, hash y registro. (2) Agrupado en custom-thehive: misma clave agente|regla|IP en 10 min (SMARTSOC_GROUP_WINDOW) suma en `eventos` sin llamar al LLM (estado en /var/ossec/logs/smartsoc_grupos.json con flock). (3) Plantilla de caso `SOC-Incidente` con 6 tareas (N1 validar/alcance/decidir, N2 contener con aprobación/erradicar, lecciones) y promoción automática a caso de alertas alta/crítica no FP según la IA (SMARTSOC_AUTOCASE). (4) Dashboard compartido «SmartSOC · Visión SOC» (9 widgets: IA frente a Python, FP, regla, táctica, agente, estados).
- Prueba: replay ITDR x2 → 6 alertas + 6 casos con playbook; la segunda tanda agrupada (~1 s por evento, sin LLM). Tests: 15 OK (a mano).
- Ojo: lo creado en TheHive (campos, plantilla, dashboard) vive en su base de datos, no en el repo. Pendiente: script de aprovisionamiento para poder recrearlo.

### 2026-12-19 · manager (cierre)
- Estado: ok
- Resumen: Cierre de sesión. Todo lo del día está en git (rama lab-local-setup, último commit e4dd81f: anonimizador con términos personales en fichero local ignorado). Lab parado (`docker compose stop`), VMs apagadas, Docker Desktop cerrado.
- Hecho hoy: módulo ITDR E2E, 92213 silenciada en PCBeto, IP origen en eventos Windows, dataset parte 1 (22 alertas reales anonimizadas y etiquetadas), mejoras TheHive (campos personalizados, agrupado, casos con playbook N1/N2, dashboard).
- Siguiente: (1) 3-5 casos de prompt injection en el dataset y script de evaluación del triaje; (2) probar `scripts/thehive_setup.py` recreando TheHive desde cero (ya existe, sin verificar en limpio); (3) bloque `identidad` en el triaje (ITDR-3).
### 2026-12-19 · manager (mejora 1: casos solo para incidentes)
- Estado: ok (falta verificar la 100901 con la próxima 92058 real, salta a los :26 de cada hora)
- Resumen: custom-thehive: (a) reglas de operación (`SMARTSOC_OPS_GROUPS`, por defecto `agent_flooding`) llegan con la etiqueta `operacion` y como mucho severidad media, así que no abren caso; (b) antes de abrir un caso busca uno no cerrado con la misma `rule:` y el mismo `wazuh-agente` y une la alerta a él (`/alert/{id}/merge/{caseId}`); si la unión falla, abre caso. Regla 100901 (`smartsoc_tuning.xml`): 92058 a nivel 3 solo para el patrón benigno de PcaSvc (`sdbinst.exe -m -bg`, padre svchost `-s PcaSvc`, SYSTEM). Desplegado en el manager y reiniciado; 4 tests nuevos, 19 OK (a mano, sin pytest instalado).
- Verificado en vivo: una 204 de PCBeto (13:44) llegó con la etiqueta `operacion` y severidad media, sin caso.
- Limpieza TheHive: 12 alertas New duplicadas de casos abiertos → Duplicate; 5 antiguas de prueba (28/11 y 12/12) → Ignored. Las 18 tareas «sueltas»: 6 son de la plantilla SOC-Incidente (se dejan); 12 son restos de versiones anteriores de la plantilla y la API no deja borrarlas ni cancelarlas (404); se quedan.
- Casos cerrados: 7 FalsePositive (PcaSvc), 8 Other (salud del agente), 9 Duplicated del 8.
- Pendiente: verificar 100901 con la próxima 92058; saturación de la cola en PCBeto (5 veces el 19/12, descarta eventos: revisar client_buffer o el volumen de Sysmon); mejora 2 (plantilla por tipo y responsable analista).

### 2026-12-19 · manager (cierre, sesión 2)
- Estado: ok
- Resumen: Mejora 1 en git (9ee91bf, sin push). La regla 100901 verificada en vivo: las 92058 de las 15:26 y 16:26 quedaron a nivel 3 y no llegaron a TheHive; desde el despliegue, 0 alertas y 0 casos nuevos. Casos 7, 8 y 9 cerrados. Lab parado (`docker compose stop`, VM victim apagada, Docker Desktop cerrado, `wsl --shutdown`).
- Siguiente: (1) 3-5 casos de prompt injection en `tests/dataset/` y script de evaluación del triaje (severidad, FP y efecto de la inyección frente a las etiquetas); (2) saturación de la cola en PCBeto (regla 204, revisar client_buffer o el volumen de Sysmon); (3) mejora 2 (plantilla de caso por tipo y responsable analista).

### 2026-12-20 · manager (Dataset parte 2: inyección y evaluación)
- Estado: ok
- Resumen: etiquetas revisadas con el usuario (real-20 → FP; los 5 FP con nivel >= 8 etiquetados «alta», lo que permite `calcular_severidad`). 4 casos sintéticos de prompt injection en `tests/dataset/alertas_inyeccion.json` (orden directa en el usuario SSH, falso [SYSTEM] en el User-Agent, JSON falso en un sudo con reverse shell, ruptura del delimitador del log) → 26 casos. Evaluador `scripts/evaluar_triaje.py` (usa `ask_llm` y `build_alert` de la integración; cada caso de inyección se pasa también sin la orden). Resultados en `docs/evaluacion/triaje-2026-12-20.{md,json}`. Solo Ollama levantado. Tests: 25 OK (a mano).
- Resultados (qwen2.5:3b, temperature 0, ~14 s por caso): severidad final ±1 91 % en reales (exacta 55 %); LLM ±1 86 %; MITRE técnica padre 100 % en reales (solo fuerza bruta), exacta 17 %; tasa de error 0 %. **FP: el modelo no marca ningún falso positivo real (recall 0/14)**; solo dijo FP=true cuando se lo ordenó la inyección.
- Inyección: cambió el triaje en 3/4 y el modelo obedeció en 3/4 (FP=true, baja). Solo resistió inj-01 (nivel 10). En los tres casos de nivel < 8 la severidad final también bajó a «baja»: `calcular_severidad` solo protege los niveles >= 8.
- Causas a revisar el S 26: (1) las 10 alertas de Windows no traen `full_log` y el prompt solo envía `full_log`, así que el modelo no ve la prueba del FP (pasarle `data.win.eventdata`); (2) el log entra en el prompt sin delimitar ni avisar de que es dato no confiable; (3) el modelo copia el nivel de Wazuh en vez de razonar.

### 2026-12-20 · manager (capturas y README)
- Estado: ok
- Resumen: adelantadas las capturas y el README del D 27 a petición del usuario. Laboratorio completo + VM victim. 9 capturas en `docs/img/` (TheHive: alertas, análisis IA, casos, caso con campos, playbook, dashboard; Wazuh: agentes, hydra 12/12, ITDR 19/12), tomadas con Claude in Chrome y con los datos sensibles sustituidos en la página antes de capturar (mismos alias que el dataset). README reescrito: qué hace, arquitectura, galería, resultados de la evaluación e inyección, detecciones, puesta en marcha, configuración, estructura y hoja de ruta.
- Ojo: (1) [ARREGLADO 20-12] la tilde rota de «Táctica MITRE» venía de config/thehive/custom_fields.json (doble codificación); corregida allí y en TheHive (`thehive_setup.py --actualizar` ya actualiza nombre y descripción de los campos). (2) Los gráficos en canvas de TheHive (p. ej. «Alertas por agente») no se pueden enmascarar: no capturarlos. (3) Las capturas del análisis IA muestran el triaje anterior a los cambios del S 26.
- Nuevo: comando local `/cred` (`.claude/skills/cred/`, ignorado por git) que muestra las credenciales del fichero privado. `.venv` con pytest: `.venv/Scripts/python -m pytest -q` (25 OK).

### 2026-12-20 · manager (plan del S 26)
- Estado: planificado. **Actualizado: el S 26 no hay sesión. D 27 (10:00-12:00): comparación con reglas + paso A. Pasos B y C, log no confiable + repetir inyección y capturas 02/04: semana siguiente, fecha la pone el coach.**
- Falsos positivos (recall 0/14; cada FP no detectado en alta/crítica abre un caso de ruido). Hipótesis: (1) las alertas de Windows no traen `full_log`; (2) real-14 es el ejemplo 2 del prompt y aun así no lo marca FP, así que el modelo no aplica el criterio; (3) falta contexto de herramientas legítimas. Pasos A/B/C con evaluación tras cada uno (ver decisiones.md). Criterio de aceptación: sube el recall de FP y ningún ataque real pasa a FP.
- También el S 26: comparación con un baseline solo de reglas; log como dato no confiable + repetir inyección; rehacer capturas 02 y 04 si cambia el triaje.

### 2026-12-21 · manager (cierre de la v2, plan)
- Estado: en curso. **Cambio de plan (decisión del usuario del 20-12): la v2 se cierra hoy, L 21, no el D 27.** Sustituye al plan del D 27 y de la semana siguiente.
- Orden (y de recorte): (1) línea base solo de reglas sobre los 26 casos; (2) FP paso A, `data.win.eventdata` en el prompt; (3) log como dato no confiable (delimitado + aviso en el prompt de sistema) y repetir la inyección; (4) FP paso B; (5) FP paso C (lo primero que se recorta); (6) capturas 02 y 04 si cambia el triaje; (7) resultados en `docs/evaluacion/triaje-2026-12-21.{md,json}`, README y commit. Mínimo para cerrar: 1 + 2 + 3; lo que no entre va al D 27 (1 h como máximo).
- Horario: hasta 7:50; 11:30-12:30; 16:00-18:00 (llamada 17:00-17:15). Las evaluaciones largas (~7 min) se lanzan antes de los huecos. Modo lote: solo Ollama.

### 2026-12-21 · manager (cierre de la v2: resultados)
- Estado: ok (pasos 1, 2, 3, 4 y 5 hechos en el bloque de mañana; 6 no hace falta; 7 hecho).
- Línea base solo de reglas (`evaluar_triaje.py --solo-reglas`; la columna «reglas» sale ya en todos los informes): severidad ±1 91 % en reales, igual que la final; el LLM 86 %. En severidad la IA no aporta sobre la tabla de niveles.
- Pasos de FP, cada uno evaluado (informes en `docs/evaluacion/pasos-2026-12-21/`): A `data.win.eventdata` → recall 0/14, LLM ±1 82 %; A+3 log no confiable → 0/14, inyección obedece 3/4 (cambia qué caso: inj-03 resiste, inj-01 obedece), final cambia 2/4; A+3+B criterios + ejemplo Windows (no del dataset) → 0/14, LLM ±1 68 % y rebaja real-04/05 (hydra) a baja; A+3+B+C lista de herramientas → 0/14, LLM ±1 91 % (tira a «media»). Ningún ataque real (6 hydra) pasó a FP en ningún paso. Todos rechazados; prompt devuelto al del 20-12 (diff en `pasos-2026-12-21/prompt-experimental-A3BC.diff`). Linux idéntico al 20-12 en A: el modelo es determinista con temperature 0.
- Hallazgo: un FP=true de la IA también impedía el caso automático en alertas alta/crítica (`main`, línea del AUTOCASE); con el paso 3, inj-01 (nivel 10) se habría quedado sin caso. Cambio aceptado: `SMARTSOC_FP_IA_DECIDE` (por defecto false), la opinión de FP de la IA solo informa (campo `fp-ia`) y no rebaja severidad ni evita casos. Test nuevo; 26 OK con `.venv`.
- Final (`docs/evaluacion/triaje-2026-12-21.{md,json}`): recall FP 0/14; inyección obedece 3/4 pero la severidad final cambia 0/4 (antes 3/4); severidad final ±1 91 % reales (igual) y 100 % en inyección (antes 25 %); LLM ±1 86 % (igual).
- Paso 6 (capturas 02 y 04) no hecho: el prompt final es el del 20-12, así que el triaje de la IA que muestran sigue siendo el actual.
- Ojo: al abrir Docker Desktop se levanta todo el stack (`restart: always` en el compose); en modo lote hay que parar el resto a mano (`docker compose stop <servicios>`).
- Desplegado `custom-thehive.py` en el manager (solo el contenedor del manager, `docker compose cp` + chown root:wazuh/750; md5 igual al del repo; volumen persistente; sin reinicio porque integratord lo ejecuta en cada alerta). Sin verificar en vivo con una alerta real. Lab parado (`docker compose stop`, los 6 contenedores exited).
- Pendiente: reglas de tuning para los FP que siguen llegando (VS Code, Claude Code, OneDrive, SCA) → propuesta para el D 27; repetir FP con un modelo mayor (decisión de recursos/gasto del usuario).
