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
