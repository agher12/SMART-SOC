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
