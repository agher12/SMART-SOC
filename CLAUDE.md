# SmartSOC

Laboratorio SOC: Wazuh 4.7.4 + TheHive 5.2 + Ollama en Docker Desktop (WSL 2). Ver README.md.

## Equipo de agentes
- `/manager <objetivo>`: la sesión principal actúa de manager, delega en los agentes y decide.
- Agentes (`.claude/agents/`): `conector-agent` (conexiones), `docker-expert` (infraestructura), `ciber-expert` (Blue team / SOC).
- Avances en `docs/agents/estado.md`; decisiones en `docs/agents/decisiones.md`.
- **Decisiones críticas, siempre consultar al usuario**: credenciales y certificados; gasto (API de Claude) y exposición (puertos, firewall, datos fuera del lab).
- Monitor rápido: `powershell -NoProfile -File scripts/status.ps1`.

## Convenciones
- `.env` nunca se sube a git. Ficheros en LF.
- Tests: `pytest -q`.
