# Registro de decisiones del manager

Críticas (siempre se consultan al usuario): **credenciales y certificados**, **gasto y exposición** (API de Claude, puertos/firewall, datos fuera del lab). El resto las decide el manager.

| Fecha | Propuesta por | Decisión | Tipo | Resultado |
|---|---|---|---|---|
| 2026-11-21 | usuario | Crear equipo manager + 3 agentes | consultada | hecho |
| 2026-11-21 | usuario | Usar Ollama de Docker con qwen2.5:3b en lugar del Ollama nativo | consultada | hecho (docker-expert), status todo OK |
| 2026-11-21 | docker-expert | Default del compose SMARTSOC_MODEL → qwen2.5:3b | auto | hecho |
| 2026-11-21 | docker-expert | Fijar imagen ollama a 0.40.16 | auto | hecho (0.40.16) |
| 2026-11-21 | docker-expert | Puertos publicados en 0.0.0.0 (incl. Ollama sin auth) | crítica (exposición) | usuario: todo en 127.0.0.1 salvo 1514/1515; quitado 514/udp |
| 2026-11-21 | docker-expert | Quitar Ollama nativo del inicio de Windows | consultada | Ollama.lnk movido a ~/Documents/autostart-desactivado |
