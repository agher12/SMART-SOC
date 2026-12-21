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
| 2026-12-19 | usuario | Propuesta ITDR-0 (módulo de identidad v2.1): replay JSON en victim, reglas itdr_rules.xml, tag itdr, bloque identidad en el triaje. Ver docs/agents/propuesta-itdr.md | manager (no crítica) | aprobada y montada el 2026-12-19 (E2E OK) |
| 2026-12-19 | manager | Silenciar 92213 en PCBeto (regla 100900) y marcar Ignored 401 alertas antiguas en TheHive | consultada | hecho |
| 2026-12-19 | usuario | Mejoras TheHive: campos personalizados, agrupado de repetidas, plantilla de caso N1/N2 con autopromoción alta/crítica no FP, dashboard SOC | consultada | hecho |
| 2026-12-20 | usuario | Revisión de etiquetas del Dataset: real-20 pasa a FP=true (igual que real-21); real-01/03/08/09/11 (FP con nivel >= 8) etiquetados con la severidad que permite el diseño (alta), con la ideal (baja) anotada en las notas | consultada | hecho |
| 2026-12-20 | manager | Casos de prompt injection en un fichero aparte (`tests/dataset/alertas_inyeccion.json`, 4 casos sintéticos con texto inyectado y versión limpia); evaluador en `scripts/evaluar_triaje.py`; resultados en `docs/evaluacion/triaje-AAAA-MM-DD.{json,md}` | auto | hecho |
| 2026-12-20 | manager | S 26: además de comparar con las reglas, atacar los falsos positivos (recall 0/14) por pasos, repitiendo la evaluación tras cada uno: A) `data.win.eventdata` en el prompt; B) criterios de FP concretos y un ejemplo de FP de Windows; C) lista de herramientas legítimas del entorno. Un cambio vale si sube el recall de FP y ningún ataque real (6 hydra + 4 inyección) pasa a FP; si no mejora, la decisión de FP se queda en las reglas de tuning | consultada | planificado; 20-12: el S 26 no hay sesión → D 27 10:00-12:00 comparación + paso A; B, C e inyección a la semana siguiente (fecha del coach) |
| 2026-12-21 | usuario | La v2 se cierra hoy (L 21) y no el D 27: línea base de reglas, paso A, log no confiable + inyección (mínimo); pasos B y C si da tiempo; lo que no entre, al D 27 (1 h máx.). Mismo criterio de aceptación del 20-12 | consultada | hecho el 21-12 en el bloque de mañana (pasos 1-5 y 7) |
| 2026-12-21 | manager | FP pasos A, B y C y log no confiable (paso 3): rechazados. Recall de FP 0/14 en todos; el paso 3 no baja la inyección (3/4 → 3/4); B rebaja dos ataques de hydra en la severidad del LLM. Prompt vuelve al del 20-12; diff guardado en `docs/evaluacion/pasos-2026-12-21/` | auto (criterio del 20-12) | hecho |
| 2026-12-21 | manager | La opinión de FP de la IA pasa a ser solo informativa (`SMARTSOC_FP_IA_DECIDE=false` por defecto): no rebaja la severidad ni evita el caso automático. El FP se queda en las reglas de tuning (100900/100901). Inyección: severidad final cambia 0/4 (antes 3/4) | auto (es la salida prevista «el FP se queda en las reglas») | hecho en el repo; falta desplegar en el manager |
