"""Exporta alertas reales de Wazuh, anonimizadas, para el Dataset de evaluación del triaje.

Lee alertas JSON de Wazuh (una por línea) de stdin, elige una muestra variada por regla,
anonimiza IPs, usuarios, hosts y rutas, y escribe una lista de casos con las etiquetas vacías
para que el analista las rellene con su criterio ANTES de pasar el modelo.

Uso (desde el host):
    docker exec smartsoc-wazuh.manager-1 sh -c "cat /var/ossec/logs/alerts/2026/*/ossec-alerts-*.json" \
        | python scripts/exportar_dataset.py --por-regla 2 --nivel-min 3 > tests/dataset/alertas_reales.json

Si tras anonimizar queda algún término sensible, el script falla y no escribe nada.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

# Términos propios del laboratorio que no deben salir del equipo (usuarios, hosts, correo).
# NO se escriben aquí (el repo es público): se leen de scripts/anon_terms.local.json, ignorado por git.
# Formato: {"sustituciones": [["termino", "alias"], ...], "palabras": {"usuario": "alias"}}
# Ver scripts/anon_terms.example.json.
TERMS_FILE = Path(__file__).with_name("anon_terms.local.json")


def cargar_terminos(path: Path = TERMS_FILE) -> tuple[list[tuple[str, str]], dict[str, str]]:
    if not path.exists():
        sys.exit(f"Falta {path.name}: copia anon_terms.example.json y pon tus términos (no se sube a git).")
    datos = json.loads(path.read_text(encoding="utf-8"))
    sust = sorted(((a, b) for a, b in datos.get("sustituciones", [])), key=lambda t: -len(t[0]))
    return sust, dict(datos.get("palabras", {}))


SUSTITUCIONES: list[tuple[str, str]] = []
USUARIOS_PALABRA: dict[str, str] = {}

# SID de cuenta local o de dominio: identifica el equipo. Se cambia el dominio y se mantiene el RID.
SID_RE = re.compile(r"S-1-5-21-\d+-\d+-\d+")
SID_FICTICIO = "S-1-5-21-1000000000-1000000000-1000000000"
IP_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
# Las reglas ITDR ya usan datos sintéticos (LAB.LOCAL); esas no se exportan aquí, van en ITDR-4.
EXCLUIR_GRUPOS = {"itdr"}
# Campos que solo meten ruido en el Dataset.
CAMPOS_FUERA = ("previous_output", "previous_log")


class Anonimizador:
    def __init__(self) -> None:
        self.ips: dict[str, str] = {}

    def _ip(self, m: re.Match) -> str:
        ip = m.group(0)
        try:
            obj = ipaddress.ip_address(ip)
        except ValueError:
            return ip  # p. ej., una versión "4.7.4.1": no es una IP
        if obj.is_loopback or obj.is_unspecified:
            return ip
        if ip not in self.ips:
            # TEST-NET-3 (RFC 5737): rango reservado para documentación.
            self.ips[ip] = f"203.0.113.{len(self.ips) + 1}"
        return self.ips[ip]

    def texto(self, s: str) -> str:
        s = IP_RE.sub(self._ip, s)
        s = SID_RE.sub(SID_FICTICIO, s)
        for viejo, nuevo in SUSTITUCIONES:
            s = re.sub(re.escape(viejo), nuevo, s, flags=re.IGNORECASE)
        for viejo, nuevo in USUARIOS_PALABRA.items():
            s = re.sub(rf"\b{viejo}\b", nuevo, s)
        return s

    def alerta(self, alerta: dict) -> dict:
        for campo in CAMPOS_FUERA:
            alerta.pop(campo, None)
        return json.loads(self.texto(json.dumps(alerta, ensure_ascii=False)))


def sensibles(texto: str, ips_originales: set[str]) -> list[str]:
    encontrados = [t for t, _ in SUSTITUCIONES if t.lower() in texto.lower()]
    encontrados += [ip for ip in ips_originales if re.search(rf"(?<![\d.]){re.escape(ip)}(?![\d.])", texto)]
    encontrados += [sid for sid in SID_RE.findall(texto) if sid != SID_FICTICIO]
    encontrados += [u for u in USUARIOS_PALABRA if re.search(rf"\b{re.escape(u)}\b", texto)]
    return encontrados


def elegir(alertas: list[dict], por_regla: int, nivel_min: int, reglas: set[str] | None = None) -> list[dict]:
    """Hasta `por_regla` alertas por regla, con logs distintos entre sí."""
    grupos: dict[str, list[dict]] = defaultdict(list)
    vistos: set[tuple] = set()
    for a in alertas:
        regla = a.get("rule", {})
        if reglas and regla.get("id") not in reglas:
            continue
        if int(regla.get("level", 0)) < nivel_min or EXCLUIR_GRUPOS & set(regla.get("groups", [])):
            continue
        clave = (regla.get("id"), a.get("full_log", "")[:120])
        if clave in vistos or len(grupos[regla.get("id")]) >= por_regla:
            continue
        vistos.add(clave)
        grupos[regla.get("id")].append(a)
    elegidas = [a for g in grupos.values() for a in g]
    return sorted(elegidas, key=lambda a: (-int(a["rule"]["level"]), a["rule"]["id"]))


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--por-regla", type=int, default=2)
    ap.add_argument("--nivel-min", type=int, default=3)
    ap.add_argument("--reglas", default="", help="IDs separados por comas (vacío = todas)")
    args = ap.parse_args(argv)
    sust, palabras = cargar_terminos()
    SUSTITUCIONES[:] = sust
    USUARIOS_PALABRA.clear()
    USUARIOS_PALABRA.update(palabras)

    # Algunos eventos de Windows llegan en latin-1: no se pierde la alerta por un carácter.
    sys.stdin.reconfigure(encoding="utf-8", errors="replace")
    sys.stdout.reconfigure(encoding="utf-8")
    alertas = []
    for linea in sys.stdin:
        linea = linea.strip()
        if linea:
            try:
                alertas.append(json.loads(linea))
            except json.JSONDecodeError:
                continue

    reglas = {r.strip() for r in args.reglas.split(",") if r.strip()} or None
    elegidas = elegir(alertas, args.por_regla, args.nivel_min, reglas)
    anon = Anonimizador()
    casos = []
    for i, a in enumerate(elegidas, 1):
        casos.append({
            "id": f"real-{i:02d}",
            "origen": "wazuh-real",
            "regla": a["rule"]["id"],
            "nivel": a["rule"]["level"],
            "esperado": {  # lo rellena el analista con su criterio, antes de pasar el modelo
                "severidad": None,         # baja | media | alta | critica
                "falso_positivo": None,    # true | false
                "tecnica_mitre": None,     # p. ej. "T1110.001"
                "notas": "",
            },
            "alerta": anon.alerta(a),
        })

    salida = json.dumps(casos, ensure_ascii=False, indent=2)
    fugas = sensibles(salida, set(anon.ips))
    if fugas:
        print(f"ERROR: quedan términos sensibles tras anonimizar: {sorted(set(fugas))}", file=sys.stderr)
        return 2
    print(salida)
    print(f"{len(casos)} casos de {len({c['regla'] for c in casos})} reglas "
          f"({len(alertas)} alertas leídas, {len(anon.ips)} IPs anonimizadas)", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
