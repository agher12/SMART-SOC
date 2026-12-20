"""Aprovisiona TheHive para SmartSOC: campos personalizados, tipo de observable, plantilla de caso y dashboard.

Las definiciones están en config/thehive/*.json. El script es idempotente: crea lo que falta y,
con --actualizar, sobrescribe la plantilla y el dashboard con lo que hay en el repo.

Credenciales por variables de entorno (nunca en el repo):
    THEHIVE_URL               por defecto http://localhost:9000
    THEHIVE_ADMIN_USER/_PASSWORD   superadmin (org admin): campos personalizados y tipos de observable
    THEHIVE_ORG_USER/_PASSWORD     usuario org-admin de la org SmartSOC: plantilla de caso y dashboard

Uso (PowerShell):
    $env:THEHIVE_ADMIN_USER="admin@thehive.local"; $env:THEHIVE_ADMIN_PASSWORD="..."
    $env:THEHIVE_ORG_USER="analista@smartsoc.local"; $env:THEHIVE_ORG_PASSWORD="..."
    python scripts/thehive_setup.py [--actualizar]
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

import requests

CONFIG = Path(__file__).resolve().parents[1] / "config" / "thehive"
OBSERVABLE_TYPES = ["user-account"]


class TheHive:
    def __init__(self, url: str, user: str, password: str) -> None:
        self.url = url.rstrip("/")
        self.s = requests.Session()
        self.s.auth = (user, password)
        self.s.headers["Content-Type"] = "application/json"

    def query(self, *ops: dict) -> list:
        r = self.s.post(f"{self.url}/api/v1/query", json={"query": list(ops)}, timeout=30)
        r.raise_for_status()
        return r.json()

    def call(self, method: str, path: str, body: dict | None = None) -> requests.Response:
        r = self.s.request(method, f"{self.url}{path}", json=body, timeout=30)
        if not r.ok:
            raise RuntimeError(f"{method} {path} → {r.status_code}: {r.text[:300]}")
        return r


def cargar(nombre: str):
    return json.loads((CONFIG / nombre).read_text(encoding="utf-8"))


def campos(admin: TheHive, actualizar: bool) -> None:
    existentes = {c["name"]: c for c in admin.query({"_name": "listCustomField"})}
    for campo in cargar("custom_fields.json"):
        previo = existentes.get(campo["name"])
        if previo:
            cambios = {k: campo[k] for k in ("displayName", "description") if campo.get(k) != previo.get(k)}
            if actualizar and cambios:
                admin.call("PATCH", f"/api/v1/customField/{previo['_id']}", cambios)
                print(f"  ~ campo {campo['name']} ({', '.join(cambios)} actualizado)")
            else:
                print(f"  = campo {campo['name']} (ya existe)")
        else:
            admin.call("POST", "/api/v1/customField", campo)
            print(f"  + campo {campo['name']}")


def tipos_observable(admin: TheHive) -> None:
    existentes = {t["name"] for t in admin.query({"_name": "listObservableType"})}
    for tipo in OBSERVABLE_TYPES:
        if tipo in existentes:
            print(f"  = tipo de observable {tipo} (ya existe)")
        else:
            admin.call("POST", "/api/v1/observable/type", {"name": tipo, "isAttachment": False})
            print(f"  + tipo de observable {tipo}")


def plantilla(org: TheHive, actualizar: bool) -> None:
    tpl = cargar("case_template.json")
    previa = [t for t in org.query({"_name": "listCaseTemplate"}) if t["name"] == tpl["name"]]
    if previa and not actualizar:
        print(f"  = plantilla {tpl['name']} (ya existe; usa --actualizar para sobrescribirla)")
        return
    if previa:  # las tareas de una plantilla no se editan de forma fiable por PATCH: se recrea
        org.call("DELETE", f"/api/v1/caseTemplate/{previa[0]['_id']}")
    org.call("POST", "/api/v1/caseTemplate", tpl)
    print(f"  {'~' if previa else '+'} plantilla {tpl['name']} ({len(tpl['tasks'])} tareas)")


def dashboard(org: TheHive, actualizar: bool) -> None:
    dash = cargar("dashboard.json")
    previo = [d for d in org.query({"_name": "listDashboard"}) if d["title"] == dash["title"]]
    if previo and not actualizar:
        print(f"  = dashboard «{dash['title']}» (ya existe; usa --actualizar para sobrescribirlo)")
    elif previo:
        org.call("PATCH", f"/api/v1/dashboard/{previo[0]['_id']}", dash)
        print(f"  ~ dashboard «{dash['title']}»")
    else:
        org.call("POST", "/api/v1/dashboard", {**dash, "version": 1})
        print(f"  + dashboard «{dash['title']}»")


def entorno(nombre: str) -> str:
    valor = os.getenv(nombre)
    if not valor:
        sys.exit(f"Falta la variable de entorno {nombre} (ver la ayuda: python scripts/thehive_setup.py -h)")
    return valor


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--actualizar", action="store_true", help="sobrescribe la plantilla y el dashboard, y actualiza nombre y descripción de los campos")
    args = ap.parse_args(argv)

    url = os.getenv("THEHIVE_URL", "http://localhost:9000")
    admin = TheHive(url, entorno("THEHIVE_ADMIN_USER"), entorno("THEHIVE_ADMIN_PASSWORD"))
    org = TheHive(url, entorno("THEHIVE_ORG_USER"), entorno("THEHIVE_ORG_PASSWORD"))

    print(f"TheHive en {url}")
    print("Plataforma (superadmin):")
    campos(admin, args.actualizar)
    tipos_observable(admin)
    print("Organización (org-admin):")
    plantilla(org, args.actualizar)
    dashboard(org, args.actualizar)
    print("Listo.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
