"""Genera eventos sintéticos de seguridad de Windows/AD (JSON, uno por línea) para el módulo ITDR.

Uso (desde el host, con el agente victim leyendo /var/log/itdr/replay.json):
    python scripts/itdr_replay.py todos | ssh soc@192.168.184.142 "sudo tee -a /var/log/itdr/replay.json >/dev/null"

Casos: spraying (T1110.003), servicio (T1078.002), kerberoast (T1558.003), grupo (T1098), todos.
Todo es ficticio: dominio LAB.LOCAL, IPs de la red NAT del laboratorio.
"""
from __future__ import annotations

import json
import sys
from datetime import datetime, timezone

DOMINIO = "LAB"
DC = "DC01.lab.local"
IP_ATACANTE = "192.168.184.143"
PROVEEDOR = "Microsoft-Windows-Security-Auditing"


def evento(event_id: int, eventdata: dict, computer: str = DC) -> dict:
    return {
        "win": {
            "system": {
                "providerName": PROVEEDOR,
                "eventID": str(event_id),
                "channel": "Security",
                "computer": computer,
                "systemTime": datetime.now(timezone.utc).isoformat(),
            },
            "eventdata": eventdata,
        },
        "itdr_replay": "smartsoc",
    }


def spraying(n: int = 12) -> list[dict]:
    """Una misma IP prueba una clave común contra muchas cuentas distintas (4625)."""
    usuarios = ["ana.lopez", "jmartin", "lgarcia", "pperez", "mruiz", "csanchez",
                "afernandez", "dgomez", "irodriguez", "svc_print", "rmoreno", "tjimenez"]
    return [
        evento(4625, {
            "targetUserName": u, "targetDomainName": DOMINIO, "ipAddress": IP_ATACANTE,
            "logonType": "3", "status": "0xc000006d", "subStatus": "0xc000006a",
            "workstationName": "PARROT",
        })
        for u in usuarios[:n]
    ]


def servicio() -> list[dict]:
    """Cuenta de servicio con login interactivo/RDP: una normal y una privilegiada (4624)."""
    return [
        evento(4624, {"targetUserName": "svc_print", "targetDomainName": DOMINIO,
                      "logonType": "10", "ipAddress": IP_ATACANTE, "workstationName": "PARROT"},
               computer="FS01.lab.local"),
        evento(4624, {"targetUserName": "svc_backup", "targetDomainName": DOMINIO,
                      "logonType": "2", "ipAddress": "-", "workstationName": "WS07"},
               computer="WS07.lab.local"),
    ]


def kerberoast() -> list[dict]:
    """Un usuario normal pide tickets TGS con RC4 para cuentas con SPN (4769)."""
    return [
        evento(4769, {"targetUserName": "jmartin@LAB.LOCAL", "serviceName": svc,
                      "ticketEncryptionType": "0x17", "ticketOptions": "0x40810000",
                      "ipAddress": f"::ffff:{IP_ATACANTE}", "status": "0x0"})
        for svc in ("svc_web", "svc_sqladmin")
    ]


def grupo() -> list[dict]:
    """Alta de una cuenta en Domain Admins (4728)."""
    return [
        evento(4728, {"targetUserName": "Domain Admins", "targetDomainName": DOMINIO,
                      "memberName": "CN=jmartin,OU=Usuarios,DC=lab,DC=local",
                      "subjectUserName": "helpdesk01", "subjectDomainName": DOMINIO}),
    ]


CASOS = {"spraying": spraying, "servicio": servicio, "kerberoast": kerberoast, "grupo": grupo}


def main(argv: list[str]) -> int:
    caso = argv[1] if len(argv) > 1 else "todos"
    if caso != "todos" and caso not in CASOS:
        print(f"Caso desconocido: {caso}. Opciones: {', '.join(CASOS)}, todos", file=sys.stderr)
        return 1
    elegidos = CASOS.values() if caso == "todos" else [CASOS[caso]]
    for generar in elegidos:
        for ev in generar():
            print(json.dumps(ev, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
