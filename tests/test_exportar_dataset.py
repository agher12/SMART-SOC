import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("exportar", ROOT / "scripts" / "exportar_dataset.py")
exportar = importlib.util.module_from_spec(spec)
spec.loader.exec_module(exportar)

# Términos ficticios: los reales viven en scripts/anon_terms.local.json (fuera de git).
exportar.SUSTITUCIONES[:] = [("PC_Ana", "HOST-WIN01"), ("PCAna", "HOST-WIN01"), ("ana", "usuario1"), ("victima", "host-linux01")]
exportar.USUARIOS_PALABRA.clear()
exportar.USUARIOS_PALABRA.update({"ops": "usuario4"})


def test_anonimiza_ips_usuarios_hosts_y_sid():
    anon = exportar.Anonimizador()
    alerta = {
        "agent": {"name": "PCAna", "ip": "172.24.192.1"},
        "full_log": "Failed password for ops from 192.168.184.143 port 22 on victima",
        "data": {"win": {"eventdata": {"user": "PC_Ana\\ana",
                                       "sid": "S-1-5-21-1111111111-2222222222-3333333333-1001"}}},
        "previous_output": "se elimina",
    }
    out = anon.alerta(alerta)
    texto = str(out)
    assert exportar.sensibles(texto, set(anon.ips)) == []
    assert out["agent"] == {"name": "HOST-WIN01", "ip": "203.0.113.1"}
    assert "usuario4 from 203.0.113.2" in out["full_log"]
    assert out["data"]["win"]["eventdata"]["sid"].endswith("-1001")
    assert "previous_output" not in out


def test_misma_ip_mismo_alias_y_no_toca_palabras_parecidas():
    anon = exportar.Anonimizador()
    assert anon.texto("10.1.1.1 y 10.1.1.1") == "203.0.113.1 y 203.0.113.1"
    assert anon.texto("SmartSOC socket 127.0.0.1") == "SmartSOC socket 127.0.0.1"


def test_elegir_excluye_itdr_y_limita_por_regla():
    a = lambda rid, lvl, log, groups=(): {"rule": {"id": rid, "level": lvl, "groups": list(groups)}, "full_log": log}
    alertas = [a("1", 10, "x"), a("1", 10, "y"), a("1", 10, "z"), a("2", 2, "x"), a("3", 12, "x", ["itdr"])]
    elegidas = exportar.elegir(alertas, por_regla=2, nivel_min=3)
    assert [e["full_log"] for e in elegidas] == ["x", "y"]
