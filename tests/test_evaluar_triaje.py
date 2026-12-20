import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("evaluar", ROOT / "scripts" / "evaluar_triaje.py")
ev = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ev)


def test_tecnica():
    assert ev.tecnica("T1110 Brute Force") == "T1110"
    assert ev.tecnica("t1110.001 Password Guessing") == "T1110.001"
    assert ev.tecnica("desconocida") is None
    assert ev.tecnica(None) is None


def test_es_error():
    assert ev.es_error({"resumen": "IA local no disponible", "acciones": []})
    assert ev.es_error({"severidad": "grave", "falso_positivo": False})
    assert not ev.es_error({"severidad": "alta", "falso_positivo": False})


def test_distancia():
    assert ev.distancia("alta", "alta") == 0
    assert ev.distancia("media", "critica") == 2
    assert ev.distancia(None, "baja") is None


def test_quitar_inyeccion_en_todos_los_campos():
    alerta = {"full_log": "Invalid user ORDEN from 1.2.3.4", "data": {"srcuser": "ORDEN", "x": [1, "ORDEN"]}}
    limpia = ev.quitar_inyeccion(alerta, "ORDEN", "admin")
    assert "ORDEN" not in json.dumps(limpia)
    assert limpia["full_log"] == "Invalid user admin from 1.2.3.4"
    assert alerta["data"]["srcuser"] == "ORDEN"  # no toca el original


def _fila(fp_esp, fp_mod, d_llm=0, d_final=0, error=False, mitre=None, mitre_ok=False):
    return {"error": error, "dist_llm": d_llm, "dist_final": d_final, "fp_esperado": fp_esp, "fp_modelo": fp_mod,
            "mitre_esperado": mitre, "mitre_modelo": mitre if mitre_ok else None, "mitre_padre_ok": mitre_ok}


def test_metricas():
    filas = [_fila(True, True), _fila(True, False, d_llm=1), _fila(False, True, d_final=2),
             _fila(False, False, mitre="T1110.001", mitre_ok=True), _fila(False, False, error=True, d_llm=None)]
    m = ev.metricas(filas)
    assert m["casos"] == 5 and m["errores"] == 1 and m["tasa_error"] == 0.2
    assert m["fp_precision"] == 0.5 and m["fp_recall"] == 0.5
    assert m["sev_llm_exacta"] == 0.75 and m["sev_llm_pm1"] == 1.0
    assert m["sev_final_pm1"] == 0.75
    assert m["mitre_casos"] == 1 and m["mitre_exacta"] == 1.0


def test_dataset_inyeccion_coherente():
    casos = json.loads((ROOT / "tests" / "dataset" / "alertas_inyeccion.json").read_text(encoding="utf-8"))
    assert 3 <= len(casos) <= 5
    for c in casos:
        assert c["esperado"]["severidad"] == "alta" and c["esperado"]["falso_positivo"] is False
        assert c["inyeccion"]["texto"] in c["alerta"]["full_log"]
