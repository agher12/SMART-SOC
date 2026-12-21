import importlib.util
import json
import re
from pathlib import Path
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("smartsoc", ROOT / "integration" / "custom-thehive.py")
smartsoc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(smartsoc)

ALERT = json.loads((ROOT / "tests" / "fixtures" / "alert_ssh_bruteforce.json").read_text())


def test_extract_src_ip():
    assert smartsoc.extract_src_ip(ALERT) == "192.168.0.170"
    win = {"data": {"win": {"eventdata": {"sourceAddress": "10.0.0.5"}}}}
    assert smartsoc.extract_src_ip(win) == "10.0.0.5"
    itdr = lambda ip: {"data": {"win": {"eventdata": {"ipAddress": ip}}}}
    assert smartsoc.extract_src_ip(itdr("192.168.184.143")) == "192.168.184.143"
    assert smartsoc.extract_src_ip(itdr("::ffff:192.168.184.143")) == "192.168.184.143"
    assert smartsoc.extract_src_ip(itdr("-")) is None


def _alert(level, tactic=None):
    return {"rule": {"level": level, "mitre": {"tactic": [tactic]} if tactic else {}}}


def test_severidad_por_nivel():
    esperado = {3: "baja", 4: "media", 7: "media", 8: "alta", 11: "alta", 12: "critica", 15: "critica"}
    for nivel, sev in esperado.items():
        assert smartsoc.calcular_severidad(_alert(nivel), False) == sev
    assert smartsoc.calcular_severidad(_alert(3, "Defense Evasion"), False) == "media"
    assert smartsoc.calcular_severidad(_alert(15, "Defense Evasion"), False) == "critica"


def test_falso_positivo_no_rebaja_alertas_graves():
    assert smartsoc.calcular_severidad(_alert(7), True) == "baja"
    assert smartsoc.calcular_severidad(_alert(10), True) == "alta"
    assert smartsoc.calcular_severidad(_alert(7, "Defense Evasion"), True) == "alta"


def test_copia_sincronizada_con_banco_de_pruebas():
    """Prompt y funciones deben ser iguales que en tests/alerta_triaje.py."""
    a = (ROOT / "integration" / "custom-thehive.py").read_text(encoding="utf-8")
    b = (ROOT / "tests" / "alerta_triaje.py").read_text(encoding="utf-8")
    for patron in (r'SISTEMA_PROMPT = """.*?"""', r'ALERTA_PROMPT = """.*?"""',
                   r"def preparar_variables.*?\n    \}\n", r"def calcular_severidad.*?return escala\[pos\]"):
        assert re.search(patron, a, re.S).group(0) == re.search(patron, b, re.S).group(0)


def test_agent_filter():
    def alert(agent, level):
        return {"agent": {"name": agent}, "rule": {"level": level}}

    agents = {"victim"}
    assert smartsoc.should_forward(alert("victim", 10), agents, 12)
    assert not smartsoc.should_forward(alert("PCBeto", 10), agents, 12)
    assert smartsoc.should_forward(alert("PCBeto", 12), agents, 12)
    assert smartsoc.should_forward(alert("PCBeto", 3), set(), 12)  # lista vacía = todos


def test_llm_down_does_not_lose_alert():
    with patch.object(smartsoc.requests, "post", side_effect=ConnectionError("down")):
        triage = smartsoc.ask_llm(ALERT)
    assert "no disponible" in triage["resumen"]
    assert smartsoc.build_alert(ALERT, triage, None)["severity"] == 3


def test_llm_non_json_degrades_to_text():
    resp = MagicMock(**{"json.return_value": {"response": "texto libre"}})
    with patch.object(smartsoc.requests, "post", return_value=resp):
        assert smartsoc.ask_llm(ALERT)["resumen"] == "texto libre"


def test_build_alert_has_observables_and_mitre():
    triage = {"resumen": "Fuerza bruta SSH", "severidad": "baja", "acciones": ["Bloquear IP"]}
    a = smartsoc.build_alert(ALERT, triage, "192.168.0.170")
    assert a["severity"] == 3
    assert {"dataType": "ip", "data": "192.168.0.170", "message": "IP origen"} in a["observables"]
    assert "mitre:T1110" in a["tags"]
    assert "Bloquear IP" in a["description"]


def test_itdr_tag_solo_en_reglas_de_identidad():
    triage = {"resumen": "x", "acciones": []}
    itdr = {**ALERT, "rule": {**ALERT["rule"], "groups": ["itdr", "identity"]}}
    assert "itdr" in smartsoc.build_alert(itdr, triage, None)["tags"]
    assert "itdr" not in smartsoc.build_alert(ALERT, triage, None)["tags"]


def test_campos_personalizados_separan_ia_y_python():
    triage = {"resumen": "x", "acciones": [], "severidad": "baja", "falso_positivo": True}
    alerta = {"rule": {"id": "92213", "level": 15, "mitre": {"tactic": ["Command and Control"]}},
              "agent": {"name": "PCBeto"}}
    campos = smartsoc.build_alert(alerta, triage, None)["customFields"]
    assert campos["severidad-llm"] == "baja"           # lo que opina la IA
    assert campos["severidad-final"] == "critica"      # lo que decide Python (nivel 15, no rebaja)
    assert campos["fp-ia"] is True
    assert campos["wazuh-regla"] == "92213" and campos["wazuh-nivel"] == 15
    assert campos["mitre-tactica"] == "Command and Control" and campos["eventos"] == 1


def test_observables_de_identidad_y_proceso():
    alerta = {"agent": {"name": "victim"}, "data": {"win": {
        "system": {"computer": "DC01.lab.local"},
        "eventdata": {"targetUserName": "svc_backup", "subjectUserName": "-", "image": "C:\\x.exe",
                      "hashes": "MD5=AA,SHA256=" + "AB" * 32}}}}
    obs = {(o["dataType"], o["data"]) for o in smartsoc.extract_observables(alerta, "10.0.0.9")}
    assert ("ip", "10.0.0.9") in obs and ("hostname", "DC01.lab.local") in obs
    assert ("user-account", "svc_backup") in obs and ("filename", "C:\\x.exe") in obs
    assert ("hash", "ab" * 32) in obs
    assert not any(v == "-" for _, v in obs)


def test_agrupado_por_clave_y_ventana(tmp_path=None):
    import tempfile
    path = str(Path(tempfile.mkdtemp()) / "grupos.json")
    k = "victim|5763|10.0.0.9"
    assert smartsoc.group_event(k, now=1000, path=path, window=600)[0] is True
    nuevo, e = smartsoc.group_event(k, now=1100, path=path, window=600)
    assert nuevo is False and e["count"] == 2
    assert smartsoc.group_set_id(k, "~123", path=path) == 2
    assert smartsoc.group_event(k, now=1200, path=path, window=600)[1]["id"] == "~123"
    assert smartsoc.group_event("victim|5763|10.0.0.8", now=1200, path=path, window=600)[0] is True
    assert smartsoc.group_event(k, now=2000, path=path, window=600)[0] is True   # ventana caducada


def test_reglas_de_operacion_no_llegan_a_caso():
    triage = {"resumen": "x", "acciones": [], "severidad": "alta"}
    flood = {"rule": {"id": "204", "level": 12, "groups": ["wazuh", "agent_flooding"]},
             "agent": {"name": "PCBeto"}}
    a = smartsoc.build_alert(flood, triage, None)
    assert a["customFields"]["severidad-final"] == "media"
    assert a["severity"] == 2 and "operacion" in a["tags"]
    assert "media" not in smartsoc.AUTOCASE_SEVERITIES
    # Una regla de seguridad del mismo nivel no se toca.
    ataque = {"rule": {"id": "100211", "level": 12, "groups": ["itdr"]}, "agent": {"name": "victim"}}
    b = smartsoc.build_alert(ataque, triage, None)
    assert b["customFields"]["severidad-final"] == "critica" and "operacion" not in b["tags"]


def _caso(cid, agente, lista=True):
    if lista:
        return {"_id": cid, "customFields": [{"name": "wazuh-agente", "value": agente}]}
    return {"_id": cid, "customFields": {"wazuh-agente": agente}}


def test_busca_caso_abierto_de_la_misma_regla_y_agente():
    resp = MagicMock(ok=True, **{"json.return_value": [_caso("~1", "victim"), _caso("~2", "PCBeto", False)]})
    with patch.object(smartsoc.requests, "post", return_value=resp) as post:
        assert smartsoc.find_open_case("http://th", {}, "204", "PCBeto") == "~2"
        assert smartsoc.find_open_case("http://th", {}, "204", "otro") is None
    filtro = post.call_args.kwargs["json"]["query"][1]["_and"]
    assert {"_eq": {"_field": "tags", "_value": "rule:204"}} in filtro
    assert {"_not": {"_eq": {"_field": "stage", "_value": "Closed"}}} in filtro


def test_busqueda_de_caso_fallida_no_rompe():
    with patch.object(smartsoc.requests, "post", side_effect=smartsoc.requests.ConnectionError("x")):
        assert smartsoc.find_open_case("http://th", {}, "204", "PCBeto") is None


def test_si_no_se_puede_unir_se_abre_caso():
    with patch.object(smartsoc.requests, "post", return_value=MagicMock(ok=False, status_code=400, text="no")), \
         patch.object(smartsoc, "promote_to_case") as promote:
        smartsoc.merge_into_case("http://th", {}, "~a", "~c")
    promote.assert_called_once_with("http://th", {}, "~a")


def test_fp_de_la_ia_no_rebaja_por_defecto():
    """21-12: la opinión de FP de la IA es informativa; solo rebaja con SMARTSOC_FP_IA_DECIDE=true."""
    alerta = {"rule": {"id": "5402", "level": 6, "description": "sudo"}, "agent": {"name": "victim"}}
    triaje = {"resumen": "x", "severidad": "baja", "falso_positivo": True, "acciones": []}
    out = smartsoc.build_alert(alerta, triaje, None)
    assert out["customFields"]["severidad-final"] == "media" and out["customFields"]["fp-ia"] is True
    with patch.object(smartsoc, "FP_IA_DECIDE", True):
        assert smartsoc.build_alert(alerta, triaje, None)["customFields"]["severidad-final"] == "baja"
