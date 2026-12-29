"""Converters for structured sources. No language model is used here (ADR 0012)."""

from . import ai_incidents, attack_stix, cissm, cvelist, epss, eurepoc, hhs_breach, kev, leaksite, misp_galaxy, osv, rlive

CONVERTERS = {
    "attack-stix": attack_stix.convert,
    "misp-threat-actor": misp_galaxy.convert,
    "misp-ransomware": misp_galaxy.convert_ransomware,
    "kev": kev.convert,
    "leaksite": leaksite.convert,
    "hhs-breach": hhs_breach.convert,
    "cvelist": cvelist.convert,
    "epss": epss.convert,
    "osv": osv.convert,
    "rlive-groups": rlive.convert_groups,
    "rlive-press": rlive.convert_press,
    "orca-ai": ai_incidents.convert_orca,
    "ai-agent-incidents": ai_incidents.convert_ai_agent_incidents,
    "eurepoc": eurepoc.convert,
    "cissm": cissm.convert,
}
