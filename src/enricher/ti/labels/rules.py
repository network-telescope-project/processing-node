from __future__ import annotations

RULESET_VERSION = 1

WINDOW_DAYS = 7
MIN_TOOL_PACKETS = 2
MIN_TOOL_SHARE = 0.5
HANDSHAKE_WINDOW_S = 60
TWO_PHASE_WINDOW_S = 600
ANSWER_WINDOW_S = 5
IOT_PORTS = (23, 2323)
TRUSTED_FP_RISK = ("low", "medium")

LABELS = ["malware_distribution", "exploitation", "botnet_propagation", "benign_scanner", "service_probing", "recon",
          "insufficient_evidence"]
MALICIOUS_LABELS = {"malware_distribution", "exploitation", "botnet_propagation"}
STRENGTHS = ["intent", "inherited", "tool", "behaviour", "context"]
STRENGTH = {
    "mirai_seq": "intent", "downloader": "intent",
    "zmap_ipid": "tool", "masscan_ipid": "tool", "nmap_seq": "tool",
    "irregular_syn": "behaviour", "constant_seq": "behaviour", "stateless": "behaviour", "handshake": "behaviour",
    "data_after_handshake": "behaviour", "two_phase": "behaviour", "two_phase_passive": "behaviour",
    "iot_ports": "behaviour",
    "protocol": "context", "allowlisted": "context", "ti_listed": "context",
    "inherited_from": "inherited",
}
INTENT_EVIDENCE = {"downloader", "mirai_seq"}
RECON_EVIDENCE = {"zmap_ipid", "masscan_ipid", "nmap_seq", "irregular_syn", "constant_seq", "stateless", "handshake"}
LABEL_EVIDENCE = {
    "malware_distribution": {"downloader"},
    "botnet_propagation": {"mirai_seq"},
    "service_probing": {"data_after_handshake", "protocol"},
    "recon": RECON_EVIDENCE,
}


def decide_label(ev: set[str]) -> tuple[str, str, str, int]:
    """(label, confidence, family, conflict) from the evidence ids of one source (the first matching rule wins)."""
    intent = bool(ev & INTENT_EVIDENCE)
    conflict = int(intent and "allowlisted" in ev)
    family = "mirai" if "mirai_seq" in ev else ""
    if ev & LABEL_EVIDENCE["malware_distribution"]:
        return "malware_distribution", "high", family, conflict
    if ev & LABEL_EVIDENCE["botnet_propagation"]:
        return "botnet_propagation", "high", family, conflict
    if "allowlisted" in ev:
        return "benign_scanner", "high", family, conflict
    if ev & LABEL_EVIDENCE["service_probing"]:
        return "service_probing", "low", family, conflict
    if ev & LABEL_EVIDENCE["recon"]:
        return "recon", "low", family, conflict
    return "insufficient_evidence", "", family, conflict


def novelty(label: str, threat_fp: list[str]) -> tuple[int | None, int | None]:
    """(new_strict, new_loose) of a malicious label"""
    if label not in MALICIOUS_LABELS:
        return None, None
    return int(not any(fp in TRUSTED_FP_RISK for fp in threat_fp)), int(not threat_fp)


def reasons(ev: set[str]) -> list[str]:
    """The evidence ids, strongest first"""
    return sorted(ev, key=lambda e: (STRENGTHS.index(STRENGTH[e]), e))
