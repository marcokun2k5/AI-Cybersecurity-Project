import re

from .research_benchmark import AgentPrediction

FAILED_LOGIN_PATTERN = re.compile(
    r"\b(?:failed password|failed login|login failed|authentication failure|"
    r"failed authentication)\b",
    re.IGNORECASE,
)
DECLARED_FAILED_LOGIN_PATTERN = re.compile(
    r"\bfailed_login_attempts?\s*[:=]\s*(\d+)\b",
    re.IGNORECASE,
)
SQL_KEYWORD_PATTERN = re.compile(
    r"(?<![\w-])(?:select|union|insert|update|delete|drop|alter|truncate|"
    r"exec(?:ute)?)(?![\w-])"
    r"|\bSQL[_ -]?INJECTION\b|\bSQLI[-_][A-Z]+\b"
    r"|\bOR\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+['\"]?",
    re.IGNORECASE,
)
DESTINATION_PORTS_PATTERN = re.compile(
    r"\b(?:dports?|ports?)\s*=\s*([0-9][0-9,\s-]*)",
    re.IGNORECASE,
)
PORT_SCAN_SIGNATURE_PATTERN = re.compile(
    r"\b(?:TCP[_ -]PORT[_ -]SWEEP|PORT[_ -]SCAN|PORT[_ -]SWEEP)\b",
    re.IGNORECASE,
)
MALWARE_PATTERN = re.compile(
    r"\b(?:malware|trojan|ransomware|virus|worm|suspiciouspowershell|"
    r"encoded-script)\b",
    re.IGNORECASE,
)
C2_PATTERN = re.compile(
    r"\b(?:possible[-_ ]?c2|c2[-_ ](?:heartbeat|beacon)|"
    r"command[-_ ]and[-_ ]control|periodic[-_ ]beacon)\b"
    r"|\bdns\b[^\r\n]*(?:dga|tunnel|beacon|suspicious|malicious|qtype\s*=\s*txt)",
    re.IGNORECASE,
)


def _failed_login_count(log_content: str) -> int:
    event_count = len(FAILED_LOGIN_PATTERN.findall(log_content))
    declared_counts = [
        int(match.group(1))
        for match in DECLARED_FAILED_LOGIN_PATTERN.finditer(log_content)
    ]
    return max([event_count, *declared_counts])


def _has_multiple_port_probes(log_content: str) -> bool:
    ports: set[int] = set()
    has_port_range = False

    for match in DESTINATION_PORTS_PATTERN.finditer(log_content):
        value = match.group(1).strip()
        range_match = re.fullmatch(r"(\d+)\s*-\s*(\d+)", value)
        if range_match:
            has_port_range = int(range_match.group(1)) < int(range_match.group(2))
            continue
        ports.update(int(port) for port in re.findall(r"\d+", value))

    return (
        len(ports) > 1
        or has_port_range
        or bool(PORT_SCAN_SIGNATURE_PATTERN.search(log_content))
    )


def analyze_log_with_rules(log_content: str) -> AgentPrediction:
    failed_login_attempts = _failed_login_count(log_content)
    if SQL_KEYWORD_PATTERN.search(log_content):
        attack_type = "SQL Injection"
        reason = "SQL keyword or SQL-injection signature detected."
    elif _has_multiple_port_probes(log_content):
        attack_type = "Port Scan"
        reason = "Multiple destination ports or an explicit port-sweep signature detected."
    elif MALWARE_PATTERN.search(log_content):
        attack_type = "Malware"
        reason = "A malware-related keyword or endpoint detection was found."
    elif C2_PATTERN.search(log_content):
        attack_type = "Command and Control"
        reason = "Suspicious DNS or command-and-control communication was found."
    elif failed_login_attempts >= 2:
        attack_type = "Brute Force"
        reason = f"{failed_login_attempts} failed-login attempts were detected."
    else:
        attack_type = "None"
        reason = "No configured attack signature was detected."

    if failed_login_attempts > 5:
        risk_level = "High"
    elif attack_type != "None":
        risk_level = "Medium"
    else:
        risk_level = "Low"

    return AgentPrediction(
        risk_level=risk_level,
        attack_type=attack_type,
        reason=reason,
    )
