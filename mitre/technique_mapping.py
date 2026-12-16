
"""Minimal MITRE ATT&CK mappings for AI-SOC."""

TECHNIQUE_MAP = {
    "1000005": {
        "technique_id": "T1046",
        "technique_name": "Network Service Discovery",
        "tactic": "Discovery",
        "confidence": "Candidate",
        "reason": (
            "Repeated TCP connection attempts may indicate "
            "network service discovery. This alert alone "
            "does not establish malicious intent or compromise."
        ),
    },

    "1002": {
        "technique_id": "T1190",
        "technique_name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "confidence": "Candidate",
        "reason": (
            "A request to an IIS executable path may indicate "
            "probing associated with exploitation of a web application. "
            "The request alone does not establish exploitation "
            "or successful compromise."
        ),
    },
    
    "1000007": {
        "technique_id": "T1083",
        "technique_name": "File and Directory Discovery",
        "tactic": "Discovery",
        "confidence": "Candidate",
        "reason": (
            "An encoded path-traversal request was detected "
            "against the laboratory web application. "
            "This may indicate an attempt to access files "
            "outside the intended web directory. "
            "The alert alone does not establish successful "
            "file access or system compromise."
        ),
    },
    "1000008": {
        "technique_id": "T1110",
        "technique_name": "Brute Force",
        "tactic": "Credential Access",
        "confidence": "Candidate",
        "reason": (
            "Multiple HTTP 401 Unauthorized responses were "
            "observed from the laboratory authentication server "
            "within a short period. This pattern may indicate "
            "repeated password-guessing attempts. "
            "The alerts do not establish malicious intent, "
            "successful authentication, or account compromise."
        ),
    },
    "1000009": {
        "technique_id": "T1190",
        "technique_name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "confidence": "Candidate",
        "reason": (
            "An SQL injection pattern was detected against a "
            "deliberately vulnerable laboratory web application. "
            "The controlled test returned additional synthetic "
            "database records, demonstrating unsafe SQL query "
            "construction. The Snort alert alone does not prove "
            "successful exploitation or system compromise. "
            "The laboratory application was not publicly exposed."
        ),
    },
    "10000010": {
        "technique_id": "T1068",
        "technique_name": "Exploitation for Privilege Escalation",
        "tactic": "Privilege Escalation",
        "confidence": "Candidate",
        "reason": (
            "A standard laboratory user accessed an administrator-only "
            "application endpoint because role authorization was missing. "
            "This demonstrates broken application-level access control, "
            "not Windows operating-system privilege escalation. "
            "The Snort request alone does not establish successful access."
        ),
    },
    "10000011": {
        "technique_id": "T1068",
        "technique_name": "Exploitation for Privilege Escalation",
        "tactic": "Privilege Escalation",
        "confidence": "Candidate",
        "reason": (
            "Authenticated administrative action attempt. "
            "Candidate application-level privilege escalation. "
            "Missing role authorization (CWE-862). "
            "The alert alone does  not establish successful access"
            "or operating system privilege escalation. "
        ),
    },
}

TECHNIQUE_MAP.update({
    "2134": {
        "technique_id": "T1595",
        "technique_name": "Active Scanning",
        "tactic": "Reconnaissance",
        "confidence": "Candidate",
        "reason": "Registration endpoint access may represent application probing. Intent is unverified.",
    },
    "1013": {
        "technique_id": "T1190",
        "technique_name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "confidence": "Candidate",
        "reason": "Access to a historically vulnerable FrontPage component. Exploitation is not established.",
        "cve": "CVE-1999-1376",
    },
    "993": {
        "technique_id": "T1595",
        "technique_name": "Active Scanning",
        "tactic": "Reconnaissance",
        "confidence": "Candidate",
        "reason": "Administrative endpoint access may represent reconnaissance. Unauthorized access is not established.",
        "cve": "CVE-1999-1538",
    },
    "1023": {
        "technique_id": "T1190",
        "technique_name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "confidence": "Candidate",
        "reason": "Access to a historically vulnerable MDAC component. Command execution is not established.",
        "cve": "CVE-1999-1011",
    },
    "1024": {
        "technique_id": "T1190",
        "technique_name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "confidence": "Candidate",
        "reason": "Access to a historical IIS database configuration component. File modification is not established.",
        "cve": "CVE-1999-0191",
    },
    "1521": {
        "technique_id": "T1592",
        "technique_name": "Gather Victim Host Information",
        "tactic": "Reconnaissance",
        "confidence": "Candidate",
        "reason": "Apache server-status probing may indicate information gathering."
    },
    "1520": {
        "technique_id": "T1592",
        "technique_name": "Gather Victim Host Information",
        "tactic": "Reconnaissance",
        "confidence": "Candidate",
        "reason": "Apache server-info probing may indicate information gathering."
    },
    "1149": {
        "technique_id": "T1190",
        "technique_name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "confidence": "Candidate",
        "reason": "Access to a historically vulnerable CGI component. Exploitation is not confirmed.",
        "cve": "CVE-1999-0021"
    },
})

def get_mitre_mapping(sid):
    """Return a candidate ATT&CK mapping for a Snort SID."""
    return TECHNIQUE_MAP.get(str(sid))
