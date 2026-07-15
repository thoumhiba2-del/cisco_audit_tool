from rules.rule_base import Rule, Finding

class TelnetEnabledRule(Rule):
    id = "SEC-001"
    severity = "HIGH"
    description = "Telnet activé au lieu de SSH"

    def check(self, device):
        findings = []
        # Si Telnet est explicitement actif ou si SSH n'est pas trouvé
        if device.telnet_enabled or not device.ssh_enabled:
            findings.append(Finding(
                rule_id=self.id, 
                severity=self.severity, 
                device=device.hostname,
                message="Telnet est potentiellement activé ou SSH est manquant sur les lignes VTY.",
                recommendation="Désactiver Telnet (transport input ssh) et configurer SSH v2."
            ))
        return findings