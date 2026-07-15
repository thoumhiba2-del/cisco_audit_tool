from rules.rule_base import Rule, Finding

class InterfaceWithoutIPRule(Rule):
    id = "SEC-002"
    severity = "LOW"
    description = "Interface active sans adresse IP"

    def check(self, device):
        findings = []
        for interface in device.interfaces:
            # C'est ici la correction : on utilise interface.is_active
            if interface.is_active and not interface.ip and interface.mode != "access" and interface.mode != "trunk":
                findings.append(Finding(
                    rule_id=self.id, 
                    severity=self.severity, 
                    device=device.hostname,
                    message=f"L'interface {interface.name} est active mais sans IP configurée.",
                    recommendation="Ajouter une adresse IP ou désactiver l'interface avec 'shutdown'."
                ))
        return findings