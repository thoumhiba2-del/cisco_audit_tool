from rules.rule_base import Rule, Finding

class PasswordEncryptionRule(Rule):
    id = "SEC-201"
    severity = "MEDIUM"
    description = "Chiffrement des mots de passe désactivé"

    def check(self, device):
        findings = []
        if not device.password_encryption:
            findings.append(Finding(
                rule_id=self.id, 
                severity=self.severity, 
                device=device.hostname,
                message="Le chiffrement global des mots de passe n'est pas activé.",
                recommendation="Ajouter la commande 'service password-encryption'."
            ))
        return findings

class DefaultSnmpCommunityRule(Rule):
    id = "SEC-202"
    severity = "HIGH"
    description = "Communauté SNMP par défaut détectée"

    def check(self, device):
        findings = []
        for community in device.snmp_communities:
            if community in ["public", "private"]:
                findings.append(Finding(
                    rule_id=self.id, 
                    severity=self.severity, 
                    device=device.hostname,
                    message=f"La communauté SNMP '{community}' est une valeur par défaut très dangereuse.",
                    recommendation="Changer le nom de la communauté SNMP pour un mot de passe complexe."
                ))
        return findings