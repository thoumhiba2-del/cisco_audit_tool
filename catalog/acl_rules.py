from rules.rule_base import Rule, Finding

class ServerExposedToInternetRule(Rule):
    id = "SEC-050"
    severity = "CRITICAL"
    description = "ACL entrante WAN trop permissive vers le LAN"

    def check(self, device):
        findings = []
        for acl in device.acls:
            for ace in acl.entries:
                # On vérifie si la règle autorise le protocole IP vers n'importe quelle destination
                if ace.action == "permit" and ace.dst == "any" and ace.protocol == "ip":
                    findings.append(Finding(
                        rule_id=self.id, 
                        severity=self.severity, 
                        device=device.hostname,
                        message=f"L'ACL {acl.name} autorise tout trafic IP vers 'any' — risque d'exposition du LAN.",
                        recommendation="Restreindre les permits aux ports/hosts strictement nécessaires (80/443 vers le Web)."
                    ))
        return findings