from rules.rule_base import Rule, Finding

class PortSecurityDisabledRule(Rule):
    id = "SEC-101"
    severity = "MEDIUM"
    description = "Port Security désactivé sur un port d'accès"

    def check(self, device):
        findings = []
        for interface in device.interfaces:
            if interface.is_active and interface.mode == "access" and not interface.port_security:
                findings.append(Finding(
                    rule_id=self.id, 
                    severity=self.severity, 
                    device=device.hostname,
                    message=f"L'interface {interface.name} est en mode accès sans Port Security.",
                    recommendation="Ajouter 'switchport port-security'."
                ))
        return findings

class NativeVlanIsOneRule(Rule):
    id = "SEC-102"
    severity = "HIGH"
    description = "VLAN natif par défaut (VLAN 1) sur un lien Trunk"

    def check(self, device):
        findings = []
        for interface in device.interfaces:
            if interface.is_active and interface.mode == "trunk" and interface.native_vlan == 1:
                findings.append(Finding(
                    rule_id=self.id,
                    severity=self.severity,
                    device=device.hostname,
                    message=f"L'interface {interface.name} est en Trunk avec le VLAN natif 1.",
                    recommendation="Changer le VLAN natif (ex: switchport trunk native vlan 999)."
                ))
        return findings

class DuplicateVlanSubnetRule(Rule):
    id = "SEC-103"
    severity = "MEDIUM"
    description = "Conflit potentiel de sous-réseaux IP"

    def check(self, device):
        findings = []
        ip_subnets = {}
        for interface in device.interfaces:
            if interface.ip and interface.mask:
                subnet_key = f"{interface.ip}/{interface.mask}"
                if subnet_key in ip_subnets:
                    findings.append(Finding(
                        rule_id=self.id,
                        severity=self.severity,
                        device=device.hostname,
                        message=f"Conflit d'IP détecté : {interface.name} utilise la même adresse ({subnet_key}) que {ip_subnets[subnet_key]}.",
                        recommendation="Vérifier et séparer les plans d'adressage IP."
                    ))
                else:
                    ip_subnets[subnet_key] = interface.name
        return findings