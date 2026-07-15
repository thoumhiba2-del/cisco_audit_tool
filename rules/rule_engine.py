from rules.rule_base import Finding

class RuleEngine:
    def __init__(self, rules: list):
        self.rules = rules

    def run(self, devices: list) -> list[Finding]:
        all_findings = []
        for device in devices:
            for rule in self.rules:
                # On exécute la règle sur l'équipement et on récupère les constats
                all_findings.extend(rule.check(device))
        return all_findings