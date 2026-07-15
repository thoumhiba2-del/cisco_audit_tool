from dataclasses import dataclass

@dataclass
class Finding:
    rule_id: str
    severity: str # INFO | LOW | MEDIUM | HIGH | CRITICAL
    device: str
    message: str
    recommendation: str

class Rule:
    id = "RULE-000"
    severity = "INFO"
    description = "Description de base"

    def check(self, device) -> list[Finding]:
        """Méthode à surcharger dans chaque règle spécifique."""
        raise NotImplementedError