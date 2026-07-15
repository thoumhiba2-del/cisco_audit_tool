from rules.rule_base import Finding

# Dictionnaire des poids selon la sévérité 
SEVERITY_WEIGHTS = {
    "INFO": 0,
    "LOW": 1,
    "MEDIUM": 3,
    "HIGH": 7,
    "CRITICAL": 15
}

class ScoreEngine:
    def compute(self, findings: list[Finding]) -> dict:
        """Calcule un score global basé sur la sévérité des constats."""
        # Calcul du score total
        total_score = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in findings)
        
        # Détermination du niveau de risque [cite: 690-697]
        if total_score == 0:
            level = "Faible risque"
        elif total_score <= 10:
            level = "Risque Moyen"
        elif total_score <= 25:
            level = "Risque Élevé"
        else:
            level = "Risque Critique"
            
        return {
            "score_brut": total_score,
            "niveau": level,
            "nb_findings": len(findings)
        }