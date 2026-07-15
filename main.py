from parser.config_reader import ConfigReader
from parser.cisco_parser import CiscoParser
from model.device import Device
from scoring.score_engine import ScoreEngine
from report.report_generator import ReportGenerator

if __name__ == "__main__":
    reader = ConfigReader("tests/sample_configs")
    configs = reader.load()
    parser = CiscoParser()
    
    for filename, lines in configs.items():
        print(f"\n--- Construction du modèle pour {filename} ---")
        
        # On utilise le nom du fichier comme hostname temporaire
        device = Device(hostname=filename.replace(".txt", "").replace(".cfg", ""))
        blocks = parser.parse_blocks(lines)
        
        # On filtre et on parse uniquement les blocs d'interfaces
        for block in blocks:
            if block["header"].startswith("interface"):
                parsed_interface = parser.parse_interface(block)
                device.add_interface(parsed_interface)
        
        # Affichage du résultat
        print(f"Équipement : {device.hostname}")
        print(f"Interfaces trouvées : {len(device.interfaces)}")
        for interf in device.interfaces:
            print(f"  - {interf}")
            from parser.config_reader import ConfigReader
from parser.cisco_parser import CiscoParser
from model.device import Device
from rules.rule_engine import RuleEngine
from catalog.interface_rules import InterfaceWithoutIPRule

if __name__ == "__main__":
    reader = ConfigReader("tests/sample_configs")
    configs = reader.load()
    parser = CiscoParser()
    
    # On stocke nos équipements pour l'audit
    devices_to_audit = []
    
    for filename, lines in configs.items():
        device = Device(hostname=filename.replace(".txt", "").replace(".cfg", ""))
        blocks = parser.parse_blocks(lines)
        
        for block in blocks:
            if block["header"].startswith("interface"):
                parsed_interface = parser.parse_interface(block)
                device.add_interface(parsed_interface)
        
        devices_to_audit.append(device)
        
    print("\n--- Lancement de l'Audit de Sécurité ---")
    
    # On initialise le moteur avec notre catalogue de règles
    engine = RuleEngine([InterfaceWithoutIPRule()])
    
    # On lance l'analyse
    findings = engine.run(devices_to_audit)
    
    if not findings:
        print("✅ Aucun problème détecté. Configuration propre !")
    else:
        print(f"⚠️  {len(findings)} vulnérabilité(s) trouvée(s) :")
        for f in findings:
            print(f"  [{f.severity}] {f.rule_id} sur {f.device} : {f.message}")
            print(f"      -> Action : {f.recommendation}")
            print("\n--- Synthèse de Sécurité ---")
    scorer = ScoreEngine()
    result = scorer.compute(findings)
    
    print(f"Total des vulnérabilités : {result['nb_findings']}")
    print(f"Score brut : {result['score_brut']}")
    print(f"Niveau de risque global : {result['niveau']}")
generator = ReportGenerator()
generator.generate_html(findings, result)