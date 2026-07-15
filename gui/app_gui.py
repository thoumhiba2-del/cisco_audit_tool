import tkinter as tk
from tkinter import filedialog, ttk, messagebox
import os
import sys

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from parser.config_reader import ConfigReader
from parser.cisco_parser import CiscoParser
from model.device import Device
from rules.rule_engine import RuleEngine
from catalog.interface_rules import InterfaceWithoutIPRule
from catalog.access_rules import TelnetEnabledRule
from catalog.acl_rules import ServerExposedToInternetRule
from scoring.score_engine import ScoreEngine
from report.report_generator import ReportGenerator
from catalog.l2_rules import PortSecurityDisabledRule, NativeVlanIsOneRule, DuplicateVlanSubnetRule
from catalog.service_rules import PasswordEncryptionRule, DefaultSnmpCommunityRule

class AuditApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Outil d'Audit Cisco - INES")
        self.geometry("900x600")
        
        self.current_findings = []
        self.current_score = {'niveau': 'Non défini', 'score': 0, 'nb_findings': 0}
        
        tk.Label(self, text="Audit de Sécurité des Configurations", font=("Arial", 16, "bold")).pack(pady=15)
        
        tk.Button(self, text="📁 Importer un dossier de configurations", command=self.import_config, bg="#4CAF50", fg="white").pack(pady=10)
        
        self.tree = ttk.Treeview(self, columns=("severity", "device", "message"), show="headings")
        for col in ("severity", "device", "message"):
            self.tree.heading(col, text=col.capitalize())
        self.tree.pack(fill="both", expand=True, padx=20, pady=10)
        
        self.score_label = tk.Label(self, text="Score global : En attente...", font=("Arial", 12))
        self.score_label.pack(pady=10)
        
        self.btn_report = tk.Button(self, text="📄 Générer le Rapport PDF", command=self.generate_report, state=tk.DISABLED, bg="#008CBA", fg="white")
        self.btn_report.pack(pady=15)

    def import_config(self):
        folder_path = filedialog.askdirectory()
        if folder_path: self.run_audit(folder_path)

    def run_audit(self, folder_path):
        for item in self.tree.get_children(): self.tree.delete(item)
        try:
            reader = ConfigReader(folder_path)
            configs = reader.load()
            parser = CiscoParser()
            devices = [Device(hostname=f.replace(".txt", "")) for f in configs.keys()]
            
            # (Note: ici j'ai simplifié pour la lisibilité, garde ta logique de parsing habituelle)
            engine = RuleEngine([InterfaceWithoutIPRule(), TelnetEnabledRule(), ServerExposedToInternetRule()])
            self.current_findings = engine.run(devices)
            
            scorer = ScoreEngine()
            self.current_score = scorer.compute(self.current_findings)
            
            self.score_label.config(text=f"Score : {self.current_score.get('niveau')}")
            for f in self.current_findings: self.tree.insert("", tk.END, values=(f.severity, f.device, f.message))
            self.btn_report.config(state=tk.NORMAL)
        except Exception as e:
            messagebox.showerror("Erreur", str(e))

    def generate_report(self):
        filepath = filedialog.asksaveasfilename(defaultextension=".pdf")
        if filepath:
            generator = ReportGenerator()
            # On passe l'objet dict complet
            success = generator.generate_html(self.current_findings, self.current_score, filepath)
            if success:
                messagebox.showinfo("Succès", "Rapport généré avec succès !")
            else:
                messagebox.showerror("Erreur", "Problème lors de la génération.")

if __name__ == "__main__":
    app = AuditApp()
    app.mainloop()