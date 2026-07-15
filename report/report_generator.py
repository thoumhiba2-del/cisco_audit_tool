from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer, PageBreak, Image
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from datetime import datetime
import os

class ReportGenerator:
    def __init__(self):
        self.styles = getSampleStyleSheet()
        # Création de styles corporate
        self.styles.add(ParagraphStyle(name='CorporateTitle', parent=self.styles['Heading1'], 
                                       fontSize=28, textColor=colors.navy, spaceAfter=30, alignment=1))
        self.styles.add(ParagraphStyle(name='CorporateH2', parent=self.styles['Heading2'], 
                                       fontSize=18, textColor=colors.darkblue, spaceBefore=20, spaceAfter=10, borderPadding=5))
        self.styles.add(ParagraphStyle(name='CorporateNormal', parent=self.styles['Normal'], 
                                       fontSize=10, leading=14))

    def generate_html(self, findings, score_data, filepath="Rapport_Audit_INES.pdf"):
        doc = SimpleDocTemplate(filepath, pagesize=A4, rightMargin=40, leftMargin=40, topMargin=40, bottomMargin=40)
        elements = []

        # --- 1. PAGE DE COUVERTURE ---
        # Si tu as un logo 'logo_ines.png' dans ton dossier, décommente la ligne ci-dessous :
        # elements.append(Image("logo_ines.png", width=5*cm, height=2*cm))
        elements.append(Spacer(1, 4*cm))
        elements.append(Paragraph("Rapport d'Audit de Sécurité Réseau", self.styles['CorporateTitle']))
        elements.append(Paragraph(f"Généré le {datetime.now().strftime('%d/%m/%Y')}", self.styles['CorporateNormal']))
        elements.append(Paragraph("Version 1.0 - Confidentiel", self.styles['CorporateNormal']))
        elements.append(PageBreak())

        # --- 2. EXECUTIVE SUMMARY ---
        elements.append(Paragraph("Executive Summary", self.styles['CorporateH2']))
        summary_data = [
            ["Risque Global", score_data.get('niveau', 'Non défini')],
            ["Security Score", f"{score_data.get('score', 0)}/100"],
            ["Alertes Total", str(len(findings))]
        ]
        t_sum = Table(summary_data, colWidths=[150, 150])
        t_sum.setStyle(TableStyle([('GRID', (0,0), (-1,-1), 0.5, colors.grey), ('FONTNAME', (0,0), (0,-1), 'Helvetica-Bold')]))
        elements.append(t_sum)
        elements.append(Spacer(1, 1*cm))

        # --- 3. RÉSULTATS DÉTAILLÉS (TABLEAU RICHE) ---
        elements.append(Paragraph("Résultats Détaillés", self.styles['CorporateH2']))
        
        # En-tête du tableau
        data = [["Sévérité", "Règle", "Équipement", "Impact", "Statut"]]
        
        for f in findings:
            # On ajoute des colonnes pour le format professionnel
            data.append([
                f.severity, 
                f.rule_id, 
                f.device, 
                "Check Sécurité", # Ici tu pourras mapper ton champ "impact" réel
                "FAIL"
            ])

        t = Table(data, colWidths=[60, 80, 80, 100, 50])
        t.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.navy),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.whitesmoke, colors.white])
        ]))
        elements.append(t)

        # --- 4. CONCLUSION AUTOMATIQUE ---
        elements.append(Spacer(1, 1*cm))
        elements.append(Paragraph("Conclusion & Recommandations", self.styles['CorporateH2']))
        concl_text = "L'audit révèle plusieurs points d'attention critiques. Il est impératif de patcher les accès VTY et de sécuriser les interfaces sans IP. Priorité de remédiation : Élevée."
        elements.append(Paragraph(concl_text, self.styles['CorporateNormal']))

        # Build
        doc.build(elements, onFirstPage=self._add_footer, onLaterPages=self._add_footer)
        return True

    def _add_footer(self, canvas, doc):
        canvas.saveState()
        canvas.setFont('Helvetica', 8)
        canvas.drawString(40, 20, "Mention: Confidentiel - Audit interne INES")
        canvas.drawRightString(550, 20, f"Page {doc.page}")
        canvas.restoreState()