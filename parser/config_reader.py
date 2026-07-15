import os
from tkinter import messagebox

class ConfigReader:
    def __init__(self, folder_path):
        self.folder_path = folder_path

    def load(self):
        configs = {}
        
        # 1. On force Python à nous dire EXACTEMENT ce qu'il voit
        try:
            fichiers_trouves = os.listdir(self.folder_path)
            messagebox.showinfo("DEBUG SYSTÈME", f"Dossier reçu : {self.folder_path}\n\nFichiers détectés par Python : {fichiers_trouves}")
        except Exception as e:
            messagebox.showerror("ERREUR CHEMIN", f"Python n'arrive pas à ouvrir ce dossier. Cause :\n{e}")
            return configs

        # 2. On lit les fichiers en forçant le passage (errors="ignore")
        for filename in fichiers_trouves:
            if filename.endswith(".txt") or filename.endswith(".cfg"):
                file_path = os.path.join(self.folder_path, filename)
                try:
                    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                        configs[filename] = f.readlines()
                except Exception as e:
                    messagebox.showerror("ERREUR LECTURE", f"Impossible de lire le fichier {filename} :\n{e}")
                    
        return configs