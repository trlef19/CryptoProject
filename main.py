import os
import re
import sqlite3
from tkinter import Tk, Button, Label, Listbox, Scrollbar, END
from tksheet import Sheet


# Database setup
def setup_database():
    """Αρχικοποίηση της βάσης δεδομένων"""
    conn = sqlite3.connect("crypto_inventory.db")
    cursor = conn.cursor()
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS Findings (
        id INTEGER PRIMARY KEY,
        file_name TEXT,
        language TEXT,
        vulnerability TEXT,
        severity TEXT
    );
    """)
    conn.commit()
    conn.close()


vulnerability_patterns = {
    # Symmetric Encryption
    "DES (56-bit)": (re.compile(r'\bDES\b(?!ede)'), "High"),  # Matches DES but not DES ede
    "3DES (168-bit)": (re.compile(r'\b(DESede|3DES)\b'), "High"),  # Java/C/Python 3DES
    "Blowfish (64-bit block)": (re.compile(r'\bBlowfish\b'), "Medium"),  # General Blowfish usage
    "AES-ECB": (re.compile(r'AES.*?ECB'), "High"),  # AES in ECB mode
    "AES-CBC (128-bit)": (re.compile(
        r'AES.*?MODE_CBC.*?(\b16\b|\b128\b|key\s*=\s*(?:b[\'\"][^\'\"{16}][\'\"]]|os\.urandom\(16\)))'
        r'(?!.*?(24|32|192|256))', re.DOTALL), "Safe*"),  # Αποκλείει αναφορές σε AES-192/256
    "AES-CBC (192-bit)": (re.compile(
        r'AES.*?MODE_CBC.*?(\b24\b|\b192\b|key\s*=\s*(?:b[\'\"][^\'\"{24}][\'\"]]|os\.urandom\(24\)))'
        r'(?!.*?(16|32|128|256))', re.DOTALL), "Safe*"),  # Αποκλείει αναφορές σε AES-128/256
    "AES-CBC (256-bit)": (re.compile(
        r'AES.*?MODE_CBC.*?(\b32\b|\b256\b|key\s*=\s*(?:b[\'\"][^\'\"{32}][\'\"]]|os\.urandom\(32\)))'
        r'(?!.*?(16|24|128|192))', re.DOTALL), "Safe"),  # Αποκλείει αναφορές σε AES-128/192

    # RSA Key Sizes
    "RSA-512": (
        re.compile(r'(int\s+keySize\s*=\s*512\s*;|KeyPairGenerator\s+.*?\.initialize\s*\(\s*512\s*\))', re.DOTALL),
        "High"),
    "RSA-1024": (
        re.compile(r'(int\s+keySize\s*=\s*1024\s*;|KeyPairGenerator\s+.*?\.initialize\s*\(\s*1024\s*\))', re.DOTALL),
        "High"),
    "RSA-2048": (
        re.compile(r'(int\s+keySize\s*=\s*2048\s*;|KeyPairGenerator\s+.*?\.initialize\s*\(\s*2048\s*\))', re.DOTALL),
        "Safe*"),
    "RSA-3072": (
        re.compile(r'(int\s+keySize\s*=\s*3072\s*;|KeyPairGenerator\s+.*?\.initialize\s*\(\s*3072\s*\))', re.DOTALL),
        "Safe*"),
    "RSA-4096": (
        re.compile(r'(int\s+keySize\s*=\s*4096\s*;|KeyPairGenerator\s+.*?\.initialize\s*\(\s*4096\s*\))', re.DOTALL),
        "Safe*"),

    # Hash Functions
    "MD5": (re.compile(r'\bMD5\b'), "High"),
    "SHA-1": (re.compile(r'\bSHA-1\b'), "High"),
    "SHA-256": (re.compile(r'\bSHA-256\b'), "Safe*"),

    # Insecure Modes (ECB)
    "Blowfish-ECB (C)": (re.compile(r'\bBF_ecb_encrypt\b'), "High"),  # C OpenSSL ECB
    "Blowfish-ECB (Python)": (re.compile(r'Blowfish\.MODE_ECB'), "High"),  # Python ECB
    "Blowfish-ECB (Java)": (re.compile(r'Blowfish/ECB'), "High"),  # Java ECB
}


def scan_folder(folder_path):
    """Σάρωση των αρχείων για ευπάθειες
    :param folder_path: Η διαδρομή του φακέλου που θα σαρωθεί"""
    conn = sqlite3.connect("crypto_inventory.db")
    cursor = conn.cursor()

    # Clear old results
    cursor.execute("DELETE FROM Findings")

    for root, _, files in os.walk(folder_path):
        print(f"Files found in: {root}")
        for file in files:
            print(f"Scanning file: {file}")
            file_path = os.path.join(root, file)

            # Skip unsupported file types
            if file.split('.')[-1] not in {'c', 'java', 'py'}:
                print(f"Skipping unsupported file type: {file}")
                continue
            try:
                with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read()
            except Exception as e:
                print(f"Error reading {file_path}: {e}")
                continue

            # Match vulnerabilities in the file
            for vuln_name, (pattern, severity) in vulnerability_patterns.items():
                if pattern.search(content):
                    print(f"Match found for {vuln_name} in {file}")
                    try:
                        cursor.execute(
                            "INSERT INTO Findings (file_name, language, vulnerability, severity) VALUES (?, ?, ?, ?)",
                            (file, file.split('.')[-1], vuln_name, severity)
                        )
                    except sqlite3.Error as e:
                        print(f"Database error for file {file}: {e}")

    conn.commit()
    conn.close()


def show_gui():
    """Εμφάνιση των αποτελεσμάτων σε γραφικό περιβάλλον"""
    conn = sqlite3.connect("crypto_inventory.db")
    cursor = conn.cursor()

    root = Tk()
    root.title("Cryptographic Inventory Tool")

    Label(root, text="Vulnerabilities Found:").pack()
    Label(root, text="Safe* = Non Post-Quantum Safe").pack()
    sheet = Sheet(root, headers=["Language", "Vulnerability", "Severity"], auto_resize_columns=20, width=800,
                  height=500)
    sheet.table_align("center", True)

    #listbox = Listbox(root, width=100, height=20)
    #listbox.pack(side="left")

    #scrollbar = Scrollbar(root)
    #scrollbar.pack(side="right", fill="y")

    #listbox.config(yscrollcommand=scrollbar.set)

    #scrollbar.config(command=listbox.yview)

    def populate_listbox():
        """Εμφάνιση των ευπαθειών σε Υπολογιστικό Φύλλο"""
        #listbox.delete(0, END)
        # SQL query to select and sort by severity.
        cursor.execute("""
            SELECT file_name, language, vulnerability, severity 
            FROM Findings 
            ORDER BY 
                CASE 
                    WHEN severity = 'High' THEN 1
                    WHEN severity = 'Medium' THEN 2
                    WHEN severity = 'Low' THEN 3
                    WHEN severity = 'Safe*' THEN 4
                    WHEN severity = 'Safe' THEN 5
                    ELSE 6
                END
        """)
        for row in cursor.fetchall():
            sheet.insert_row(row[1:])
        sheet.insert_row(
            ["Files scanned:", cursor.execute("""SELECT COUNT(DISTINCT file_name) FROM Findings""").fetchone()[0]])
        sheet.insert_row(["Vulnerable files found:", cursor.execute(
            """SELECT COUNT(DISTINCT file_name) FROM Findings WHERE severity == 'High' OR severity == 'Medium'""").fetchone()[0]])
        sheet.insert_row(["Java files:", cursor.execute("""SELECT COUNT(DISTINCT file_name) FROM Findings WHERE language == 'java'""").fetchone()[0]])
        sheet.insert_row(["Python files:", cursor.execute("""SELECT COUNT(DISTINCT file_name) FROM Findings WHERE language == 'py'""").fetchone()[0]])
        sheet.insert_row(["C files:", cursor.execute("""SELECT COUNT(DISTINCT file_name) FROM Findings WHERE language == 'c'""").fetchone()[0]])
        sheet.pack(expand=True, fill="both", side="left")
        #listbox.insert(END, f"File" + tabify('',30) + "Language" + tabify('',30) +"Vulnerability" + tabify('',30) +"Severity")
        #for row in cursor.fetchall():
        #   print(f"Row: {row}")  # Debug log
        #  listbox.insert(END,f"{row[0]} {tabify('',30-len(row[0]))} {row[1]} {row[2]} {row[3]}")

    populate_listbox()

    def rescan():
        scan_folder("./Vulnerable_code")
        populate_listbox()

    Button(root, text="Rescan", command=rescan).pack()
    Button(root, text="Exit", command=root.quit).pack()
    root.protocol("WM_DELETE_WINDOW", root.quit())
    root.mainloop()
    conn.close()


# Main function
def main():
    setup_database()
    scan_folder("./Vulnerable_code")
    show_gui()


if __name__ == "__main__":
    main()
