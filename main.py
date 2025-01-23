import os
import re
import sqlite3
from tkinter import Tk, Button, Label, Listbox, Scrollbar, END


# Database setup
def setup_database():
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
    "DES": (re.compile(r'\bDES\b'), "High"),
    "MD5": (re.compile(r'\bMD5\b'), "High"),
    "SHA-1": (re.compile(r'\bSHA-1\b'), "High"),
    "RSA-512": (re.compile(r'KeyPairGenerator\s+.*?\.initialize\s*\(\s*512\s*\)', re.DOTALL), "High"),
    "AES-ECB": (re.compile(r'AES.*?ECB'), "Medium"),
    "Blowfish-ECB": (re.compile(r'\bBF_ecb_encrypt\b'), "Low"),  # C code pattern for Blowfish ECB
    "RC4": (re.compile(r'\bRC4\b'), "Low"),  # Java RC4 pattern
    "Python Blowfish-ECB": (re.compile(r'Blowfish\.MODE_ECB'), "Low"),  # Python Blowfish ECB pattern
}


# Scan files for vulnerabilities
def scan_folder(folder_path):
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


# GUI for displaying results
def show_gui():
    conn = sqlite3.connect("crypto_inventory.db")
    cursor = conn.cursor()

    root = Tk()
    root.title("Cryptographic Inventory Tool")

    Label(root, text="Vulnerabilities Found:").pack()

    listbox = Listbox(root, width=100, height=20)
    listbox.pack(side="left")

    scrollbar = Scrollbar(root)
    scrollbar.pack(side="right", fill="y")

    listbox.config(yscrollcommand=scrollbar.set)
    scrollbar.config(command=listbox.yview)

    def populate_listbox():
        listbox.delete(0, END)
        # SQL query to select and sort by severity
        cursor.execute("""
            SELECT file_name, language, vulnerability, severity 
            FROM Findings 
            ORDER BY 
                CASE 
                    WHEN severity = 'High' THEN 1
                    WHEN severity = 'Medium' THEN 2
                    WHEN severity = 'Low' THEN 3
                END
        """)
        for row in cursor.fetchall():
            print(f"Row: {row}")  # Debug log
            listbox.insert(END, f"File: {row[0]}, Language: {row[1]}, Vulnerability: {row[2]}, Severity: {row[3]}")

    populate_listbox()

    def rescan():
        scan_folder("./Vulnerable_code")
        populate_listbox()

    Button(root, text="Rescan", command=rescan).pack()
    Button(root, text="Exit", command=root.quit).pack()

    root.mainloop()
    conn.close()


# Main function
def main():
    setup_database()
    scan_folder("./Vulnerable_code")
    show_gui()


if __name__ == "__main__":
    main()
