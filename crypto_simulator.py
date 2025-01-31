import os
import sqlite3
import csv
import re
from tkinter import Tk, Button, Label
from tksheet import Sheet

# Suggested secure replacements (No PQC, only classical secure alternatives)
replacement_map = {
    "DES (56-bit)": "AES-256",
    "3DES (168-bit)": "AES-256",
    "Blowfish (64-bit block)": "AES-256",
    "AES-ECB": "AES-GCM",
    "AES-CBC (128-bit)": "AES-GCM (256-bit)",
    "RSA-512": "RSA-3072",
    "RSA-1024": "RSA-4096",
    "MD5": "SHA-256",
    "SHA-1": "SHA-512"
}

regex_patterns = {
    "DES (56-bit)": re.compile(r'\bDES\b(?!ede)'),
    "3DES (168-bit)": re.compile(r'\b(DESede|3DES)\b'),
    "Blowfish (64-bit block)": re.compile(r'\bBlowfish\b'),
    "AES-ECB": re.compile(r'AES.*?ECB'),
    "RSA-512":(re.compile(r'(=\s*512\s*|generate_rsa_keys\(\s*512\s*\))', re.DOTALL)),
    "RSA-1024": (re.compile(r'(=\s*1024\s*|generate_rsa_keys\(\s*1024\s*\))', re.DOTALL)),
    ##"RSA-512": re.compile(r'KeyPairGenerator.*?initialize\(\s*512\s*\)'),
    ##"RSA-1024": re.compile(r'KeyPairGenerator.*?initialize\(\s*1024\s*\)'),
    ##"MD5": re.compile(r'\bMD5\b'),
    ##"SHA-1": re.compile(r'\bSHA-1\b')
    "MD5": (re.compile(r'hashlib\s*.md5'), "High"),
    "SHA-1": (re.compile(r'hashlib\s*.sha1'), "High"),
}


def setup_database():
    """Ensure the simulator database is set up."""
    conn = sqlite3.connect("crypto_inventory.db")
    cursor = conn.cursor()
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS Recommendations (
        id INTEGER PRIMARY KEY,
        file_name TEXT,
        language TEXT,
        vulnerability TEXT,
        recommended TEXT
    );
    """)
    conn.commit()
    conn.close()


def analyze_findings():
    """Analyze findings from the Part 2 database and suggest replacements."""
    conn = sqlite3.connect("crypto_inventory.db")
    cursor = conn.cursor()
    cursor.execute("DELETE FROM Recommendations")  # Clear previous results

    cursor.execute("SELECT file_name, language, vulnerability FROM Findings")
    for file_name, language, vulnerability in cursor.fetchall():
        recommended = replacement_map.get(vulnerability, "No change needed")
        cursor.execute("""
        INSERT INTO Recommendations (file_name, language, vulnerability, recommended)
        VALUES (?, ?, ?, ?)
        """, (file_name, language, vulnerability, recommended))
    conn.commit()
    conn.close()


def update_code():
    """Automatically replace insecure cryptographic methods in source code files."""
    conn = sqlite3.connect("crypto_inventory.db")
    cursor = conn.cursor()
    cursor.execute("SELECT file_name, vulnerability FROM Recommendations WHERE recommended != 'No change needed'")

    for file_name, vulnerability in cursor.fetchall():
        source_file = os.path.join("vulnerable_code", file_name)
        backup_folder = "backup_code"
        os.makedirs(backup_folder, exist_ok=True)  # Ensure backup directory exists

        # Generate unique backup file name
        backup_file = os.path.join(backup_folder, file_name)
        if os.path.exists(backup_file):
            base, ext = os.path.splitext(backup_file)
            counter = 1
            while os.path.exists(f"{base}_{counter}{ext}"):
                counter += 1
            backup_file = f"{base}_{counter}{ext}"

        if vulnerability in regex_patterns:
            pattern = regex_patterns[vulnerability]
            replacement = replacement_map[vulnerability]
            try:
                with open(source_file, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read()
                new_content = pattern.sub(replacement, content)
                if content != new_content:
                    os.rename(source_file, backup_file)  # Move original file to backup folder
                    with open(source_file, "w", encoding="utf-8") as f:
                        f.write(new_content)
                    print(f"Updated {source_file} (Backup saved as {backup_file})")
            except Exception as e:
                print(f"Error updating {source_file}: {e}")
    conn.close()


def export_to_csv():
    """Export recommendations to a CSV file."""
    conn = sqlite3.connect("crypto_inventory.db")
    cursor = conn.cursor()
    with open("crypto_recommendations.csv", "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["File Name", "Language", "Vulnerability", "Recommended Upgrade"])
        cursor.execute("SELECT file_name, language, vulnerability, recommended FROM Recommendations")
        writer.writerows(cursor.fetchall())
    conn.close()
    print("Exported recommendations to crypto_recommendations.csv")


def show_gui():
    """Display the Crypto Agility Simulator GUI."""
    conn = sqlite3.connect("crypto_inventory.db")
    cursor = conn.cursor()

    root = Tk()
    root.title("Crypto Agility Simulator")

    Label(root, text="Suggested Crypto Upgrades:").pack()
    sheet = Sheet(root, headers=["File Name", "Language", "Vulnerability", "Recommended Upgrade"],
                  auto_resize_columns=True)
    sheet.pack(expand=True, fill="both")

    cursor.execute("SELECT file_name, language, vulnerability, recommended FROM Recommendations")
    for row in cursor.fetchall():
        sheet.insert_row(row)

    def refresh():
        #cursor.execute("DELETE FROM Recommendations")
        analyze_findings()
        sheet.reset(table=True, header=False)
        cursor.execute("SELECT file_name, language, vulnerability, recommended FROM Recommendations")
        for sheet_row in cursor.fetchall():
            sheet.insert_row(sheet_row)

    Button(root, text="Rescan & Update", command=refresh).pack()
    Button(root, text="Fix Vulnerabilities", command=update_code).pack()
    Button(root, text="Export to CSV", command=export_to_csv).pack()
    Button(root, text="Exit", command=root.quit).pack()
    root.protocol("WM_DELETE_WINDOW", root.quit)
    root.mainloop()
    conn.close()


def main():
    setup_database()
    analyze_findings()
    show_gui()


if __name__ == "__main__":
    main()
