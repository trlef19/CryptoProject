import os
import sqlite3
import csv
from tkinter import Tk, Button, Label
from tksheet import Sheet

# Suggested secure replacements (No PQC, only classical secure alternatives)
replacement_map = {
    "DES (56-bit)": "AES-256",
    "3DES (168-bit)": "AES-256",
    "Blowfish (64-bit block)": "AES-256",
    "AES-ECB": "AES-GCM",
    "AES-CBC (128-bit)": "AES-GCM (256-bit)",
    "RSA-512": "RSA-4096",
    "RSA-1024": "RSA-4096",
    "MD5": "SHA-256",
    "SHA-1": "SHA-512"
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
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS Simulation_Stats (
        id INTEGER PRIMARY KEY,
        total_files INTEGER,
        vulnerable_files INTEGER,
        safe_replacements INTEGER,
        timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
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


def update_stats():
    """Update simulation statistics."""
    conn = sqlite3.connect("crypto_inventory.db")
    cursor = conn.cursor()
    cursor.execute("""
        SELECT COUNT(DISTINCT file_name), 
               COUNT(CASE WHEN recommended != 'No change needed' THEN 1 END) 
        FROM Recommendations
    """)
    total_files, fixed_files = cursor.fetchone()

    cursor.execute("""
        INSERT INTO Simulation_Stats (total_files, vulnerable_files, safe_replacements) 
        VALUES (?, ?, ?)
    """, (total_files, fixed_files, fixed_files))
    conn.commit()
    conn.close()


def export_to_csv():
    """Export simulation results to CSV."""
    conn = sqlite3.connect("crypto_inventory.db")
    cursor = conn.cursor()
    with open("crypto_simulation_results.csv", "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["File Name", "Language", "Vulnerability", "Recommended Upgrade"])
        cursor.execute("SELECT file_name, language, vulnerability, recommended FROM Recommendations")
        writer.writerows(cursor.fetchall())
    conn.close()
    print("Results exported to crypto_simulation_results.csv")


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
        cursor.execute("DELETE FROM Recommendations")
        analyze_findings()
        update_stats()
        sheet.delete_rows(0, sheet.get_total_rows())
        cursor.execute("SELECT file_name, language, vulnerability, recommended FROM Recommendations")
        for row in cursor.fetchall():
            sheet.insert_row(row)

    Button(root, text="Rescan & Update", command=refresh).pack()
    Button(root, text="Export CSV", command=export_to_csv).pack()
    Button(root, text="Exit", command=root.quit).pack()
    root.protocol("WM_DELETE_WINDOW", root.quit)
    root.mainloop()
    conn.close()


def main():
    setup_database()
    analyze_findings()
    update_stats()
    show_gui()


if __name__ == "__main__":
    main()
