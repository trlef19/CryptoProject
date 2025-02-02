import csv
from tkinter import Tk, Button, Label, Frame
from tksheet import Sheet
import os.path
import os
import subprocess
import shutil
import sqlite3
import re
from tkinter import messagebox

root = Tk()
root.title("Crypto Agility Simulator")
root.geometry("1000x650")
stats_frame = Frame(root)


# Suggested secure replacements (No PQC, only classical secure alternatives)
replacement_map = {
    "DES (56-bit)": "AES-256",
    "3DES (168-bit)": "AES-256",
    "Blowfish (64-bit block)": "AES-256",
    "AES-ECB": "AES-GCM",
    "RSA-512": "RSA-3072",
    "RSA-1024": "RSA-4096",
    "MD5": "SHA-256",
    "SHA-1": "SHA-512"
}

replacement_function_map = {
    "DES (56-bit)": "AES.new(the_key, AES.MODE_CBC, iv)",
    "3DES (168-bit)": "AES.new(the_key, AES.MODE_EAX)",
    "Blowfish (64-bit block)": "AES.new(decryption_key, AES.MODE_CBC, iv)",
    "AES-ECB": "AES.new(the_key, AES.MODE_GCM)",
    "RSA-512": "generate_rsa_keys(2048)",
    "RSA-1024": "generate_rsa_keys(3072)",
    "MD5": "hashlib.sha256",
    "SHA-1": "hashlib.sha512"
}

regex_patterns = {
    "DES (56-bit)": re.compile(r"DES\.new\(\s*([\w\[\]\"']+)\s*,\s*DES\.MODE_CBC\s*\)"),
    "3DES (168-bit)": re.compile(r'\b(DESede|DES3)\b'),
    "Blowfish (64-bit block)": re.compile(r"Blowfish\.new\(\s*([\w\[\]\"']+)\s*,\s*Blowfish\.MODE_CBC\s*\)"),
    "AES-ECB": re.compile(r'AES\.new\([^)]*\s*,\s*AES\.MODE_ECB\)'),
    "RSA-512": re.compile(r'generate_rsa_keys\(512\)'),
    "RSA-1024": re.compile(r'generate_rsa_keys\(1024\)'),
    "MD5": re.compile(r'hashlib\s*.md5'),
    "SHA-1": re.compile(r'hashlib\s*.sha1'),
}

def move_files_to_new_folder():
    """Backup all files in the vulnerable_code folder to a new folder."""
    source_folder = "vulnerable_code"
    code_for_review_folder = "code_for_review"
    os.makedirs(code_for_review_folder, exist_ok=True)

    # Function to copy files and directories recursively
    def copy_tree(src, dst):
        if os.path.isdir(src):
            # Create directory in the destination if it doesn't exist
            if not os.path.exists(dst):
                os.makedirs(dst)
            # Recursively copy contents of the directory
            for item in os.listdir(src):
                s = os.path.join(src, item)
                d = os.path.join(dst, item)
                copy_tree(s, d)  # Recursive call for subdirectories
        else:
            try:
                shutil.copy2(src, dst)  # Copy the file
            except PermissionError:
                print(f"Permission denied for {src}. Skipping this file.")
            except Exception as e:
                print(f"Error copying {src}: {e}")

    # Start copying the contents of the source folder to the destination folder
    copy_tree(source_folder, code_for_review_folder)
    print("All files backed up.")


def setup_database():
    """Create a table with an extra severity column if it does not exist."""
    conn = sqlite3.connect("crypto_inventory.db")
    cursor = conn.cursor()

    # Check if the 'severity' column exists
    cursor.execute("PRAGMA table_info(Recommendations)")
    columns = [column[1] for column in cursor.fetchall()]
    if "severity" not in columns:
        # Drop existing table if it doesn't have the severity column.
        cursor.execute("DROP TABLE IF EXISTS Recommendations")

        # Recreate the Recommendations table with the severity column
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS Recommendations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                file_name TEXT,
                language TEXT,
                vulnerability TEXT,
                severity TEXT,
                recommended TEXT
            )
        """)

    conn.commit()
    conn.close()


def analyze_findings():
    """Analyze from Findings table and suggest replacements, including severity."""
    conn = sqlite3.connect("crypto_inventory.db")
    cursor = conn.cursor()

    # Clear previous results in the Recommendations table.
    cursor.execute("DELETE FROM Recommendations")

    # Get the file_name, language, vulnerability and severity from Findings.
    cursor.execute("SELECT file_name, language, vulnerability, severity FROM Findings")
    for file_name, language, vulnerability, severity in cursor.fetchall():
        # Get the replacement from the map
        recommended = replacement_map.get(vulnerability, "No change needed")
        # Insert the recommendation with the severity ranking
        cursor.execute("""
            INSERT INTO Recommendations (file_name, language, vulnerability, severity, recommended)
            VALUES (?, ?, ?, ?, ?)
        """, (file_name, language, vulnerability, severity, recommended))

    conn.commit()
    conn.close()


"""Automatically replace insecure cryptographic methods in source code files."""
def update_code():
    #delete all files in manual_changes folder
    manual_changes_folder = "manual_changes"
    if os.path.exists(manual_changes_folder):
        for file_name in os.listdir(manual_changes_folder):
            os.remove(os.path.join(manual_changes_folder, file_name))

    move_files_to_new_folder()
    conn = sqlite3.connect("crypto_inventory.db")
    cursor = conn.cursor()
    cursor.execute("SELECT file_name, vulnerability FROM Recommendations WHERE recommended != 'No change needed'")
    os.makedirs(manual_changes_folder, exist_ok=True)
    for file_name, vulnerability in cursor.fetchall():
        source_file = os.path.join("code_for_review", file_name)
        if not os.path.exists(source_file):
            print(f"File {source_file} not found. Continuing to next file...\n")
            continue

        if vulnerability in regex_patterns:
            pattern = regex_patterns[vulnerability]
            replacement = replacement_function_map.get(vulnerability)
            if replacement is None:
                print(f"Replacement regex not found for {vulnerability}. Skipping...")
            else:
                print("The replacement is", replacement)
            try:
                with open(source_file, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read()
                new_content = pattern.sub(replacement, content)
                if content != new_content:
                    with open(source_file, "w", encoding="utf-8") as f:
                        f.write(new_content)
                    print(f"Updated {source_file}")
            except Exception as e:
                print(f"Error updating {source_file}: {e}")

        try:
            result = subprocess.run(["python", source_file], capture_output=True, text=False, timeout=10)
            if result.returncode != 0:
                print(f"Error detected in {source_file}, copying to manual_changes.")
                shutil.copy(source_file, os.path.join(manual_changes_folder, file_name))
        except Exception as e:
            print(f"Error running {source_file}: {e}")
            shutil.copy(source_file, os.path.join(manual_changes_folder, file_name))
    print("\nThe file update procedure has been completed.")

    # Calculate the amount files in the relevant folders
    num_files = len(os.listdir("code_for_review"))
    num_manual_review = len(os.listdir(manual_changes_folder))
    num_updated = len(os.listdir("code_for_review")) - len(os.listdir(manual_changes_folder))

    # Display the amount files, manual review files, and updated files in the GUI.
    stats_frame.pack(pady=10)

    Label(stats_frame, text=f"Number of files: {num_files}").pack()
    Label(stats_frame, text=f"Number of files that need manual review: {num_manual_review}").pack()
    Label(stats_frame, text=f"Number of files that have been updated: {num_updated}").pack()

    print("\nNumber of files:", len(os.listdir("code_for_review")))
    print("Number of files that need manual review:", len(os.listdir(manual_changes_folder)))
    print("Number of files that have been updated:", len(os.listdir("code_for_review")) - len(os.listdir(manual_changes_folder)))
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

    # Fetch all the results sorted by severity
    cursor.execute("""
        SELECT file_name, language, vulnerability, severity, recommended 
        FROM Recommendations
        ORDER BY 
            CASE 
                WHEN severity = 'High' THEN 1
                WHEN severity = 'Medium' THEN 2
                WHEN severity = 'Low' THEN 3
                WHEN severity = 'Safe' THEN 4
                WHEN severity = 'Safe*' THEN 5
                ELSE 6
            END
    """)



    Label(root, text="Suggested Crypto Upgrades:").pack()

    # Create the sheet to display the data
    sheet = Sheet(root, headers=["File Name", "Language", "Vulnerability", "Severity", "Recommended Upgrade"],
                  auto_resize_columns=True)
    sheet.pack(expand=True, fill="both")

    # Insert the rows into the sheet, sorted by severity
    for row in cursor.fetchall():
        sheet.insert_row(row)

    # Calculate the amount files in the relevant folders
    num_files = len(os.listdir("code_for_review"))
    num_manual_review = 0
    num_updated = 0

    # Display the amount files, manual review files, and updated files in the GUI.
    statistics_frame = Frame(root)
    statistics_frame.pack(pady=10)

    Label(statistics_frame, text=f"Number of files: {num_files}").pack()
    Label(statistics_frame, text=f"Number of files that need manual review: {num_manual_review}").pack()
    Label(statistics_frame, text=f"Number of files that have been updated: {num_updated}").pack()

    def refresh():
        # Delete all files/directories in manual_changes folder.
        manual_changes_folder = "manual_changes"
        if os.path.exists(manual_changes_folder):
            for item in os.listdir(manual_changes_folder):
                item_path = os.path.join(manual_changes_folder, item)
                if os.path.isfile(item_path):
                    os.remove(item_path)
                elif os.path.isdir(item_path):
                    shutil.rmtree(item_path)

        # Delete all files in code_for_review folder.
        for item in os.listdir("code_for_review"):
            item_path = os.path.join("code_for_review", item)
            if os.path.isfile(item_path):
                os.remove(item_path)
            elif os.path.isdir(item_path):
                shutil.rmtree(item_path)

        analyze_findings()
        sheet.reset(table=True, header=False)
        cursor.execute("""
            SELECT file_name, language, vulnerability, severity, recommended 
            FROM Recommendations
            ORDER BY 
                CASE 
                    WHEN severity = 'High' THEN 1
                    WHEN severity = 'Medium' THEN 2
                    WHEN severity = 'Low' THEN 3
                    WHEN severity = 'Safe' THEN 4
                    WHEN severity = 'Safe*' THEN 5
                    ELSE 6
                END
        """)

        # Insert the updated rows into the sheet, sorted by severity.
        for current_row in cursor.fetchall():
            sheet.insert_row(current_row)

        # Update the file statistics.
        files_number = len(os.listdir("vulnerable_code"))
        manual_review_files = len(os.listdir("manual_changes"))
        updated_files = 0

        # Update the labels showing file statistics.
        for widget in statistics_frame.winfo_children():
            widget.destroy()

        Label(statistics_frame, text=f"Number of files: {files_number}").pack()
        Label(statistics_frame, text=f"Number of files that need manual review: {manual_review_files}").pack()
        Label(statistics_frame, text=f"Number of files that have been updated: {updated_files}").pack()
        print("Rescan and update completed.")

    def open_file():
        file_path = "Guide.txt"

        if os.path.exists(file_path):
            os.startfile(file_path)  # Open the file
        else:
            messagebox.showerror("Error", f"File not found:\n{file_path}")  # Show error message

    # Create a frame to hold the buttons in a single row.
    button_frame = Frame(root)
    button_frame.pack(pady=5)
    Button(button_frame, text="Rescan & Update", command=refresh).pack(side="left", padx=5)
    Button(button_frame, text="Fix Vulnerabilities", command=update_code).pack(side="left", padx=5)
    Button(button_frame, text="Export to CSV", command=export_to_csv).pack(side="left", padx=5)
    Button(button_frame, text="Help", command=open_file).pack(side="left", padx=5)
    Button(button_frame, text="Exit", command=root.quit).pack(side="left", padx=5)

    root.protocol("WM_DELETE_WINDOW", root.quit)
    root.mainloop()
    conn.close()



def main():
    setup_database()
    move_files_to_new_folder()
    analyze_findings()
    show_gui()


if __name__ == "__main__":
    main()
