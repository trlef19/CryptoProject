import os
import re

# Ευπαθείς αλγόριθμοι και μοτίβα
VULNERABILITIES = {
    "RC4": r"ARC4\.new\(",
    "Blowfish (key < 128 bits)": r"Blowfish\.new\([^,]+,\s*Blowfish\.MODE_[A-Z]+(?:,|\))",
    "DH 1024-bit modulus": r"dh\.generate_parameters\(generator=\d+,\s*key_size=1024\)",
    "SHA-224": r"sha224\(",
    "CBC mode with static IV": r"AES\.new\([^,]+,\s*AES\.MODE_CBC,\s*b?[\"'][^\"']{16}[\"']\)",
}


def scan_file(file_path):
    """Σαρώνει ένα αρχείο για κρυπτογραφικές αδυναμίες."""
    vulnerabilities_found = []

    try:
        with open(file_path, "r", encoding="utf-8") as file:
            content = file.read()

            for issue, pattern in VULNERABILITIES.items():
                if re.search(pattern, content):
                    vulnerabilities_found.append(issue)

    except Exception as e:
        print(f"[!] Δεν ήταν δυνατή η ανάγνωση του αρχείου {file_path}: {e}")

    return vulnerabilities_found


def scan_directory(directory):
    """Σαρώνει αναδρομικά έναν φάκελο και όλους τους υποφακέλους του."""
    report = {}

    for root, _, files in os.walk(directory):
        for file in files:
            if file.endswith(".py"):  # Ελέγχουμε μόνο Python αρχεία
                file_path = os.path.join(root, file)
                vulnerabilities = scan_file(file_path)

                if vulnerabilities:
                    report[file_path] = vulnerabilities

    return report


def main():
    #directory = input("Δώσε τη διαδρομή του φακέλου που θέλεις να σαρώσεις: ")
    directory = "bonus_vulnerable_code"
    report = scan_directory(directory)

    if report:
        print("\n=== Αναφορά Αδυναμιών ===")
        for file, vulnerabilities in report.items():
            print(f"\nΑρχείο: {file}")
            for v in vulnerabilities:
                print(f"  - {v}")
    else:
        print("\nΔεν βρέθηκαν αδυναμίες!")


if __name__ == "__main__":
    main()
