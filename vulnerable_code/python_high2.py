# vulnerable_md5.py
import hashlib

password = "my_password"
hashed_password = hashlib.md5(password.encode()).hexdigest()
print(f"MD5 Hash: {hashed_password}")