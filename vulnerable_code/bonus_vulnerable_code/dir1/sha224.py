# --- 4. SHA-224 (Δεν θεωρείται ασφαλές πλέον) ---
from hashlib import sha224

hashed_value = sha224(b'Insecure Hash').hexdigest()