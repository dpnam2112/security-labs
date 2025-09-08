import hashlib
from settings import SECRET

def sha256_mac(msg_bytes: bytes) -> str:
    # VULNERABLE construction: sha256(secret || message)
    return hashlib.sha256(SECRET + msg_bytes).hexdigest()

