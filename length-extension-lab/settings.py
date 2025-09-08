import os
from dotenv import load_dotenv

load_dotenv()

# IMPORTANT: in real systems this would be a proper key.
# Here, keep it unknown to the attacker and do NOT reveal it via any endpoint.
SECRET = os.environ.get("LAB_SECRET")
assert SECRET is not None, "LAB_SECRET is not set."
SECRET = SECRET.encode()
