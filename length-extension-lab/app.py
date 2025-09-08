from fastapi import FastAPI, HTTPException, Request, Query
from hmac import compare_digest
from urllib.parse import urlencode
from security import sha256_mac

app = FastAPI(title="Length-Extension Lab (POST, INTENTIONALLY VULNERABLE)")

# ---------- helpers ----------

def canonical_example_body() -> bytes:
    """
    Only used by /gift to produce a stable, human-readable example body.
    """
    msg = {"to": "bob", "amount": "10"}
    # canonical ASCII form-exact body
    return urlencode(sorted(msg.items()), doseq=True, safe=":,._-").encode("ascii")

# ---------- endpoints ----------

@app.get("/")
def root():
    return {
        "ok": True,
        "howto": {
            "gift": "GET /gift",
            "verify": "POST /verify?sig=... (raw body is signed)",
            "transfer": "POST /transfer?sig=... (raw body is signed)",
        },
    }

@app.get("/gift")
def gift():
    """
    Emits a *legitimate* (body, sig) pair for the attacker to observe.
    """
    body = canonical_example_body()          # e.g., b'amount=10&to=bob'
    sig = sha256_mac(body)                   # VULNERABLE: sha256(secret||body)
    return {
        "message": {"to": "bob", "amount": "10"},
        "body_ascii": body.decode("ascii"),
        "sig": sig,
    }

@app.post("/verify")
async def verify(request: Request, sig: str = Query(...)):
    """
    Verifies the POST body using the naïve MAC.
    CRITICALLY: we sign the *exact raw bytes* of the body, making this exploitable.
    """
    body: bytes = await request.body()       # raw bytes as sent (no parsing/decoding)
    print("body =", body)
    expected = sha256_mac(body)
    if not compare_digest(expected, sig):
        # show what we hashed without losing non-UTF-8 (debug display only)
        hashed_preview = body.decode(errors="backslashreplace")
        raise HTTPException(401, detail=f"invalid signature; hashed={hashed_preview!r}")
    return {"status": "ok", "hashed": body.decode(errors="backslashreplace")}

@app.post("/transfer")
async def transfer(request: Request, sig: str = Query(...)):
    """
    If signature passes, 'executes' the transfer described by the body.
    The app does NOT parse the body for signing; it signs raw bytes.
    """
    body: bytes = await request.body()
    expected = sha256_mac(body)
    if not compare_digest(expected, sig):
        raise HTTPException(401, detail="invalid signature for transfer")
    # Business logic (for demo): parse as x-www-form-urlencoded *after* signature passes.
    # NOTE: Parsing here doesn't affect signing; signing already used raw bytes.
    try:
        text = body.decode("ascii")
        kv = dict(pair.split("=", 1) for pair in text.split("&"))
    except Exception:
        kv = {}
    return {"status": "executed", "to": kv.get("to"), "amount": kv.get("amount")}

