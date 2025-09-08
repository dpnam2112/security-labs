from pathlib import Path
from settings import SECRET
from security import sha256_mac
import urllib.parse

def forge_as_attacker(msg: bytes, X: bytes, secret_len: int):
    """
    Find a valid (message', sig') given a pair of (message, sig).
    Assume that the system uses naive SHA256 MAC.
    """
    # padding is the most critical step
    padding = find_padding(msg, secret_len)
    new_msg = msg + padding + X

    return {
        "padding": padding,
        "forged": new_msg,
        "sig": sha256_mac(new_msg)
    }

def find_padding(msg: bytes, secret_len: int):
    # length of the concatenation between secret and the original message
    concat_len = _guess_concat_length(msg, secret_len)
    padding = b"\x80"
    padding = padding + ((56 - (concat_len + 1) % 64) % 64) * b"\x00"
    padding = padding + (concat_len * 8).to_bytes(8, byteorder="big")
    return padding


def _guess_concat_length(msg: bytes, secret_len: int):
    """
    Try guessing the concatenation's length.
    """
    return len(msg) + secret_len

def main():
    # must match exactly what /gift produces
    q = {"amount": "10", "to": "bob"}
    original_msg = urllib.parse.urlencode(
        sorted(q.items()), doseq=True, safe=":,._-"
    ).encode()

    added_bytes = b"&amount=1000000"
    guessed_secret_len = len(SECRET)  # assume correct
    result = forge_as_attacker(original_msg, added_bytes, guessed_secret_len)

    # write the raw forged bytes to payload.bin
    Path("payload.bin").write_bytes(result["forged"])

    print("Wrote payload.bin with", len(result["forged"]), "bytes")
    print("Preview repr:", repr(result["forged"][:80]))
    print("Forged sig:", result["sig"])

if __name__ == "__main__":
    main()
