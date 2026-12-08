"""integrity.py - SHA-256 hashing to prove the evidence file was not changed.

WHY THIS MATTERS (forensics)
    A SHA-256 hash is a 64-character "fingerprint" of a file's exact bytes.
    Change ONE character anywhere in the file and the fingerprint becomes
    completely different. So:

        hash BEFORE analysis == hash AFTER analysis
            -> the evidence was not modified while we worked on it.

    LogTrail only ever opens evidence in read-only mode, and this module lets
    us PROVE that, not just claim it.
"""

import hashlib

# Read the file in pieces of 8 KB so even a huge log never has to fit in memory.
CHUNK_SIZE = 8192


def calculate_sha256(file_path):
    """Return the SHA-256 fingerprint of a file as a 64-character hex string.

    Raises FileNotFoundError if the file does not exist.
    """
    sha256 = hashlib.sha256()          # an empty "hash calculator"

    # "rb" = read BINARY. We hash the raw bytes exactly as stored on disk,
    # with no text decoding that could hide differences.
    with open(file_path, "rb") as evidence_file:
        while True:
            chunk = evidence_file.read(CHUNK_SIZE)   # next piece of the file
            if not chunk:                            # empty piece = end of file
                break
            sha256.update(chunk)                     # feed the piece to the calculator

    return sha256.hexdigest()


def check_integrity(file_path, original_hash):
    """Re-hash the file and compare with the hash taken BEFORE analysis.

    Returns a TUPLE: (is_unchanged, current_hash)
      is_unchanged : True only if the hashes are identical
      current_hash : the new hash, or None if the file could not be read
                     (a missing or unreadable file is treated as NOT verified)
    """
    try:
        current_hash = calculate_sha256(file_path)
    except OSError:                     # missing file, no permission, etc.
        return False, None
    return current_hash == original_hash, current_hash


def integrity_statement(hash_before, hash_after):
    """Return one clear sentence describing the integrity result.

    Used by the menu and the forensic report so the wording is consistent.
    """
    if hash_after is None:
        return ("EVIDENCE NOT VERIFIED: the evidence file could not be read "
                "after analysis, so its integrity cannot be confirmed.")
    elif hash_before == hash_after:
        return ("EVIDENCE UNCHANGED: the SHA-256 hash is identical before and "
                "after analysis.")
    else:
        return ("EVIDENCE CHANGED: the SHA-256 hash differs before and after "
                "analysis. The results must not be relied upon.")


# ---------------------------------------------------------------------------
# Quick manual demo of the full forensic workflow:
#   python integrity.py data\auth_mixed.log ssh
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import sys
    from detector import detect_bruteforce
    from log_parser import parse_log_file

    path = "data/auth_mixed.log"
    chosen_format = "ssh"
    if len(sys.argv) > 1:
        path = sys.argv[1]
    if len(sys.argv) > 2:
        chosen_format = sys.argv[2]

    hash_before = calculate_sha256(path)                   # 1. fingerprint BEFORE
    print(f"Evidence file : {path}")
    print(f"SHA-256 BEFORE: {hash_before}")

    parsed_events, rejected_lines = parse_log_file(path, chosen_format)   # 2. read + parse
    flagged_ips = detect_bruteforce(parsed_events)                        # 3. analyse
    print(f"Analysed {len(parsed_events)} events, "
          f"{len(rejected_lines)} rejected lines, {len(flagged_ips)} flagged IPs")

    unchanged, hash_after = check_integrity(path, hash_before)            # 4. fingerprint AFTER
    print(f"SHA-256 AFTER : {hash_after}")
    print(integrity_statement(hash_before, hash_after))
