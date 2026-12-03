"""
===============================================================================
Digital Forensics & Incident Triage Tool v3.0
Module: File Integrity, Timestomping & Masquerade Detection
File:   file_metadata.py

Description:
    Scans common user folders (Downloads, Desktop, Documents) and collects
    per-file metadata including timestamps, hashes, and behavioural flags for:
      - Double-extension masquerade attacks
      - Timestamp manipulation (timestomping)
      - Recently modified executables/scripts
      - Known dangerous file extensions

Dependencies: Python 3.6+ standard library ONLY
              (datetime, hashlib, json, os, stat, platform, subprocess)

Usage:
    from file_metadata import collect_artifacts
    result = collect_artifacts()   # returns dict
    # -- or run standalone --
    python file_metadata.py

Author:  Digital Forensics & Incident Triage Tool v3.0
License: For authorised forensic / incident-response use only.
         Read-only: this module NEVER modifies any file on disk.
===============================================================================
"""

import datetime
import hashlib
import json
import os
import stat
import platform
import subprocess


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# Folders to scan inside the user home directory
TARGET_FOLDER_NAMES: list = ["Downloads", "Desktop", "Documents"]

# Maximum files to process per folder (prevents runaway scans on large dirs)
MAX_FILES_PER_FOLDER: int = 40

# SHA-256 is computed only for files at or below this size (10 MB)
MAX_HASH_SIZE_BYTES: int = 10 * 1024 * 1024  # 10 MB

# Read chunk size used while hashing (64 KB)
HASH_CHUNK_SIZE: int = 65536

# Extensions considered "known dangerous" for the INFO-level flag
DANGEROUS_EXTENSIONS: set = {".exe", ".ps1", ".bat", ".vbs", ".cmd",
                               ".scr", ".hta", ".jar"}

# Extensions that represent Windows PE binaries (for magic-byte validation)
PE_EXTENSIONS: set = {".exe", ".dll", ".sys", ".scr", ".ocx", ".cpl",
                      ".drv", ".efi", ".pyd", ".mui", ".tsp", ".acm", ".ax"}

# Extensions that undergo Windows Authenticode signature verification
AUTHENTICODE_EXTENSIONS: set = {".exe", ".dll", ".sys", ".scr", ".msi",
                                ".ps1", ".vbs", ".bat", ".cmd", ".hta"}

# Known harmless decoy extensions used in double-extension masquerade detection
DECOY_EXTENSIONS: set = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".txt", ".rtf", ".csv", ".odt", ".ods", ".odp",
    ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".svg", ".webp",
    ".zip", ".rar", ".7z", ".tar", ".gz",
    ".mp3", ".mp4", ".wav", ".avi", ".mov", ".mkv",
}

# Extensions that trigger SUSPICIOUS "recent executable" detection
RECENT_EXEC_EXTENSIONS: set = {".exe", ".ps1", ".bat", ".vbs", ".cmd",
                                 ".scr", ".jar", ".hta"}

# Normalized path fragments indicating high-risk staging / persistence locations
SUSPICIOUS_LOCATION_FRAGMENTS: tuple = (
    "/temp/",
    "/tmp/",
    "/var/tmp/",
    "/appdata/local/temp/",
    "/users/public/",
    "/startup/",
    "/.config/autostart/",
    "/dev/shm/",
)

# Windows OS / system binary names that should not reside unsigned in user dirs
SYSTEM_MASQUERADE_NAMES: set = {
    "svchost.exe", "csrss.exe", "lsass.exe", "smss.exe", "wininit.exe",
    "winlogon.exe", "services.exe", "spoolsv.exe", "explorer.exe", "cmd.exe",
    "powershell.exe", "conhost.exe", "dllhost.exe", "rundll32.exe",
    "regsvr32.exe", "mshta.exe", "wscript.exe", "cscript.exe",
    "taskhostw.exe", "taskhost.exe", "dwm.exe", "alg.exe",
    "certutil.exe", "bitsadmin.exe",
}

# Well-known vendor/browser binaries commonly impersonated by malware
KNOWN_SIGNED_APP_NAMES: set = {
    "tor.exe", "firefox.exe", "chrome.exe", "msedge.exe", "brave.exe",
    "opera.exe", "putty.exe", "winscp.exe", "notepad++.exe", "7z.exe",
    "python.exe", "code.exe", "git.exe",
}

# Common typo-squatting binary names
TYPOSQUAT_NAMES: set = {
    "scvhost.exe", "svchosts.exe", "csrss32.exe", "lssas.exe", "lsass32.exe",
    "iexplore32.exe", "rundl132.exe", "taskhost32.exe", "powershel.exe",
    "explorer32.exe", "torr.exe", "t0r.exe",
}

# Seconds in 24 hours (used by recent-exec check)
SECONDS_24H: int = 3600 * 24

# Timestomping tolerance: flag only if mtime < ctime by more than this many s
TIMESTOMP_TOLERANCE_SECS: int = 60

# Subprocess timeout for PowerShell Authenticode checks (seconds)
AUTHENTICODE_TIMEOUT_SECS: int = 8

# Severity ranking for file-level verdict calculation
_SEVERITY_RANK: dict = {"NONE": 0, "INFO": 1, "SUSPICIOUS": 2, "HIGH_RISK": 3}


# ---------------------------------------------------------------------------
# Helper: human-readable file size
# ---------------------------------------------------------------------------

def format_size(size_bytes: int) -> str:
    """Convert a byte count to a human-readable string.

    Examples:
        1_234_567_890  -> "1.15 GB"
        1_234_567      -> "1.18 MB"
        12_345         -> "12.06 KB"
        512            -> "512 B"
    """
    if size_bytes >= 1024 ** 3:
        return f"{size_bytes / 1024 ** 3:.2f} GB"
    if size_bytes >= 1024 ** 2:
        return f"{size_bytes / 1024 ** 2:.2f} MB"
    if size_bytes >= 1024:
        return f"{size_bytes / 1024:.2f} KB"
    return f"{size_bytes} B"


# ---------------------------------------------------------------------------
# Helper: epoch timestamp -> formatted string
# ---------------------------------------------------------------------------

def format_time(epoch) -> str:
    """Convert a POSIX epoch float to a readable datetime string.

    Returns "N/A" if epoch is None or conversion fails.
    """
    if epoch is None:
        return "N/A"
    try:
        return datetime.datetime.fromtimestamp(epoch).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return "N/A"


# ---------------------------------------------------------------------------
# Helper: current datetime string (used for indicator timestamps)
# ---------------------------------------------------------------------------

def _now_str() -> str:
    """Return the current local datetime as a formatted string."""
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


# ---------------------------------------------------------------------------
# Helper: resolve user home directory (cross-platform)
# ---------------------------------------------------------------------------

def _resolve_home() -> str:
    """Return the user's home directory path.

    On Windows  : uses %USERPROFILE% env-var, falling back to expanduser("~").
    On Linux/Mac: uses os.path.expanduser("~").
    """
    if platform.system() == "Windows":
        return os.environ.get("USERPROFILE", os.path.expanduser("~"))
    return os.path.expanduser("~")


# ---------------------------------------------------------------------------
# Helper: compute SHA-256 digest for a file
# ---------------------------------------------------------------------------

def _sha256(full_path: str) -> str:
    """Compute the SHA-256 hex digest of a file using 64 KB read chunks.

    Returns:
        Hex digest string on success.
        "Skipped (>10MB)"       if the file exceeds MAX_HASH_SIZE_BYTES.
        "Error: <reason>"       if any exception is raised during hashing.

    This function is strictly read-only: it opens the file in binary mode
    and never writes to it.
    """
    try:
        file_size = os.path.getsize(full_path)
    except OSError as exc:
        return f"Error: {exc}"

    if file_size > MAX_HASH_SIZE_BYTES:
        return "Skipped (>10MB)"

    hasher = hashlib.sha256()
    try:
        with open(full_path, "rb") as fh:
            while True:
                chunk = fh.read(HASH_CHUNK_SIZE)
                if not chunk:
                    break
                hasher.update(chunk)
        return hasher.hexdigest()
    except Exception as exc:
        return f"Error: {exc}"


# ---------------------------------------------------------------------------
# Helper: check for double-extension masquerade
# ---------------------------------------------------------------------------

def _has_double_extension(file_name: str) -> bool:
    """Return True when *file_name* appears to use a double-extension trick.

    Hidden/lock files starting with '.' (such as '.~lock...') are ignored.
    A double-extension masquerade is flagged only when the final extension is
    in DANGEROUS_EXTENSIONS (or '.sh') AND the immediately preceding extension
    is a known harmless decoy extension (in DECOY_EXTENSIONS), so normal dots
    in versions (v1.3), timestamps (10.04.40), or abbreviations (B.Sc.) are
    not flagged.

        report.pdf.exe  ->  last = ".exe", inner = ".pdf"  TRUE
        photo.jpg.sh    ->  last = ".sh",  inner = ".jpg"  TRUE
        .~lock.a.pdf#   ->  starts with "."                FALSE
        app_v1.3.exe    ->  last = ".exe", inner = ".3"    FALSE
        log_10.04.40.sh ->  last = ".sh",  inner = ".40"   FALSE
        notes_B.Sc.exe  ->  last = ".exe", inner = ".sc"   FALSE
        invoice.docx    ->  last = ".docx" (not dangerous) FALSE
    """
    if not file_name or file_name.startswith("."):
        return False

    base, last_ext = os.path.splitext(file_name)
    last_ext = last_ext.lower()
    if last_ext not in DANGEROUS_EXTENSIONS and last_ext != ".sh":
        return False

    inner_base, inner_ext = os.path.splitext(base)
    if not inner_base:
        return False
    return inner_ext.lower() in DECOY_EXTENSIONS


# ---------------------------------------------------------------------------
# Helper: suspicious location check (Temp / Public / Startup)
# ---------------------------------------------------------------------------

def _is_suspicious_location(full_path: str) -> bool:
    """Return True if *full_path* resides in a high-risk staging/persistence
    location such as Temp, Users\\Public, or Startup.
    """
    norm_path = full_path.replace("\\", "/").lower()
    return any(frag in norm_path for frag in SUSPICIOUS_LOCATION_FRAGMENTS)


# ---------------------------------------------------------------------------
# Helper: magic-byte header inspection
# ---------------------------------------------------------------------------

def _detect_magic_type(header: bytes, fh=None) -> tuple:
    """Inspect leading bytes (and PE e_lfanew if applicable) of a file.

    Returns:
        (magic_type: str, is_mz: bool, is_pe: bool, is_elf: bool, is_mz_binary: bool)
    """
    if not header:
        return "EMPTY", False, False, False, False

    is_mz = header.startswith(b"MZ")
    is_pe = False
    is_elf = header.startswith(b"\x7fELF")

    if is_mz and len(header) >= 64:
        e_lfanew = int.from_bytes(header[60:64], "little")
        if 0 < e_lfanew <= len(header) - 4:
            if header[e_lfanew:e_lfanew + 4] == b"PE\x00\x00":
                is_pe = True
        elif 0 < e_lfanew < 65536 and fh is not None:
            try:
                fh.seek(e_lfanew)
                if fh.read(4) == b"PE\x00\x00":
                    is_pe = True
            except OSError:
                pass

    is_mz_binary = is_pe or (
        is_mz and (
            header.startswith(b"MZ\x90\x00")
            or b"This program cannot be run in DOS mode" in header
            or b"\x00" in header[:64]
        )
    )

    if is_pe:
        magic_type = "PE/MZ"
    elif is_mz:
        magic_type = "MZ"
    elif is_elf:
        magic_type = "ELF"
    elif header.startswith(b"%PDF-"):
        magic_type = "PDF"
    elif header.startswith(b"PK\x03\x04"):
        magic_type = "ZIP/OOXML"
    elif header.startswith(b"\x89PNG\r\n\x1a\n"):
        magic_type = "PNG"
    elif header.startswith(b"\xff\xd8\xff"):
        magic_type = "JPEG"
    elif header.startswith((b"GIF87a", b"GIF89a")):
        magic_type = "GIF"
    elif header.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        magic_type = "OLE/MSI"
    elif header.startswith(b"#!"):
        magic_type = "SCRIPT"
    else:
        magic_type = "UNKNOWN"

    return magic_type, is_mz, is_pe, is_elf, is_mz_binary


def _inspect_magic_bytes(full_path: str, extension: str) -> dict:
    """Read file header bytes (read-only) and detect magic-byte mismatches.

    Detects:
      - MZ/PE or ELF executable headers disguised under non-executable extensions
      - Windows PE extensions (.exe/.dll/.sys/.scr) whose header is not MZ/PE
    """
    ext = extension.lower()
    try:
        with open(full_path, "rb") as fh:
            header = fh.read(4096)
            magic_type, is_mz, is_pe, is_elf, is_mz_binary = _detect_magic_type(header, fh)
    except OSError as exc:
        return {
            "magic_type": "READ_ERROR",
            "is_mz": False,
            "is_pe": False,
            "is_elf": False,
            "mismatch_reason": "",
            "error": str(exc),
        }

    # For non-text decoy extensions (e.g. .pdf, .jpg, .docx, .zip), any leading
    # "MZ" header is immediately anomalous because those formats have distinct headers.
    non_text_decoy = ext in (DECOY_EXTENSIONS - {".txt", ".csv"})
    disguised_mz = (is_mz_binary or (is_mz and non_text_decoy))

    mismatch_reason = ""
    if disguised_mz and ext not in PE_EXTENSIONS:
        mismatch_reason = (
            f"MZ/PE executable header disguised under "
            f"'{ext or 'no-extension'}' file"
        )
    elif is_elf and ext not in {"", ".so", ".bin", ".elf", ".out"} and (ext in DECOY_EXTENSIONS or ext in PE_EXTENSIONS):
        mismatch_reason = f"ELF executable header disguised under '{ext}' file"
    elif ext in {".exe", ".dll", ".sys", ".scr"} and magic_type != "EMPTY" and not is_mz:
        mismatch_reason = f"Expected MZ/PE header for '{ext}', detected {magic_type}"

    return {
        "magic_type": magic_type,
        "is_mz": is_mz,
        "is_pe": is_pe,
        "is_elf": is_elf,
        "is_mz_binary": disguised_mz,
        "mismatch_reason": mismatch_reason,
    }


# ---------------------------------------------------------------------------
# Helper: Windows Authenticode signature verification
# ---------------------------------------------------------------------------

def _verify_authenticode_signature(full_path: str, is_windows: bool = None) -> dict:
    """Verify a file's Windows Authenticode digital signature via PowerShell.

    Uses ``Get-AuthenticodeSignature`` with an explicit timeout and environment
    variable path passing (avoiding shell injection or quoting issues).

    Returns a dict:
        checked        : bool
        status         : str ("Valid", "NotSigned", "HashMismatch", "NotTrusted",
                              "UnknownError", "NotApplicable", "Timeout", "Unavailable")
        valid          : bool (True ONLY when status == "Valid" and signer is present)
        signer         : str (certificate Subject)
        issuer         : str (certificate Issuer)
        thumbprint     : str
        status_message : str
    """
    if is_windows is None:
        is_windows = (platform.system() == "Windows")

    if not is_windows:
        return {
            "checked": False,
            "status": "NotApplicable",
            "valid": False,
            "signer": "",
            "issuer": "",
            "thumbprint": "",
            "status_message": "Authenticode verification is Windows-only",
        }

    ps_script = (
        "& { "
        "$sig = Get-AuthenticodeSignature -LiteralPath $env:DFIR_TARGET_PATH; "
        "$cert = $sig.SignerCertificate; "
        "[PSCustomObject]@{ "
        "Status = [string]$sig.Status; "
        "StatusMessage = [string]$sig.StatusMessage; "
        "Subject = if ($cert) { [string]$cert.Subject } else { '' }; "
        "Issuer = if ($cert) { [string]$cert.Issuer } else { '' }; "
        "Thumbprint = if ($cert) { [string]$cert.Thumbprint } else { '' } "
        "} | ConvertTo-Json -Compress "
        "}"
    )

    env = os.environ.copy()
    env["DFIR_TARGET_PATH"] = full_path

    try:
        proc = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy", "Bypass",
                "-Command", ps_script,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            encoding="utf-8",
            errors="replace",
            shell=False,
            timeout=AUTHENTICODE_TIMEOUT_SECS,
            env=env,
        )
    except FileNotFoundError:
        return {
            "checked": False,
            "status": "Unavailable",
            "valid": False,
            "signer": "",
            "issuer": "",
            "thumbprint": "",
            "status_message": "powershell.exe not found",
        }
    except subprocess.TimeoutExpired:
        return {
            "checked": False,
            "status": "Timeout",
            "valid": False,
            "signer": "",
            "issuer": "",
            "thumbprint": "",
            "status_message": f"Get-AuthenticodeSignature timed out after {AUTHENTICODE_TIMEOUT_SECS}s",
        }
    except OSError as exc:
        return {
            "checked": False,
            "status": "Unavailable",
            "valid": False,
            "signer": "",
            "issuer": "",
            "thumbprint": "",
            "status_message": f"OS error running PowerShell: {exc}",
        }

    raw_out = (proc.stdout or "").strip()
    if proc.returncode != 0 or not raw_out:
        return {
            "checked": False,
            "status": "UnknownError",
            "valid": False,
            "signer": "",
            "issuer": "",
            "thumbprint": "",
            "status_message": (proc.stderr or "Empty PowerShell output").strip()[:200],
        }

    try:
        parsed = json.loads(raw_out)
    except ValueError as exc:
        return {
            "checked": False,
            "status": "UnknownError",
            "valid": False,
            "signer": "",
            "issuer": "",
            "thumbprint": "",
            "status_message": f"JSON parse error: {exc}",
        }

    if isinstance(parsed, list) and parsed:
        parsed = parsed[0]
    if not isinstance(parsed, dict):
        parsed = {}

    status = str(parsed.get("Status") or "UnknownError").strip()
    signer = str(parsed.get("Subject") or "").strip()
    issuer = str(parsed.get("Issuer") or "").strip()
    thumbprint = str(parsed.get("Thumbprint") or "").strip()
    status_message = str(parsed.get("StatusMessage") or "").strip()
    valid = (status == "Valid" and bool(signer))

    return {
        "checked": True,
        "status": status,
        "valid": valid,
        "signer": signer,
        "issuer": issuer,
        "thumbprint": thumbprint,
        "status_message": status_message,
    }


def _bump_severity(current: str, candidate: str) -> str:
    """Return the higher of two severity levels."""
    if _SEVERITY_RANK.get(candidate, 0) > _SEVERITY_RANK.get(current, 0):
        return candidate
    return current


# ---------------------------------------------------------------------------
# Core: collect per-file metadata and apply flag logic
# ---------------------------------------------------------------------------

def _process_file(entry,
                  now_epoch: float,
                  is_windows: bool,
                  suspicious_indicators: list) -> dict:
    """Build the metadata dict for a single file *entry*.

    Args:
        entry:                 os.DirEntry (or compatible) object for the file.
        now_epoch:             Current time as POSIX epoch (float).
        is_windows:            True when running on Windows.
        suspicious_indicators: Shared list to which HIGH_RISK / SUSPICIOUS
                               indicator dicts are appended in-place.

    Returns:
        A dict matching the per-file schema defined in collect_artifacts().
    """
    full_path: str = entry.path
    file_name: str = entry.name
    _base, raw_ext = os.path.splitext(file_name)
    extension: str = raw_ext.lower()

    # ------------------------------------------------------------------ stat
    try:
        st = entry.stat(follow_symlinks=False)
        size_bytes: int = st.st_size
        ctime: float = st.st_ctime   # Windows: creation time; Linux: inode change time
        mtime: float = st.st_mtime
        atime: float = st.st_atime
    except OSError:
        # If stat fails return a minimal record so the file is still counted
        return {
            "file_name": file_name,
            "full_path": full_path,
            "extension": extension,
            "size_bytes": 0,
            "size_human": "N/A",
            "created": "N/A",
            "modified": "N/A",
            "accessed": "N/A",
            "sha256": "Error: stat failed",
            "magic_type": "N/A",
            "signature": {
                "checked": False,
                "status": "NotApplicable",
                "valid": False,
                "signer": "",
                "issuer": "",
                "thumbprint": "",
                "status_message": "stat failed",
            },
            "highest_severity": "INFO",
            "flags": ["STAT_ERROR: Could not read file metadata"],
        }

    size_human: str = format_size(size_bytes)
    created_str: str = format_time(ctime)
    modified_str: str = format_time(mtime)
    accessed_str: str = format_time(atime)

    # ------------------------------------------------------------------ hash
    sha256_digest: str = _sha256(full_path)

    # ------------------------------------------------- magic bytes & signature
    magic_info: dict = _inspect_magic_bytes(full_path, extension)
    is_exec_candidate: bool = (
        extension in DANGEROUS_EXTENSIONS
        or extension in AUTHENTICODE_EXTENSIONS
        or magic_info.get("is_pe", False)
        or magic_info.get("is_mz_binary", False)
    )

    if is_exec_candidate:
        sig_info: dict = _verify_authenticode_signature(full_path, is_windows=is_windows)
    else:
        sig_info = {
            "checked": False,
            "status": "NotApplicable",
            "valid": False,
            "signer": "",
            "issuer": "",
            "thumbprint": "",
            "status_message": "Non-executable file type",
        }

    sig_valid: bool = bool(sig_info.get("valid", False))
    sig_status: str = sig_info.get("status", "NotApplicable")
    sig_tampered: bool = (sig_status == "HashMismatch")
    sig_explicit_invalid: bool = sig_status in (
        "NotSigned", "HashMismatch", "NotTrusted", "UnknownError"
    )

    # ------------------------------------------------------------------ flags
    flags: list = []
    highest_severity: str = "NONE"
    current_time: str = _now_str()
    lower_name: str = file_name.lower()

    has_double_ext: bool = _has_double_extension(file_name)
    has_timestomp: bool = is_windows and (mtime < ctime - TIMESTOMP_TOLERANCE_SECS)
    has_magic_mismatch: bool = bool(magic_info.get("mismatch_reason"))
    in_suspicious_loc: bool = _is_suspicious_location(full_path)
    is_recent: bool = (0 <= (now_epoch - mtime) <= SECONDS_24H)

    # --- Flag 1: Double-extension masquerade (HIGH_RISK) -------------------
    if has_double_ext:
        flags.append(f"MASQUERADE: Double Extension ({file_name})")
        highest_severity = _bump_severity(highest_severity, "HIGH_RISK")
        suspicious_indicators.append({
            "severity": "HIGH_RISK",
            "indicator": "Double Extension Masquerade Detected",
            "details": (
                f"File: {full_path} | "
                f"Size: {size_human} | "
                f"Modified: {modified_str}"
            ),
            "timestamp": current_time,
        })

    # --- Flag 2: Magic-byte header mismatch (HIGH_RISK) --------------------
    if has_magic_mismatch:
        mismatch_reason = magic_info["mismatch_reason"]
        flags.append(f"MAGIC_MISMATCH: {mismatch_reason}")
        highest_severity = _bump_severity(highest_severity, "HIGH_RISK")
        suspicious_indicators.append({
            "severity": "HIGH_RISK",
            "indicator": "Magic-Byte Header Mismatch Detected",
            "details": (
                f"File: {full_path} | {mismatch_reason} | "
                f"Size: {size_human} | Modified: {modified_str}"
            ),
            "timestamp": current_time,
        })

    # --- Flag 3: Timestomping – Windows only (HIGH_RISK) -------------------
    if has_timestomp:
        flags.append("TIMESTOMPING: Modified before Created")
        highest_severity = _bump_severity(highest_severity, "HIGH_RISK")
        suspicious_indicators.append({
            "severity": "HIGH_RISK",
            "indicator": "Timestamp Manipulation (Timestomping) Detected",
            "details": (
                f"File: {full_path} | "
                f"Size: {size_human} | "
                f"Modified: {modified_str}"
            ),
            "timestamp": current_time,
        })

    # --- Flag 4: Tampered Authenticode signature (HIGH_RISK) ---------------
    if sig_tampered:
        flags.append("SIGNATURE_TAMPERED: Authenticode HashMismatch")
        highest_severity = _bump_severity(highest_severity, "HIGH_RISK")
        suspicious_indicators.append({
            "severity": "HIGH_RISK",
            "indicator": "Tampered Authenticode Signature (HashMismatch)",
            "details": (
                f"File: {full_path} | Status: {sig_status} | "
                f"Size: {size_human} | Modified: {modified_str}"
            ),
            "timestamp": current_time,
        })

    # --- Flag 5: Unsigned / unverified masquerading binary (HIGH_RISK) -----
    # Never allowlist by filename alone: if a binary impersonates a system
    # executable, a typo-squatted process, or a well-known signed tool (e.g.
    # tor.exe) without a valid Authenticode signature, flag as HIGH_RISK.
    is_typosquat = lower_name in TYPOSQUAT_NAMES
    is_system_masq = lower_name in SYSTEM_MASQUERADE_NAMES
    is_known_app_masq = (lower_name in KNOWN_SIGNED_APP_NAMES) and sig_explicit_invalid

    if not sig_valid and (is_typosquat or is_system_masq or is_known_app_masq):
        if is_typosquat:
            masq_reason = f"Typo-squatting binary name ({file_name})"
        elif is_system_masq:
            masq_reason = (
                f"Windows system binary name in user directory without valid "
                f"signature ({file_name}, sig={sig_status})"
            )
        else:
            masq_reason = (
                f"Unsigned/invalid-signature masquerading binary "
                f"({file_name}, sig={sig_status})"
            )
        flags.append(f"UNSIGNED_MASQUERADE: {masq_reason}")
        highest_severity = _bump_severity(highest_severity, "HIGH_RISK")
        suspicious_indicators.append({
            "severity": "HIGH_RISK",
            "indicator": "Unsigned or Masquerading Binary Detected",
            "details": (
                f"File: {full_path} | {masq_reason} | "
                f"Size: {size_human} | Modified: {modified_str}"
            ),
            "timestamp": current_time,
        })

    # --- Flag 6: Signed vs Unsigned/Unverified Executable Triage -----------
    # A verified signed executable (valid signature) with NO anomalies above
    # in standard folders (e.g. Downloads) is INFO only — never SUSPICIOUS or
    # HIGH_RISK.  Unsigned/invalid-signature executables modified in the last
    # 24h or located in Temp/Public/Startup are flagged SUSPICIOUS.
    if extension in RECENT_EXEC_EXTENSIONS or magic_info.get("is_pe", False):
        if sig_valid:
            signer_label = sig_info.get("signer", "Verified Publisher")
            flags.append(f"SIGNED_VALID: Verified signature ({signer_label})")
            highest_severity = _bump_severity(highest_severity, "INFO")
        else:
            if is_recent:
                flags.append(
                    f"RECENT_EXEC: Modified in last 24h (sig={sig_status})"
                )
                highest_severity = _bump_severity(highest_severity, "SUSPICIOUS")
                suspicious_indicators.append({
                    "severity": "SUSPICIOUS",
                    "indicator": "Recently Modified Unsigned/Unverified Executable or Script",
                    "details": (
                        f"File: {full_path} | Signature: {sig_status} | "
                        f"Size: {size_human} | Modified: {modified_str}"
                    ),
                    "timestamp": current_time,
                })

            if in_suspicious_loc:
                flags.append(
                    f"SUSPICIOUS_LOCATION: Executable in Temp/Public/Startup (sig={sig_status})"
                )
                highest_severity = _bump_severity(highest_severity, "SUSPICIOUS")
                suspicious_indicators.append({
                    "severity": "SUSPICIOUS",
                    "indicator": "Unsigned/Unverified Executable in Suspicious Location",
                    "details": (
                        f"File: {full_path} | Signature: {sig_status} | "
                        f"Size: {size_human} | Modified: {modified_str}"
                    ),
                    "timestamp": current_time,
                })

            if sig_status in ("NotTrusted", "UnknownError"):
                flags.append(f"INVALID_SIGNATURE: Authenticode status {sig_status}")
                highest_severity = _bump_severity(highest_severity, "SUSPICIOUS")
                suspicious_indicators.append({
                    "severity": "SUSPICIOUS",
                    "indicator": "Executable With Invalid/Untrusted Signature",
                    "details": (
                        f"File: {full_path} | Signature: {sig_status} | "
                        f"Size: {size_human} | Modified: {modified_str}"
                    ),
                    "timestamp": current_time,
                })
            elif sig_status == "NotSigned":
                flags.append("UNSIGNED_EXEC: No Authenticode signature")
                highest_severity = _bump_severity(highest_severity, "INFO")
            elif not sig_valid and not is_recent and not in_suspicious_loc:
                flags.append(f"UNVERIFIED_EXEC: Signature status {sig_status}")
                highest_severity = _bump_severity(highest_severity, "INFO")

    # --- Flag 7: Known dangerous extension (INFO) --------------------------
    if extension in DANGEROUS_EXTENSIONS:
        flags.append("EXEC_EXT: Executable/Script file type")
        highest_severity = _bump_severity(highest_severity, "INFO")

    # ---------------------------------------------------------------- result
    return {
        "file_name": file_name,
        "full_path": full_path,
        "extension": extension,
        "size_bytes": size_bytes,
        "size_human": size_human,
        "created": created_str,
        "modified": modified_str,
        "accessed": accessed_str,
        "sha256": sha256_digest,
        "magic_type": magic_info.get("magic_type", "UNKNOWN"),
        "signature": sig_info,
        "highest_severity": highest_severity,
        "flags": flags,
    }


# ---------------------------------------------------------------------------
# Core: scan a single folder
# ---------------------------------------------------------------------------

def _scan_folder(folder_path: str,
                 now_epoch: float,
                 is_windows: bool,
                 suspicious_indicators: list,
                 access_limitations: list) -> list:
    """Scan *folder_path* and return a list of per-file metadata dicts.

    At most MAX_FILES_PER_FOLDER regular files are processed.  Subdirectories
    and symlinks pointing to directories are skipped silently.

    If the folder does not exist or cannot be listed, a warning string is
    appended to *access_limitations* and an empty list is returned.
    """
    if not os.path.isdir(folder_path):
        access_limitations.append(
            f"Folder not found or inaccessible: {folder_path}"
        )
        return []

    file_records: list = []
    files_processed: int = 0

    try:
        entries = list(os.scandir(folder_path))
    except PermissionError as exc:
        access_limitations.append(
            f"Permission denied scanning {folder_path}: {exc}"
        )
        return []
    except OSError as exc:
        access_limitations.append(
            f"OS error scanning {folder_path}: {exc}"
        )
        return []

    for entry in entries:
        if files_processed >= MAX_FILES_PER_FOLDER:
            # Cap reached – record that additional files were not processed
            access_limitations.append(
                f"Scan cap ({MAX_FILES_PER_FOLDER} files) reached in: "
                f"{folder_path}. Additional files were not processed."
            )
            break

        # Only process regular files (skip dirs, symlinks-to-dirs, special)
        try:
            if not entry.is_file(follow_symlinks=False):
                continue
        except OSError:
            continue

        record = _process_file(
            entry=entry,
            now_epoch=now_epoch,
            is_windows=is_windows,
            suspicious_indicators=suspicious_indicators,
        )
        file_records.append(record)
        files_processed += 1

    return file_records


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def collect_artifacts(target_folders: list = None) -> dict:
    """Collect file-integrity and threat-indicator metadata from common user
    folders (Downloads, Desktop, Documents) or an explicit *target_folders* list.

    Returns a dict with the following top-level keys:

        module_name           – human-readable module label
        version               – module version string
        status                – "success" | "limited_access"
        collection_time       – ISO-like datetime string when scan was run
        access_limitations    – list of warning strings (empty on full success)
        suspicious_indicators – list of indicator dicts (severity / detail)
        artifacts             – nested dict containing:
            scan_summary      – scanned folder paths + file counts
            files             – list of all per-file metadata dicts
            flagged_files     – subset of *files* where flags list is non-empty

    This function is strictly read-only.  It never creates, modifies, or
    deletes any file on the target system.
    """

    # ------------------------------------------------------------------
    # Initialise shared accumulators
    # ------------------------------------------------------------------
    collection_time: str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    now_epoch: float = datetime.datetime.now().timestamp()
    is_windows: bool = platform.system() == "Windows"

    access_limitations: list = []
    suspicious_indicators: list = []
    all_files: list = []
    scanned_folder_paths: list = []

    # ------------------------------------------------------------------
    # Resolve home directory and build target folder absolute paths
    # ------------------------------------------------------------------
    if target_folders is not None:
        folder_list = list(target_folders)
    else:
        home: str = _resolve_home()
        folder_list = [os.path.join(home, name) for name in TARGET_FOLDER_NAMES]

    for folder_path in folder_list:
        scanned_folder_paths.append(folder_path)

        folder_records = _scan_folder(
            folder_path=folder_path,
            now_epoch=now_epoch,
            is_windows=is_windows,
            suspicious_indicators=suspicious_indicators,
            access_limitations=access_limitations,
        )
        all_files.extend(folder_records)

    # ------------------------------------------------------------------
    # Build derived collections
    # ------------------------------------------------------------------
    flagged_files: list = [f for f in all_files if f.get("flags")]

    scan_summary: dict = {
        "scanned_folders": scanned_folder_paths,
        "total_files_scanned": len(all_files),
        "total_flagged_files": len(flagged_files),
    }

    # Status is "limited_access" if any warnings were generated during scan
    status: str = "limited_access" if access_limitations else "success"

    # ------------------------------------------------------------------
    # Assemble and return the final result dict
    # ------------------------------------------------------------------
    return {
        "module_name": "File Integrity, Timestomping & Masquerade Detection",
        "version": "3.0",
        "status": status,
        "collection_time": collection_time,
        "access_limitations": access_limitations,
        "suspicious_indicators": suspicious_indicators,
        "artifacts": {
            "scan_summary": scan_summary,
            "files": all_files,
            "flagged_files": flagged_files,
        },
    }


# ---------------------------------------------------------------------------
# Standalone entry point (for quick testing / CLI usage)
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    result = collect_artifacts()

    # Pretty-print the full result as JSON to stdout
    print(json.dumps(result, indent=2))

    # Print a concise human-readable summary below the JSON output
    summary = result["artifacts"]["scan_summary"]
    print("\n" + "=" * 60)
    print(f"  Module     : {result['module_name']} v{result['version']}")
    print(f"  Status     : {result['status'].upper()}")
    print(f"  Collected  : {result['collection_time']}")
    print(f"  Scanned    : {summary['total_files_scanned']} file(s) across "
          f"{len(summary['scanned_folders'])} folder(s)")
    print(f"  Flagged    : {summary['total_flagged_files']} file(s)")
    print(f"  Indicators : {len(result['suspicious_indicators'])}")
    if result["access_limitations"]:
        print("\n  Access Limitations:")
        for limitation in result["access_limitations"]:
            print(f"    • {limitation}")
    print("=" * 60)
