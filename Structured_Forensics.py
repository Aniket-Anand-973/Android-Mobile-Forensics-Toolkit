"""Structured authorized Android logical acquisition: call, SMS, contacts and media inventories.
Python 3.9+, Android SDK ADB. No root or bypass; unsupported collections are reported.
"""
import argparse
import csv
import datetime as dt
import hashlib
import pathlib
import re
import shutil
import subprocess
import sys

TZ_IST = dt.timezone(dt.timedelta(hours=5, minutes=30))
SPECS = {
    "calls": ("content://call_log/calls", ["_id", "number", "name", "date", "duration", "type"]),
    "sms": ("content://sms", ["_id", "address", "date", "type", "read", "body"]),
    "contacts": ("content://com.android.contacts/data/phones", ["_id", "display_name", "data1", "data2"]),
    "images": ("content://media/external/images/media", ["_id", "display_name", "date_added", "size", "mime_type"]),
    "videos": ("content://media/external/video/media", ["_id", "display_name", "date_added", "size", "mime_type"]),
    "audio": ("content://media/external/audio/media", ["_id", "display_name", "date_added", "size", "mime_type"]),
    "downloads": ("content://media/external/downloads", ["_id", "display_name", "date_added", "size", "mime_type"]),
}
CALL_TYPES = {"1":"Incoming","2":"Outgoing","3":"Missed","4":"Voicemail","5":"Rejected","6":"Blocked","7":"Answered externally"}
SMS_TYPES = {"1":"Inbox","2":"Sent","3":"Draft","4":"Outbox","5":"Failed","6":"Queued"}


def parse_rows(raw, fields):
    """Parse ADB Row: N key=value text with a known projection.
    Values with delimiter-looking text remain inherently ambiguous; verify raw.
    """
    pattern = re.compile(r"(?:^Row:\s*\d+\s+|,\s+)" + "(" + "|".join(map(re.escape, fields)) + r")=")
    rows = []
    for line in raw.splitlines():
        if not line.startswith("Row:"):
            continue
        matches = list(pattern.finditer(line))
        if not matches:
            continue
        row = {}
        for idx, match in enumerate(matches):
            end = matches[idx+1].start() if idx+1 < len(matches) else len(line)
            row[match.group(1)] = line[match.end():end]
        rows.append(row)
    return rows


def iso_timestamp(value, milliseconds=True):
    try:
        number = int(value)
        epoch = number / 1000 if milliseconds else number
        return dt.datetime.fromtimestamp(epoch, TZ_IST).isoformat()
    except (TypeError, ValueError, OverflowError, OSError):
        return ""


def safe_csv(value):
    value = "" if value is None else str(value)
    # Prevent spreadsheet formula injection without changing original raw evidence.
    return "'" + value if value.lstrip().startswith(("=", "+", "-", "@")) else value


def write_csv(path, headers, rows):
    with path.open("w", newline="", encoding="utf-8-sig") as fh:
        writer = csv.DictWriter(fh, fieldnames=headers, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow({field: safe_csv(row.get(field, "")) for field in headers})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adb", default="adb", help="Full adb executable path or command on PATH")
    parser.add_argument("--serial", help="Device serial if multiple devices connected")
    parser.add_argument("--output", default=str(pathlib.Path.home()), help="Private output parent directory")
    parser.add_argument("--modules", nargs="+", choices=list(SPECS), default=list(SPECS), help="Evidence modules to attempt")
    args = parser.parse_args()
    adb = shutil.which(args.adb)
    if not adb:
        parser.error("ADB executable not found. Pass --adb with the full path.")
    available = subprocess.run([adb, "devices"], capture_output=True, text=True, timeout=30, check=True).stdout
    devices = [parts[0] for line in available.splitlines() if len(parts := line.split()) >= 2 and parts[1] == "device"]
    if args.serial:
        devices = [device for device in devices if device == args.serial]
    if len(devices) != 1:
        parser.error("Authorize one USB-connected device or select --serial.\n" + available)
    base = [adb, "-s", devices[0]]
    dest = pathlib.Path(args.output) / ("Structured_Forensics_" + dt.datetime.now().strftime("%Y%m%d_%H%M%S_%f"))
    dest.mkdir(parents=True)
    rawdir = dest / "Raw"
    rawdir.mkdir()
    statuses = []
    files = []
    for module in args.modules:
        uri, fields = SPECS[module]
        command = base + ["shell", "content", "query", "--uri", uri, "--projection", ":".join(fields)]
        stdout = b""
        stderr = b""
        status = "ERROR"
        try:
            proc = subprocess.run(command, capture_output=True, timeout=180)
            stdout, stderr = proc.stdout, proc.stderr
            combined = (stdout + b"\n" + stderr).decode("utf-8", "replace")
            if "SecurityException" in combined or "Permission Denial" in combined or "Permission denied" in combined:
                status = "PERMISSION_DENIED"
            elif proc.returncode:
                status = "COMMAND_FAILED"
            elif not stdout.strip() or "No result found" in combined:
                status = "EMPTY"
            else:
                status = "COLLECTED"
        except subprocess.TimeoutExpired as exc:
            stdout, stderr, status = exc.stdout or b"", exc.stderr or b"", "TIMEOUT"
        except OSError as exc:
            stderr, status = str(exc).encode(), "COMMAND_FAILED"
        raw_path = rawdir / (module + ".txt")
        stderr_path = rawdir / (module + ".stderr.txt")
        raw_path.write_bytes(stdout)
        stderr_path.write_bytes(stderr)
        raw_text = stdout.decode("utf-8", "replace")
        rows = parse_rows(raw_text, fields) if status == "COLLECTED" else []
        if status == "COLLECTED" and not rows:
            status = "PARSE_FAILED"
        headers = fields[:]
        for row in rows:
            if module == "calls":
                row["date_ist"] = iso_timestamp(row.get("date"), milliseconds=True)
                row["type_label"] = CALL_TYPES.get(row.get("type"), "Unknown")
            elif module == "sms":
                row["date_ist"] = iso_timestamp(row.get("date"), milliseconds=True)
                row["type_label"] = SMS_TYPES.get(row.get("type"), "Unknown")
            elif module in ("images", "videos", "audio", "downloads"):
                row["date_added_ist"] = iso_timestamp(row.get("date_added"), milliseconds=False)
        if module in ("calls", "sms"):
            headers += ["date_ist", "type_label"]
        elif module in ("images", "videos", "audio", "downloads"):
            headers += ["date_added_ist"]
        csv_path = dest / (module + ".csv")
        write_csv(csv_path, headers, rows)
        files.append(csv_path)
        statuses.append({"module": module, "status": status, "rows": len(rows),
                         "note": "Content-provider availability and permissions vary by device; raw output is authoritative."})
        print(f"{module}: {status}, {len(rows)} parsed rows", flush=True)
    status_path = dest / "Collection_Status.csv"
    write_csv(status_path, ["module", "status", "rows", "note"], statuses)
    files.append(status_path)
    manifest_path = dest / "Evidence_Hashes.csv"
    with manifest_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["relative_path", "sha256", "size_bytes"])
        for file in sorted(dest.rglob("*")):
            if file.is_file() and file != manifest_path:
                writer.writerow([str(file.relative_to(dest)), hashlib.sha256(file.read_bytes()).hexdigest(), file.stat().st_size])
    print("Output:", dest)
    print("Review Collection_Status.csv before interpreting empty files.")


if __name__ == "__main__":
    main()
