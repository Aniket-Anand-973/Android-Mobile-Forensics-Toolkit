# Android Mobile Forensics Toolkit

Python and ADB toolkit for authorized, live logical Android evidence acquisition. Preview release; not a validated forensic product.

## Requirements
- Python 3.9+ and Android SDK Platform Tools (https://developer.android.com/tools/releases/platform-tools).
- USB data cable, unlocked authorized Android device, USB debugging and appropriate USB drivers.
- openpyxl for Excel reporting; CSV works without it.

## Windows CMD usage

```cmd
py -m pip install -r requirements.txt
adb devices
py All_App_Forensics.py --adb adb.exe --apk-hashes --storage --logs
```

Run from the repository directory with ADB on PATH, or replace `adb.exe` with its full path. Use `--serial DEVICE_ID` if multiple devices are connected. Use `--output DIRECTORY` to select a private destination; default is your home directory.

## Coverage
- Enumerated system, third-party and disabled packages; package dumps, requested and reported granted permissions.
- Optional on-device SHA-256 APK hashes; no APK signature validation or reputation lookup.
- Process, service, app-ops, jobs, usage, memory, network, battery, boot and device administration snapshots.
- Mandatory attempt to collect call logs (number, name, date, duration, type, ID), with IST timestamps and CSV/Excel output. Permission failures or empty/unparseable output require review.
- Optional shared-storage metadata and logcat; raw stdout/stderr, collection manifest, errors and SHA-256 report manifest.

## Reports
A timestamped Mobile_Forensics_ directory contains Raw/, CSV tables, Call_History.csv, Mobile_Forensic_Report.xlsx (if available), Errors.csv and Evidence_Hashes.csv. Preserve raw output and record acquisition time and operator separately. Hashes establish integrity of collected files, not completeness of the device acquisition.

## Limitations and ethics
Use only on devices you own or are explicitly authorized to examine. Live ADB acquisition changes device state; it is not a physical image or write-blocked acquisition. Android permissions vary. No root, lock bypass, deleted data recovery, private chat extraction or credential extraction. Permission parsing may misattribute entries in package dumps; verify against raw evidence. Call-log text is not an unambiguous serialization format; unusual values can affect parsing. Sensitive permissions are not malware verdicts. Do not publish actual evidence, identifiers or contact details. No external reputation service is used.

See [methodology](docs/METHODOLOGY.md) for validation and evidence handling. This preview has not been validated on a physical device after integration.


## Structured CSV acquisition (calls, SMS, contacts and media)

`Structured_Forensics.py` complements `All_App_Forensics.py` with a separate CSV for each accessible content-provider module:

| Module | CSV | Notes |
|---|---|---|
| Calls | `calls.csv` | Call number, name, date in IST, duration, direction |
| SMS | `sms.csv` | Accessible SMS addresses, text, dates and direction (often restricted) |
| Contacts | `contacts.csv` | Accessible contact names and numbers (often restricted) |
| Images | `images.csv` | MediaStore image metadata; not the images themselves |
| Videos | `videos.csv` | MediaStore video metadata |
| Audio | `audio.csv` | MediaStore audio metadata |
| Downloads | `downloads.csv` | MediaStore download metadata, if exposed |

Run from Windows CMD (use the real path to your `adb.exe`):

```cmd
py Structured_Forensics.py --adb "C:\\Users\\YOUR_USER\\Downloads\\platform-tools-latest-windows\\platform-tools\\adb.exe" --serial YOUR_DEVICE_SERIAL
```

To collect selected modules:

```cmd
py Structured_Forensics.py --adb adb --modules calls sms contacts
```

The command creates `Structured_Forensics_YYYYMMDD_HHMMSS_ffffff/` under your home folder, with `Raw/` responses, a separate CSV per module, `Collection_Status.csv` and `Evidence_Hashes.csv`.

**Important:** Android often blocks direct `adb shell content query` access to SMS and contacts. A CSV with only a header does **not** mean the device contains no evidence: inspect `Collection_Status.csv`. For denied providers, obtain a lawful, consent-based export on the device and analyze that separately. This module does not acquire WhatsApp/Telegram private messages, private app databases, deleted items, or media file contents.

The content-provider text format is not fully unambiguous if a value contains delimiter-like sequences; preserve and validate raw output. The tool does not conduct a forensic examination of all apps automatically.
