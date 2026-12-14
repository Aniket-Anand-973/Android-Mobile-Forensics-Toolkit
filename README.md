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
