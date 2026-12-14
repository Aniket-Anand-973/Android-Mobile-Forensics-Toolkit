# Acquisition and validation
1. Record case identifier, authorization, operator, device condition, host time and time zone. Keep records privately.
2. Connect via USB and authorize ADB. Record the tool version and exact command. Enabling debugging changes device state.
3. Collect logical snapshots; do not uninstall or change applications during collection.
4. Inspect Errors.csv and raw stderr. Empty output is not proof of absence. Check call record count against the raw call output and phone UI where feasible. Verify package permissions against the correct package and user section of raw dumps.
5. Preserve original output read-only where practical. Independently recompute SHA-256 of files listed in Evidence_Hashes.csv and record discrepancies. Keep analysis copies separate.
6. Interpret findings with corroboration; no automated malware verdict. Record unsupported modules and limitations.
7. Restrict access to evidence; publish only synthetic examples. Disable USB debugging after acquisition if appropriate and document that change.

## Validation status
Syntax and CLI help checks only for this integrated preview. Physical-device validation, parser accuracy, signature verification, and independent evidence integrity verification remain outstanding.


## Structured content-provider acquisition

The `Structured_Forensics.py` CLI separately queries the accessible call log, SMS, contacts and MediaStore URI endpoints. Collect each module's raw stdout and stderr, then review `Collection_Status.csv`. Values are parsed using the requested projection fields; manually compare representative parsed records to raw entries, especially records containing commas or delimiter-like text. A permission error must be described as `PERMISSION_DENIED`, never as an absence of calls, messages or contacts.

Document collection time, device authorization, serial, Android release, local time zone, command invocation, and whether a source was unavailable. Treat read-only commands as live interactions that still change some device state. Verify hashes independently and preserve evidence in restricted storage; never commit actual call/SMS/contacts/media metadata to a public repository.

No protected app data, deleted content, WhatsApp/Telegram chats or calls, or full file content is acquired by this module. File metadata is not a substitute for inspecting original images or videos. The new structured collectors have not yet undergone physical-device validation.
