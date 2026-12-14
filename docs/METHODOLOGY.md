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
