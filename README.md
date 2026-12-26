# Android Keystore Device Probe

A standalone Android diagnostic app for testing Android Keystore key protection on a physical device.

## Current v3 diagnostic

- Creates a temporary AES-256-GCM key inside Android Keystore.
- Requires device-credential authentication (PIN, pattern, or password).
- Verifies the key reports a 30-second authentication validity window.
- Verifies the exact KeyInfo security level on API 31+: StrongBox, TEE, Software, or Unknown.
- Confirms key use is blocked before device authentication.
- Requests confirmation through the Android system credential prompt.
- Performs a real synthetic AES-GCM encrypt/decrypt round-trip after authentication.
- Waits 31.5 seconds and verifies that the 30-second authorization has expired.
- Deletes the temporary diagnostic key and reports cleanup.

## Privacy and safety boundary

- No network or backend connection.
- No Android permissions requested.
- No personal data, passwords, tokens, or production ARIA keys.
- No key export; only synthetic random test data is encrypted.
- The diagnostic key is deleted after the test.

## Build

GitHub Actions builds a debug APK with JDK 17 and Gradle 8.9. Download the artifact named **Android-Keystore-Device-Probe-APK** from a successful workflow run.

## Limitations

This is diagnostic software, not a general device security certification. API levels below 31 are rejected because exact KeyInfo security-level verification is required. A successful result on one phone does not establish backend integration or production readiness.
