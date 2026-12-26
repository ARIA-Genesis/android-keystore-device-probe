# Android Keystore Device Probe

A small, standalone Android diagnostic app that creates a temporary synthetic AES-256-GCM key in Android Keystore, reports the key's security level where the platform exposes it, and deletes the temporary key.

## What it does
- Uses a unique, temporary alias for each run.
- Reads `KeyInfo.getSecurityLevel()` on Android API 31 and newer.
- Classifies StrongBox, Trusted Environment (TEE), Software, or Unknown.
- Applies a fail-closed hardware-backed policy: StrongBox and TEE pass; Software and Unknown do not.
- Deletes the temporary key and reports cleanup status.
- Displays and copies a JSON diagnostic report.

## What it does not do
- Does not connect to a network or backend.
- Does not request Android permissions.
- Does not access personal data, credentials, or production keys.
- Does not export key material or retain the temporary key.

## Build
The GitHub Actions workflow builds a debug APK with JDK 17 and Gradle 8.9. Download the artifact named **Android-Keystore-Device-Probe-APK** from a successful workflow run.

The APK is diagnostic software. Results depend on the Android version and device implementation; this probe is not a general device security certification.
