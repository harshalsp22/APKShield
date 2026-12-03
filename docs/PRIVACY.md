# Privacy by design
- Uploaded APKs are parsed, never executed, and deleted right after analysis.
- Nothing is stored unless the user ticks consent. Stored: APK hash, signing-cert hash, non-allowlisted C2 domains. Not stored: user files, phone numbers, message text, IP.
- Lure text (/lure) is classified in memory and not stored.
- Bank device IDs are HMAC-tokenised with a server salt.
- Domain allowlist stops common SDK domains from falsely linking unrelated apps.
