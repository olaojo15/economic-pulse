# Economic Pulse

GitHub Pages interface for a UK economic observatory. This repository contains only HTML, CSS and JavaScript. The aggregate data and pipeline remain private in the separate economic-pulse-data repository.

To use the dashboard, create a fine-grained GitHub personal access token restricted to the private repository with Contents read-only permission. The token is encrypted locally with the owner's eight-digit passcode (AES-GCM, PBKDF2-SHA256 600,000 iterations); prior longer passcodes are still accepted on existing devices. Optional Keep unlocked on this device stores the non-extractable encryption key in IndexedDB; use only on a trusted, private device. The frontend requests a single immutable snapshot via the GitHub API. It carries no API keys or data files. Lock clears the active session and trusted-device key. Reconnect this device removes the saved connection. Eight-digit numeric passcodes have lower offline guessing resistance than a long unique passphrase. Never store unencrypted tokens or datasets in browser persistent storage. The complete build specification is in the private repository.

GitHub Pages: https://olaojo15.github.io/economic-pulse/
