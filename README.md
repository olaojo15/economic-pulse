# Economic Pulse

GitHub Pages interface for a UK economic observatory. This repository contains only HTML, CSS and JavaScript. The aggregate data and pipeline remain private in the separate economic-pulse-data repository.

To use the dashboard, create a fine-grained GitHub personal access token restricted to the private repository with Contents read-only permission. The token is held in session memory or optionally encrypted locally with a passphrase (AES-GCM, PBKDF2). The frontend requests a single immutable snapshot via the GitHub API. It carries no API keys or data files. Lock clears the active session; a saved vault can be removed at the unlock screen. The complete build specification is in the private repository.

GitHub Pages: https://olaojo15.github.io/economic-pulse/
