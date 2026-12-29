# Agent rules

Rules for agents and scripts working in this repository. See README.md for the project itself.

## Headless browsers (Chromium, puppeteer, playwright)

Every headless browser run by an agent, a test or a script on a developer machine uses
`--headless=new --use-mock-keychain --password-store=basic --no-first-run --user-data-dir=<a temporary directory>`
and is closed when the run ends. Without `--use-mock-keychain` and `--password-store=basic`, Chromium tries to store
"Chromium Safe Storage" in the macOS Keychain and opens a "keychain not found" prompt on every run, which blocks the
person at the machine. Check with `ps` that no browser process is left behind.
