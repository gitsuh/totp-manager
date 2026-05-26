# totp-manager

An encrypted, terminal-based **TOTP authenticator** in a single Bash script. It
imports the `otpauth://` QR codes that services show during two-factor setup,
stores them in a **SQLCipher-encrypted** database, and generates one-time codes
through a `dialog` TUI — while taking deliberate care to keep secrets out of the
process table, off the disk in plaintext, and out of its own logs.

## Features

- **Import from QR images** — extracts the secret, issuer, algorithm, digit
  count, and period from a screenshot or saved QR code.
- **Encrypted at rest** — the entire database is AES-256 encrypted with
  SQLCipher; the key is derived from a master password via PBKDF2.
- **Memory-conscious** — the master password and seeds are passed to
  subprocesses via stdin (never as command-line arguments), seeds stream
  directly into the code generator without ever sitting in a shell variable,
  and SQLCipher wipes its own working buffers.
- **Secret-safe logging** — optional leveled debug/trace logging that never
  records the master password, seeds, OTP values, or QR contents.
- **Live codes** — shows the current code with a per-second countdown that
  rolls over automatically.
- **`dialog` TUI** — import, generate, list, and delete from a simple menu.
- **Portable Bash** — runs on macOS's stock `/bin/bash` 3.2 and on Linux.

## Requirements

| Tool       | Provides             |
|------------|----------------------|
| `dialog`   | the TUI              |
| `zbarimg`  | QR-code decoding     |
| `oathtool` | TOTP code generation |
| `sqlcipher`| encrypted storage    |

```sh
# macOS (Homebrew)
brew install dialog zbar oath-toolkit sqlcipher

# Debian / Ubuntu
sudo apt install dialog zbar-tools oathtool sqlcipher
```

The script checks for all four on startup and reports any that are missing.

## Installation

```sh
git clone https://github.com/<you>/totp-manager.git
cd totp-manager
chmod +x totp-manager.sh
```

## Usage

Launch the menu (you'll be prompted to create or enter your master password):

```sh
./totp-manager.sh
```

Import a QR image immediately, then land in the menu:

```sh
./totp-manager.sh ~/Downloads/2fa-qr.png
```

From the menu you can **generate** a code, **import** a QR via the file browser,
**list** stored accounts, or **delete** one.

## Configuration

| Variable         | Default                | Purpose                                   |
|------------------|------------------------|-------------------------------------------|
| `TOTP_DB`        | `~/.totp/profiles.db`  | Encrypted database location               |
| `TOTP_LOG_LEVEL` | `0` (off)              | `1`=ERROR `2`=WARN `3`=INFO `4`=DEBUG `5`=TRACE |
| `TOTP_LOG_FILE`  | `~/.totp/totp.log`     | Log file (created `0600`)                 |

```sh
TOTP_LOG_LEVEL=5 ./totp-manager.sh      # verbose trace while debugging
```

## Debug logging

Logging is **off by default** and writes only to a file (never to the terminal,
so it never disturbs the TUI). When enabled, it traces function entry, menu
choices, database operations, and code-generation events.

Secrets are kept out of the log two ways: nothing sensitive is ever placed into
a log message in the first place (the seed-bearing `INSERT` is logged as
`(secret redacted)`, code values are logged only as `len=6`, the QR URI is never
logged), and every line additionally passes through a redaction filter that
masks key material and base32-looking tokens as a backstop.

Note that the log *can* contain account labels and issuers — not credentials,
but they reveal which services you use. The file is `0600`; delete it when you
finish debugging.

> `set -x` is intentionally **not** used: it would print the master password and
> seeds verbatim, and on stock macOS bash 3.2 it cannot be redirected away from
> the TUI.

## Migrating from an older (unencrypted) version

Earlier versions used a plaintext SQLite database. If you have one, the script
detects it, refuses to run, and prints the commands to encrypt it in place:

```sh
mv ~/.totp/profiles.db ~/.totp/profiles.db.plain
sqlcipher ~/.totp/profiles.db.plain <<'SQL'
ATTACH DATABASE '~/.totp/profiles.db' AS enc KEY 'CHOOSE-A-MASTER-PASSWORD';
SELECT sqlcipher_export('enc');
DETACH DATABASE enc;
SQL
shred -u ~/.totp/profiles.db.plain 2>/dev/null || rm -P ~/.totp/profiles.db.plain
```

The password chosen in `ATTACH` becomes your master password.

## Security model

**What this protects against.** A stolen disk, a leaked backup, or another
local user reading your files: the database is encrypted and useless without the
master password. Secrets do not appear in `ps`/`/proc/<pid>/cmdline`, are not
written to disk in plaintext, and are not written to logs.

**What it cannot protect against.** A Bash script cannot lock memory (`mlock`),
guarantee that freed variables are zeroed, or prevent the OS from paging memory
to swap. The master password necessarily lives in process memory for the
session. Anything running as your user (or as root) while the program is
unlocked can in principle read that memory.

**Recommendations.**

- Enable full-disk encryption (FileVault on macOS, LUKS on Linux) so that
  **swap** is encrypted too — this covers the memory-to-disk gap the script
  cannot.
- Keep the database off unencrypted cloud sync and out of version control.
- For high-value accounts, a hardware security key or a dedicated, audited
  authenticator is stronger than any shell script — treat this tool as a
  convenient, reasonably hardened option rather than a maximum-security vault.

## License

Released under the MIT License. See [LICENSE](LICENSE).
