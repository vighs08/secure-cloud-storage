# Secure Cloud Storage

![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-306998)
![Flask](https://img.shields.io/badge/Flask-3.1-164e63)
![AES-256-GCM](https://img.shields.io/badge/Encryption-AES--256--GCM-087f70)
![Storage](https://img.shields.io/badge/Storage-Local%20%7C%20AWS%20S3-9a5010)

**What happens if someone changes one bit of an encrypted file?** Run the included demo to watch Flask block the download, restore a clean copy and verify the recovered bytes. No AWS account or phone is needed for this experiment.

This educational Python app combines AES-256-GCM file encryption, multi-factor authentication and time-limited sharing. Run it locally with SQLite or connect a private Amazon S3 bucket.

| Try it | What to look for |
|---|---|
| Upload the same file twice | Each copy gets its own random key, UUID and ciphertext. |
| Sign in with an authenticator | Replaying a used code fails. One-time recovery codes work after password verification. |
| Share a file for one minute | The recipient can download it until the deadline or earlier revocation. |
| Open the admin dashboard | Admins can investigate audit events and revoke sessions. Their role grants no extra file access. |

> **Security boundary** · Encryption happens on the server. An operator with the server and master key could decrypt files. Use sample data for this learning project. Read the [limitations](#configuration-and-limitations) before deployment.

**Project guides** · [Demo and browser checklist](docs/DEMO_SCRIPT.md) · [Optional private S3 setup](docs/S3.md) · [15 viva questions](docs/VIVA_QUESTIONS.md)

## Quick start

Install Git and Python 3.11 or later. Clone the repository once.

```sh
git clone https://github.com/vighs08/secure-cloud-storage.git
cd secure-cloud-storage
```

### Windows PowerShell

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe tamper_demo.py --automatic
.\.venv\Scripts\python.exe manage.py
.\.venv\Scripts\python.exe run.py
```

### macOS and Linux

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python tamper_demo.py --automatic
python manage.py
python run.py
```

The isolated demo should print the following before the server starts.

```text
Original copy verified. HTTP 200
Integrity check failed. Download blocked. HTTP 409
Restored copy verified byte for byte. HTTP 200
```

Open [localhost:5000](http://localhost:5000/), register and choose a second factor. Use localhost consistently for passkeys. Keep your QR code, manual setup key and recovery codes private. Stop the server with Ctrl+C.

### Verification options

The password is always required. Choose one method during setup. To add another, sign in with an enrolled factor, then within five minutes open **Dashboard → Add verification method** and confirm your password. Completing enrollment invalidates older sessions. Keep recovery codes safe. The app currently supports one credential per method and has no self-service factor removal.

| Method | Setup |
|---|---|
| Passkey / Windows Hello | On localhost, select Passkey, then Create passkey and follow the device prompt. Use a current browser with WebAuthn JSON support and device verification. For hosting, set PASSKEY_ORIGIN to the exact HTTPS origin including any nonstandard port. Use the same hostname on return. |
| Authenticator | Scan the QR in a TOTP app or choose manual entry. Use time-based codes with SHA-1, six digits and a 30-second period. Restarting unfinished enrollment changes the key. |
| Email | Configure a STARTTLS SMTP relay. Codes go to the registered address only. |
| SMS | Configure a Twilio Messaging sender. During enrollment enter your phone in international format and verify it. Later codes go only to that number. |
| Recovery | Use one of the ten saved single-use codes after entering your password. Replacing codes still requires a fresh authenticator app OTP. |

For delivery, add the relevant blank entries from `.env.example` to the existing private `.env`, fill them locally and restart the server. Preserve the three application keys. For email, supply SMTP_HOST, SMTP_PORT (default 587), SMTP_USERNAME, SMTP_PASSWORD and SMTP_FROM. For SMS, supply TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN and TWILIO_FROM using an approved sender. See [Twilio Messages](https://www.twilio.com/docs/messaging/api/message-resource). Delivery may incur charges. No real messages are sent by tests.

The latest sent code is bound to the pending session, with a one-minute resend cooldown and five minutes total from password verification. Delivery providers receive the destination and message. A verified SMS number is stored in SQLite. Before public deployment add registration abuse controls, provider spending limits and destination restrictions. Prefer passkeys where possible. Email and SMS have additional account takeover risks discussed in the [OWASP MFA guide](https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html).

### Existing installations

For an existing installation, stop the server and back up instance/database.db, storage/encrypted and .env privately. Preserve any S3 objects as well. Install the requirements using the existing virtual environment. Skip manage.py if the three keys are already configured. The helper fills only absent or blank entries. Restore lost keys from backup before starting the app.

Startup creates missing tables and adds missing columns inside a SQLite transaction. Existing users retain credentials, MFA enrollment, roles and failure counts. Defaults apply only to missing columns. The recovery and sharing upgrade adds two empty tables. No keys change and no ciphertext moves. Protect database backups as sensitive data. Restoring an older snapshot can revive consumed codes, revoked shares and sessions. Review access and replace recovery sets after restoration.

## Run the tests

Use PowerShell from the repository root. On macOS or Linux, run `python -m pytest -q` in the activated environment.

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

Tests use isolated databases, temporary folders, simulated time and mocked AWS calls. They do not touch demo accounts.

## Administrator setup

Register a separate account named `demo_admin`, complete MFA and verify the account belongs to you. In a second PowerShell window in the project directory, run the following once.

```powershell
.\.venv\Scripts\python.exe -m flask --app app promote-admin demo_admin
```

Substitute an existing username if needed. Registration ignores submitted roles. Promotion invalidates previous cookies. Sign in again with both factors and open **Manage accounts** or **Audit log**. Protect shell and database access because the CLI can grant privileges.

| Action | User | Admin |
|---|---|---|
| List, download or delete own files | Yes | Yes |
| Download another user's file | Only with an active share | Only with an active share |
| Share, revoke or delete another user's file | No | No |
| View audit log | No | Yes |
| Disable, enable or unlock another account | No | Yes |
| Grant admin through the web | No | No |

Disabling an account immediately increments its session version. Every subsequent protected request checks enabled status and the version, including pending MFA. Re-enabling cannot restore old sessions. A page already displayed cannot be recalled and an in-flight response may finish. Unlock clears failed attempts and the lockout deadline. It leaves disabled accounts disabled.

## Demo

1. Open Create account. Enter a username with 3–32 ASCII letters, digits or underscores and a valid email. Choose a unique 15–128 character password with uppercase, lowercase, a digit and a symbol.
2. Sign in with your password. Open `/dashboard` in another tab to show that the dashboard is still protected.
3. In Google Authenticator select + and scan the QR code privately. Enter the six-digit code within five minutes. Only the current 30-second time step is accepted. Use automatic time on the phone and PC. Restarting sign-in before confirmation generates a new QR code.
4. Sign out and sign in again. The QR code is gone. Try the same code within the same time step to show replay rejection. Wait for a fresh code and enter it to open the dashboard.
5. Try three wrong passwords, then the correct password followed by two wrong codes. The account locks for 15 minutes. Demonstrate recovery without waiting with `.\.venv\Scripts\python.exe -m pytest tests/test_lockout.py -v`.

## Recovery codes

After the first successful authenticator setup, save all ten codes privately and click **Continue to my files**. The server displays plaintext only in that response. Store the set separately from your password.

To generate a new set, open **Recovery codes** on the dashboard, enter your current password and a fresh six-digit authenticator code, then click **Generate new recovery codes**. Wait for the next 30-second interval if you just used a code to sign in. A recovery code cannot authorize replacement, even if it was used for login. Each failed verification counts once toward the shared five-attempt lockout. Only successful verification replaces the previous set.

To sign in without your phone, enter the correct password, choose **Use a recovery code** and submit one unused code. The five-minute challenge and shared five-failure limit apply. A successful use consumes the code and leaves authenticator enrollment intact. A recovery code cannot replace the password or complete initial enrollment. There is no device reset flow. Losing the authenticator and all remaining codes prevents sign-in.

Each code has 128 random bits. Only its SHA-256 digest and user ID are stored. An atomic delete claims it once. Passwords still use Argon2id. See [NIST guidance on look-up secrets](https://pages.nist.gov/800-63-4/sp800-63b.html).

## Sharing a file

1. From **My files**, open **Share**. Enter another enabled account's username and choose 1 minute, 1 hour, 1 day or 7 days. Granting again replaces that recipient's deadline.
2. The recipient signs in and opens **Shared with me**. Only download is available. The same rules apply to admins. A copied URL grants no access by itself.
3. Open **Share → Active shares → Revoke** to end access early. The server checks the signed-in recipient and UTC deadline before reading storage and again before returning a shared download. Expired grants may remain in SQLite but confer no access. Deleting a file removes its grants.

Sharing uses the existing encrypted object and key. Revocation blocks future downloads. It cannot erase saved copies or recall bytes already sent. Follow the [demo checklist](docs/DEMO_SCRIPT.md) to test this in two browser profiles.

## File demo

After MFA, select one file and click **Encrypt and upload**. The maximum is 10 MiB (10,485,760 bytes). Download it from My files. Sign in as another user to show that the list is private. Return to the owner account to delete the file. Deletion is permanent.

### Safe tampering demonstration in PowerShell

The following command works independently of the running server. It uses Flask's test client, a disposable account, an in-memory database, fresh keys and two temporary folders. It never opens the normal storage folder or database. The test client submits the same registration, password, OTP, upload and download requests as a browser.

```powershell
.\.venv\Scripts\python.exe tamper_demo.py
```

1. Wait for HTTP 200. The script has uploaded a sample from memory, copied its ciphertext and verified the copy.
2. Press Enter once to flip one bit in the copy. The download returns HTTP 409 with an integrity error.
3. Press Enter again to restore the copy from the untouched encrypted original. The script downloads it again, compares every byte and reports HTTP 200. Temporary files are cleaned up on exit.

For an unattended demo run `.\.venv\Scripts\python.exe tamper_demo.py --automatic`.

## Architecture

```mermaid
flowchart LR
    Browser -->|Form and CSRF token| Flask[Flask routes]
    Flask --> Forms[Flask-WTF validation]
    Forms --> Auth[Argon2id password check]
    Auth -->|Correct password| Pending[Five-minute pending session]
    Pending -->|Authenticator setup| QR[Scan QR or enter setup key]
    Pending --> Alternatives[Passkey or configured email or SMS code]
    Alternatives --> Gate
    QR --> OTP[Verify TOTP and reject replay]
    Pending -->|Already enrolled| OTP
    Pending -->|Already enrolled| Recovery[Consume one unused recovery code]
    Recovery --> Gate
    Recovery --> ORM
    OTP -->|Success| Gate[Check enabled account and session version]
    Gate --> Dashboard[Dashboard]
    Gate -->|Admin only| Admin[Accounts and audit log]
    Admin --> ORM
    OTP --> ORM
    Auth --> ORM[SQLAlchemy]
    ORM --> DB[(SQLite users, recovery codes, files, shares and audit logs)]
    Dashboard --> Owner[Check ownership or active download grant]
    Dashboard -->|Owner only| Shares[Grant or revoke access]
    Shares --> ORM
    Owner --> Crypto[AES-256-GCM in memory]
    Crypto -->|Wrapped key and metadata| ORM
    Crypto -->|Ciphertext and tag| Storage[Storage interface]
    Storage --> Local[Local encrypted folder]
    Storage --> S3[Private S3 prefix]
    Storage --> Crypto
    Crypto -->|Verified download only| Browser
    Flask -->|Signed session cookie| Browser
```

## Database schema

```mermaid
erDiagram
    USERS ||--o{ FILES : owns
    USERS ||--o{ RECOVERY_CODES : holds
    USERS ||--o| MFA_OPTIONS : configures
    USERS ||--o{ FILE_SHARES : receives
    FILES ||--o{ FILE_SHARES : permits
    RECOVERY_CODES {
        int user_id PK, FK
        blob digest PK
    }
    FILE_SHARES {
        string file_id PK, FK
        int recipient_id PK, FK
        int expires_at
    }
    USERS o|--o{ AUDIT_LOGS : actor
    USERS o|--o{ AUDIT_LOGS : target
    MFA_OPTIONS {
        int user_id PK, FK
        boolean email_enabled
        string phone
        blob credential_id UK
        blob public_key
        int sign_count
        string challenge
        blob code_digest
        int next_send
    }
    USERS {
        int id PK
        string username UK
        string email UK
        string password_hash
        int failed_attempts
        int locked_until
        blob totp_encrypted
        int last_totp_step
        string role
        boolean enabled
        int session_version
    }
    FILES {
        string id PK
        int owner_id FK
        string filename
        int size
        blob file_nonce
        blob key_nonce UK
        blob wrapped_key
        string backend
    }
    AUDIT_LOGS {
        int id PK
        datetime occurred_at
        string event
        int actor_id FK
        int target_id FK
        string file_id
    }
```

The users table stores lowercase usernames and email addresses, Argon2id hashes with salts, role, account status and session version. Password, OTP and recovery failures share the same count. Failure five starts a timed lock. After expiry a new failure starts a new batch at one. Successful MFA or an explicit admin unlock resets the counter. Existing verified sessions remain active during a login lockout.

The recovery_codes table contains unused digests. The file_shares table allows one deadline per file and recipient, in Unix seconds. Audit events include recovery_issued, recovery_used, recovery_failure, share_granted, share_denied, share_revoked, shared_download and file_access_denied. Expiry is evaluated on requests without a scheduled job. A denied download after expiry is logged as file_access_denied.

The audit_logs table records UTC timestamps and event names for successful sign-ins, failures, lockouts, file actions, integrity errors, denied access and administration. Actor and target are optional user IDs. Unknown logins and CLI promotions have no signed-in actor. File UUIDs survive record deletion. Audit entries exclude filenames, passwords, OTPs, secrets, keys and request bodies. A download event means the server verified the content and prepared the response. It cannot prove the browser saved it.

The nullable totp_encrypted BLOB stores a 12-byte random nonce followed by AES-256-GCM ciphertext and tag. The user ID is authenticated as associated data. The nullable last_totp_step integer tracks the most recently accepted 30-second interval. A null step means enrollment is incomplete. A conditional database update accepts each step once, including the enrollment code. See [RFC 6238, section 5.2](https://www.rfc-editor.org/rfc/rfc6238#section-5.2).

### File schema and storage

| files column | Purpose |
|---|---|
| id | Random UUIDv4 primary key created before encryption |
| owner_id | Indexed reference to users.id |
| filename, size | Sanitized download name and plaintext byte count |
| file_nonce | Random 12-byte nonce for the file |
| key_nonce | Independent 12-byte nonce, unique in the table |
| wrapped_key | Encrypted 32-byte file key with its 16-byte authentication tag |
| backend | local or s3, selected at upload time |

Each upload gets its own AES-256 key. The file and wrapped key both authenticate the UUID, owner ID, size and filename as associated data, with separate labels. Only ciphertext and its tag go to `storage/encrypted/<uuid>.enc` or S3 at `encrypted/<uuid>.enc`. The original name never determines the storage path. The file service authorizes access by verified user ID and file ID. Download authenticates both layers completely before constructing an attachment. See the [cryptography AES-GCM reference](https://cryptography.io/en/latest/hazmat/primitives/aead/#cryptography.hazmat.primitives.ciphers.aead.AESGCM).

STORAGE_BACKEND defaults to local and selects new uploads only. Earlier local files remain accessible after switching to S3. Keep S3_BUCKET, S3_REGION and credentials available when switching back if you still need S3 files. See the [AWS setup and IAM policy](docs/S3.md).

## Configuration and limitations

- TOTP_ENCRYPTION_KEY is an independent 32-byte random key encoded as 64 hex characters. Back it up privately. Replacing it makes existing authenticator secrets unreadable. Recovery codes do not recover encryption keys. Anyone with the password before first enrollment can register an authenticator. Treat the QR code as a secret.

- Keep .env private. SECRET_KEY signs session cookies and protects CSRF tokens. The setup command generates a random key. The cookie contains a user ID and session metadata. A signed cookie is readable by its holder.
- SESSION_COOKIE_SECURE defaults to true. The local .env template explicitly sets it to false for HTTP. Remove that override for HTTPS. Cookies use HttpOnly and SameSite=Lax. SESSION_MINUTES and LOCKOUT_MINUTES each default to 15. Existing process environment variables take precedence over .env.
- This demo uses the Flask development server and SQLite. Bootstrap styling comes from a CDN. Someone who knows a username can trigger a temporary lockout. Logging out clears the current browser cookie. An independently copied cookie can remain valid until expiration or account-wide revocation.
- Encryption happens on the server. Anyone controlling the server and the file master key could decrypt stored files. SQLite metadata, including file names and sizes, is readable.
- FILE_MASTER_KEY is a separate random 32-byte key stored as 64 hexadecimal characters. Keep the keys outside version control and back them up securely.
- The app replaces Flask's default upload spool with a bounded RAM buffer before parsing multipart forms. The request allows an additional 64 KiB for multipart framing. Each concurrent upload or download needs memory for several buffers. External proxy buffering, operating system paging and client downloads are outside the app's control.
- SQLite and the filesystem cannot share one transaction. The app rolls back failed writes, removes partial ciphertext and compensates for failed commits. A process crash, power loss or a second failure during cleanup can still require manual recovery. Keep consistent backups.

- Audit records are stored in the same SQLite database and can be changed by a database operator. An outage can prevent event recording. S3 timeouts can leave the remote outcome uncertain. Reconcile storage and metadata after a serious failure.

## Future scope

Add verified email and secure device replacement, rate limits, individual session revocation, managed key rotation, off-server audit retention and automatic storage reconciliation. For deployment, use HTTPS, a production WSGI server, a managed database and tested backup restoration. Consider client-side encryption if the server must never see plaintext.

For background on cookie options and authentication failures, see [Flask security guidance](https://flask.palletsprojects.com/en/stable/web-security/) and the [OWASP authentication guide](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html).

## Feedback

Tried the demo? [Open an issue](https://github.com/vighs08/secure-cloud-storage/issues) with your OS, Python version, steps to reproduce and expected behavior. Keep credentials, QR codes, private files and sensitive security reports out of public issues.
