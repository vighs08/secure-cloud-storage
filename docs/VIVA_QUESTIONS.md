# 15 viva questions and short answers

1. **What problem does this project solve?** It limits downloads to authenticated owners and authorized recipients and detects changes to encrypted content.

2. **Why AES-256-GCM?** It encrypts with a 256-bit key and produces an authentication tag that detects changes.

3. **What is envelope encryption?** A random file key encrypts each document. A separate master key encrypts that file key.

4. **Why use two nonces?** File encryption and key wrapping are separate operations. Each uses a fresh nonce. Reusing a nonce with the same GCM key can compromise security.

5. **How do you detect swapped files?** Both encryption layers authenticate the UUID, owner ID, size and sanitized name. A record mismatch causes authentication to fail.

6. **Why verify before sending bytes?** A failed tag means the application cannot trust the content. The server checks the whole file before building the download response.

7. **Why hash passwords but encrypt TOTP secrets?** Argon2id can verify a password without recovering it. The server needs the original TOTP secret to calculate valid codes.

8. **How do recovery codes work?** After a correct password, one of ten random codes can replace the login OTP. The server stores only hashes and atomically removes the matching hash on use. Replacing the set requires the password again and a fresh authenticator OTP.

9. **How does TOTP prevent replay?** The phone and server calculate a code from a shared secret and time. A conditional update accepts only a newer time step than the last successful one.

10. **Why share the failure counter?** A correct password must not erase second-factor failures. Five combined password, OTP or recovery failures trigger a temporary lock.

11. **How do you revoke an active session?** Disabling increments the account's session version. The next request rejects any cookie with the old version, even after re-enabling.

12. **How does temporary sharing work for users and admins?** Only the owner grants or revokes access. The server matches the signed-in recipient, file ID and deadline on each download. Admins follow the same rules. Revocation cannot recall copies already saved.

13. **How do you avoid plaintext temporary uploads?** The multipart parser uses a bounded memory buffer. The storage interface only receives encrypted bytes.

14. **What changes when switching to S3?** New uploads use private S3 objects. Existing records keep their backend. The application checks public access settings before each S3 operation.

15. **What if storage succeeds but the database commit fails?** The application rolls back and removes the new encrypted object. A crash or second failure may still require reconciliation from backups.
