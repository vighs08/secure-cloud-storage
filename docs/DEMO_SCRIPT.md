# Seven-minute demo and manual browser checklist

Use two browser profiles, one normal and one private. Keep passwords, QR codes, recovery codes, OTPs and .env off the projector. Save both sets of recovery codes privately after enrollment. Use only disposable documents. Leave STORAGE_BACKEND local for an offline storage demo.

## Before presenting

Start the app from the project folder in PowerShell.

```powershell
.\.venv\Scripts\python.exe run.py
```

Use http://localhost:5000/ in both profiles. Register a student and a separate demo_admin account. Enroll demo_admin privately first. Use an authenticator for the OTP demo or choose Passkey / Windows Hello to demonstrate device verification. In a second PowerShell window run the following.

```powershell
# Run from the cloned repository in the second window too.
.\.venv\Scripts\python.exe -m flask --app app promote-admin demo_admin
```

Sign in again as demo_admin using a fresh OTP. Keep the student in the normal window.

## Demonstration

1. **Authentication, one minute.** Explain that Argon2id checks the password. Open the dashboard in a new tab before completing MFA. Show the redirect. Complete the code privately. The server now checks the account version on protected requests.
2. **Storage, one minute.** Upload a sample file, download it and compare contents. Show `Get-ChildItem .\storage\encrypted` in PowerShell. Explain that each UUID identifies ciphertext. SQLite holds the wrapped file key and two nonces.
3. **Integrity, one minute.** Run `.\.venv\Scripts\python.exe tamper_demo.py`. Press Enter to damage the copy and again to restore it. Expect 200, 409 and 200. This isolated test has its own audit database.
4. **Authorization, one minute.** Copy the student's download URL to the admin profile. Show the 404. Open Manage accounts, disable the student, then refresh the student page. Re-enable the student and demonstrate that a new login is required.
5. **Audit, one minute.** Show actor IDs, timestamps and events. Explain how an administrator can unlock accounts without reading documents. Mention that S3 uses the same encrypted format and demonstrate mocked tests with `.\.venv\Scripts\python.exe -m pytest tests/test_s3.py -q`.

6. **Recovery, one minute.** Sign out as the student. Enter the password, expand Use a recovery code and submit a saved code privately. Sign out and try the same code after the password again. Show the rejection. Finish login with another unused code.
7. **Sharing, one minute.** As the student, share the sample with demo_admin for one minute. Refresh the admin dashboard. Download from Shared with me and show there are no controls to delete or reshare. Revoke as the student and retry the URL as the admin. Show the 404 and review the sharing and recovery events.

## Manual browser checklist

- [ ] Weak registration fails. A valid account starts as a user.
- [ ] Google Authenticator enrollment works on a physical phone. A second login omits the QR code. Reusing a code within its step fails.
- [ ] Three incorrect passwords plus two incorrect codes lock the account. Admin unlock permits a fresh login.
- [ ] A normal browser profile cannot open /admin/ or /admin/logs. An admin needs MFA.
- [ ] A 10 MiB file succeeds. A larger file returns 413. A download matches the source. Duplicate names do not overwrite each other.
- [ ] Recovery codes appear once after enrollment. Try the already used enrollment OTP with the current password and confirm replacement fails. Wait for a fresh authenticator code, enter it with the password and save the new set privately. Confirm old recovery codes fail and a new one works only once.
- [ ] Without a grant, another user and an admin cannot retrieve the student file by URL. Deletion requires confirmation and removes the correct file.
- [ ] Revoke a share and retry a saved URL. Grant one minute again, wait for expiry and confirm the same URL fails even with the old tab open.
- [ ] Disable blocks the next student request. Re-enable leaves earlier cookies invalid. Unlock alone leaves a disabled account disabled.
- [ ] Verify the action history in Audit log and confirm it contains no credentials or uploaded names.
- [ ] Optional live AWS only after separate setup. Confirm a new upload shows S3 and an existing local file still downloads. Switch back and verify both.
