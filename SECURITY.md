# Security Policy

NetSentinel captures network traffic, extracts credentials from unencrypted
protocols, and runs with Administrator/root privileges. Bugs in it have real
consequences, so please report them privately rather than opening a public issue.

## Reporting a vulnerability

Use GitHub's private reporting:
**[Report a vulnerability](https://github.com/jamesccupps/NetSentinel/security/advisories/new)**

Please include the affected version, what an attacker would need (local user,
same LAN, ability to send traffic), reproduction steps, and the impact you
believe it has. A proof of concept helps but is not required.

Expect an acknowledgement within a week. Please give a fix a reasonable window
before publishing details.

## Scope

In scope:

- Privilege escalation from an unprivileged local user (NetSentinel runs elevated)
- Remote code execution or crashes triggered by crafted network traffic
- Disclosure of captured credentials or the forensics vault to unintended parties
- Detection bypasses that are reachable by an attacker on the monitored network

Out of scope:

- False positives and false negatives in detection rules — open a normal issue
- The default machine-derived vault key. This is documented, intentional, and
  explicitly **not** a confidentiality boundary; see below.

## What the forensics vault does and does not protect

`~/.netsentinel/data/forensics/credentials.enc` is encrypted with Fernet
(AES-128-CBC + HMAC-SHA256), not AES-256.

By default the key is derived from hostname + username. That ties the file to
one machine but is **not secret** — anyone holding the file can usually
reproduce it. It protects against casual inspection of a copied file and
nothing more.

For actual confidentiality, set a passphrase:

```json
{"forensics": {"vault_passphrase": "..."}}
```

which switches key derivation to scrypt over a random salt. Without the
passphrase the vault cannot be opened.

Since v1.5.0 only **masked** credential values are stored by default. Full
plaintext secrets are retained only if you set
`forensics.store_raw_credentials` to `true`.

## What the dashboard's session does and does not protect

The browser dashboard (`http://127.0.0.1:8737/`) opens only through a link
NetSentinel itself opens: **Open in Browser**, the tray's **Open dashboard**, or
the link `--headless` prints to its console. The link sets an `HttpOnly`,
`SameSite=Strict` cookie for that browser, and its page hands the browser a
token once, which a script keeps in the browser's storage for this address and
port; both last for the life of that NetSentinel process. The page needs the
cookie, and every API route except `/health` and `/api/metrics` (counters only),
and every control, needs the cookie and the token, sent in a header. A download
made by address (an export, an alert's capture) uses a ticket that works once,
within a minute.

That keeps other programs on the computer, of any account and without
Administrator rights, from reading alerts and captured findings or using the
controls of a process that runs elevated, and keeps web pages from driving it.
A browser sends a cookie to every port on `127.0.0.1`, so another local server
your browser visits gets the cookie, but not the token: no cookie setting
scopes it to one port, and the browser's storage is per port. It does not
protect against a program that can already read your browser's data or act as
Administrator. Since v1.17.0 the dashboard opens only from NetSentinel; since
the version after 1.19.2 the cookie alone no longer opens it, and
`/api/session` no longer hands out the token.

## Operating NetSentinel safely

- It runs elevated: it asks for Administrator when it starts. Treat it as
  privileged software.
- Keep `NetSentinel.exe` in a folder only administrators can write, such as
  Program Files. NetSentinel holds its own exe while it runs and starts an
  update only as it was checked, but in a folder your ordinary programs can
  write (Downloads, a Scoop folder in your profile), one of them could
  replace the exe before you next start it. Start with Windows makes its
  sign-in task only for an exe in Program Files, since Windows would start
  that file elevated with nobody looking; from anywhere else it offers to copy
  NetSentinel into `Program Files\NetSentinel` first.
- `~/.netsentinel/` holds captured credentials, alert history, your
  VirusTotal API key and, if you set up notifications, the webhook address
  and mail password. It is created `0700` with files `0600` where the platform
  supports it; on Windows, check the ACLs yourself.
- Exported PCAPs contain raw traffic, including anything sent in cleartext.
  Handle them like the sensitive artifacts they are.
- Notifications, off until you turn them on, send each serious alert's
  severity, rule, title and time to the webhook or mail server you set, and
  its addresses and description too with "Include addresses, names and the
  description". A webhook outside your network must be `https://`, and mail to
  a server outside it must be encrypted.
- Capturing traffic you are not authorised to capture may be illegal. That is
  your responsibility, not the tool's.
