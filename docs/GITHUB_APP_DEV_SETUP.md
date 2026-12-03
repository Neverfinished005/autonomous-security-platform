# GitHub App: development setup (Option A, your own account)

For the live test of tasks 012/019 on a private `autosp-test` repo you own. Production/design-partner
setup is in `docs/design-partner-setup.md`; permissions and events below match it exactly.

## 1. Test repository
1. Create a private repo `autosp-test` under your account. Tell Claude Code the URL; it pushes a copy
   of `testapps/sqli_app` there.
2. Settings -> Branches (or Rulesets) for `main`: require a pull request, require 1 approval.
   Optional: require status checks (the `autosp verification` check run).

## 2. Public URL for webhooks (smee)
1. Go to https://smee.io, click **Start a new channel**, copy the URL (`https://smee.io/<id>`).
2. Install the client once: `npm install -g smee-client`
3. Whenever the webhook service runs, keep this open in its own PowerShell window:
   ```
   smee --url https://smee.io/<id> --target http://localhost:8080/github/webhook
   ```
   Port 8080 and path `/github/webhook` are the service defaults (`python -m autosp serve --port N`
   changes the port; update the smee target to match).

## 3. Register the App (your account: Settings -> Developer settings -> GitHub Apps -> New)
- Name: `autosp-dev-<unique>`; Homepage URL: the repo URL.
- Webhook: **Active**; URL: your smee URL; secret: a long random string, e.g. in PowerShell
  `-join ((48..57)+(97..122) | Get-Random -Count 40 | % {[char]$_})`
- Repository permissions (exactly these, nothing else; never Administration):

  | Permission | Level |
  |---|---|
  | Contents | Read & write |
  | Pull requests | Read & write |
  | Checks | Read & write |
  | Metadata | Read-only |

- Subscribe to events: **Pull request**, **Pull request review**, **Check run**.
- Where can it be installed: **Only on this account**. Create it.
- Note the **App ID**. Generate a **private key**; move the `.pem` outside the repo, e.g.
  `C:\Users\jaymi\secrets\autosp-dev.pem`.
- Bot login: your App's slug followed by `[bot]` (e.g. `autosp-dev-xyz[bot]`), shown on the App page.

## 4. Install and hand over
1. App page -> **Install App** -> your account -> **Only select repositories** -> `autosp-test`.
2. The URL ends in `/installations/<number>`: that is the installation id. Tell Claude Code the number
   (not a secret); it is mapped to your tenant in the database (`github_installations`), not put in
   `.env`.
3. Add to `.env` (git-ignored; real environment variables override it):
   ```
   AUTOSP_GITHUB_APP_ID=<app id>
   AUTOSP_GITHUB_PRIVATE_KEY_PATH=C:\Users\jaymi\secrets\autosp-dev.pem
   AUTOSP_GITHUB_WEBHOOK_SECRET=<webhook secret>
   AUTOSP_GITHUB_BOT_LOGIN=<app-slug>[bot]
   ```
   Tell Claude Code it is done without pasting any values.

## 5. Check everything, then run the webhook service
```
python -m autosp doctor           # PASS/FAIL/SKIP per item; never prints values
```
Service and smee together (reads SMEE_URL from the environment or .env; installs nothing):
```
powershell -ExecutionPolicy Bypass -File scripts\dev-webhook.ps1 -Port 8080
```
Service only:
```
python -m autosp serve            # binds 127.0.0.1:8080, Ctrl+C for a clean shutdown
```
It needs `AUTOSP_DATABASE_URL`, `AUTOSP_GITHUB_WEBHOOK_SECRET` and `AUTOSP_GITHUB_BOT_LOGIN`. It logs
only delivery id, event and outcome, never secrets or payloads.

## 6. Dashboard sign-in (optional, Task 052)

1. In the App's settings, under **Callback URL**, add `http://127.0.0.1:8787/auth/callback`
   (or your `AUTOSP_DASHBOARD_URL` plus `/auth/callback`).
2. Copy the **Client ID** (not the App ID), then **Generate a new client secret**.
3. Put them in `.env` yourself: `AUTOSP_GITHUB_CLIENT_ID`, `AUTOSP_GITHUB_CLIENT_SECRET`, and
   `AUTOSP_DASHBOARD_URL` if people open the dashboard at another address. Never commit the secret.
4. Map the installation to the tenant if it is not mapped yet:
   `python -m autosp tenant map-installation --tenant <uuid> --installation <id>`.
5. Restart `python -m autosp dashboard --tenant <uuid>`; it prints the callback URL it expects.

Anyone with read, write or admin access to any repository in a mapped installation can then read
that tenant's whole dashboard. Over a network, put the dashboard behind HTTPS.
