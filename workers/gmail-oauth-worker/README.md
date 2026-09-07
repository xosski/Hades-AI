# Gmail OAuth Worker for Amp

This single-user Cloudflare Worker gives the project-local Amp plugin read-only Gmail access. Google credentials and OAuth tokens remain in Cloudflare secrets/KV; they are never passed to Amp tools.

## 1. Configure Google

1. Create or select a Google Cloud project.
2. Enable the **Gmail API**.
3. Configure the OAuth consent screen. While the app is in testing, add the mailbox as a test user.
4. Create a **Web application** OAuth client.
5. After deploying the Worker, add `https://<worker-host>/oauth/callback` as an authorized redirect URI.

The Worker requests only `gmail.readonly`, `openid`, and `email`. Public multi-user use of Gmail scopes may require Google verification; this implementation intentionally supports one connected mailbox.

## 2. Configure and deploy Cloudflare

```powershell
cd workers/gmail-oauth-worker
npm install
npx wrangler kv namespace create GMAIL_TOKENS
npx wrangler kv namespace create GMAIL_TOKENS --preview
```

Put the returned IDs in `wrangler.toml`, then create four Worker secrets:

```powershell
npx wrangler secret put GOOGLE_CLIENT_ID
npx wrangler secret put GOOGLE_CLIENT_SECRET
npx wrangler secret put WORKER_API_TOKEN
npx wrangler secret put TOKEN_ENCRYPTION_KEY
npm run deploy
```

Use independent random values for the API token and encryption key. Generate them without placing them in shell history:

```powershell
python -c "import base64,secrets; print(base64.b64encode(secrets.token_bytes(32)).decode())"
```

## 3. Configure Amp

Set these variables in the environment that starts Amp:

```powershell
$env:GMAIL_WORKER_URL = 'https://<worker-host>'
$env:GMAIL_WORKER_API_TOKEN = '<same random API token stored in the Worker>'
amp
```

Run **Gmail: Connect Gmail** from Amp's command palette and complete Google's consent page. The agent can then call:

- `gmail_connection_status`
- `gmail_search`
- `gmail_read_message`

For local Worker development, copy `.dev.vars.example` to `.dev.vars`, fill it with development-only values, and run `npm run dev`. Never commit `.dev.vars`.
