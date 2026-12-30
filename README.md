# Call-to-CRM: Jobber Integration

A portfolio project that connects simulated AI call-agent intake to Jobber. The first milestone implements a real Jobber OAuth connection and a protected account verification endpoint. The next milestone adds customer matching/creation and service-request creation from normalized call payloads.

**Status:** OAuth foundation in progress. No real phone calls or paid voice/telephony services are required for the demo.

## Architecture

- Cloudflare Worker: OAuth callback and API gateway.
- Cloudflare KV: one-time OAuth state and encrypted token record.
- Jobber GraphQL API: account verification now; customer/request operations in the next milestone.
- Simulated call-agent payloads: planned for the webhook milestone.

## Current endpoints

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | Public service health check; does not expose credentials. |
| GET | `/connect` | Starts OAuth authorization using state and PKCE S256. |
| GET | `/callback` | Validates one-time state, exchanges the code, and stores encrypted tokens. |
| GET | `/account` | Makes a live Jobber GraphQL account query; requires an admin bearer key. |

## Required Cloudflare configuration

The Worker must have the KV binding `JOBBER_KV` pointing to the namespace in `wrangler.toml`.

Set these in **Cloudflare Worker → Settings → Variables and Secrets**. Do not commit secrets or paste them into chat.

| Name | Type | Purpose |
|---|---|---|
| `JOBBER_CLIENT_ID` | Variable | Client ID from the Jobber Developer Center. |
| `JOBBER_CLIENT_SECRET` | Secret | Client secret from the Jobber Developer Center. |
| `JOBBER_TOKEN_ENCRYPTION_KEY` | Secret | Base64-encoded 32-byte key used for AES-256-GCM token encryption. |
| `JOBBER_ADMIN_KEY` | Secret | Random private key required to call `/account`. |

Generate independent random values for the encryption and admin keys. In PowerShell, run this twice:

```powershell
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
$bytes = New-Object byte[] 32
$rng.GetBytes($bytes)
[Convert]::ToBase64String($bytes)
$rng.Dispose()
```

Use one output for `JOBBER_TOKEN_ENCRYPTION_KEY`. The other can be used as `JOBBER_ADMIN_KEY` (or generate a separate long random string). Store them only as Cloudflare secrets.

## Jobber app settings

Configure the Jobber app with:

- Callback URL: `https://jobber-oauth-callback.adegunwa3.workers.dev/callback`
- Scopes: Clients Read + Write; Requests Read + Write.
- Keep refresh-token rotation enabled.
- No other scopes are needed for the current milestone.

The callback URL in the Worker source must exactly match the URL registered in Jobber.

## Deployment

Cloudflare Workers Builds is connected to this repository's `main` branch and deploys with `npx wrangler deploy`.

## Connect and verify

1. Deploy the Worker with the KV binding and all four variables/secrets configured.
2. Open `https://jobber-oauth-callback.adegunwa3.workers.dev/health` and confirm the JSON health response.
3. Open `https://jobber-oauth-callback.adegunwa3.workers.dev/connect` and authorize the Jobber test account.
4. After the callback reports success, call the protected account endpoint:

```bash
curl -H "Authorization: Bearer YOUR_JOBBER_ADMIN_KEY" \
  https://jobber-oauth-callback.adegunwa3.workers.dev/account
```

Do not put the admin key in a browser URL or commit it to the repository.

## Security notes

- OAuth state is random, stored for 10 minutes, validated once, and deleted on use.
- PKCE S256 is used for the authorization-code flow.
- Access and refresh tokens are encrypted with AES-GCM before being written to KV.
- The refresh-token record is overwritten immediately after a successful refresh-token rotation.
- The account endpoint is protected by a bearer key.
- Tokens, client secrets, and admin credentials are never returned by the Worker.
- This is a portfolio prototype, not a production-certified integration. Before multi-customer production use, add per-tenant token isolation, refresh concurrency control, audit logging, alerting, and formal security review.

## Roadmap

- [x] Create public project repository.
- [x] Implement OAuth state + PKCE callback flow.
- [x] Encrypt tokens before KV storage.
- [x] Add refresh-token rotation handling.
- [ ] Configure Jobber credentials and complete live OAuth test.
- [ ] Confirm live Jobber account query.
- [ ] Add normalized call-agent webhook intake.
- [ ] Find or create Jobber customers using phone/email matching.
- [ ] Create a Jobber request associated with the customer.
- [ ] Add idempotency, validation, retry handling, and structured logs.
- [ ] Add test payloads, demo recording, and setup walkthrough.
