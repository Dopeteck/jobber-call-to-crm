# Call-to-CRM: Jobber Integration

A portfolio project that connects AI call-agent intake to Jobber. It uses a real Jobber developer test account and the Jobber GraphQL API to identify or create customers and create linked service requests from structured call summaries.

**Status:** OAuth connection and live GraphQL access verified. Authenticated lead intake and customer/request workflow implemented. No paid voice or telephony service is required; call-agent payloads can be simulated.

## Architecture

- **Make.com:** receives or transforms call-agent events and sends normalized lead data to the webhook (integration stage).
- **Cloudflare Worker:** authenticated webhook, OAuth callback, token refresh, Jobber API requests, validation and idempotency.
- **Cloudflare KV:** one-time OAuth state, encrypted OAuth tokens, idempotency results and retry state.
- **Jobber GraphQL API:** customer lookup/creation and service-request creation.
- **Simulated call-agent payloads:** used for development and demo testing.

## Current endpoints

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | Public service health check; does not expose credentials. |
| GET | `/connect` | Starts OAuth authorization using state and PKCE S256. |
| GET | `/callback` | Validates one-time state, exchanges the code, and stores encrypted tokens. |
| GET | `/verify` | Rate-limited, read-only live Jobber GraphQL connection check. |
| GET | `/schema-check` | Rate-limited, read-only inspection of relevant Jobber GraphQL schema. |
| GET | `/account` | Makes a live Jobber GraphQL account query; requires an admin bearer key. |
| POST | `/webhook/call-lead/preview` | Authenticated validation and customer-match preview; does not create records. |
| POST | `/webhook/call-lead` | Authenticated customer lookup/creation and linked service-request creation. |

## Lead payload

The webhook accepts JSON with these fields:

```json
{
  "callerName": "Jordan Taylor",
  "phone": "+12025550123",
  "email": "jordan@example.com",
  "serviceRequested": "Lawn maintenance",
  "callOutcome": "Qualified lead",
  "callSummary": "Caller requested a lawn maintenance estimate.",
  "externalCallId": "call-demo-2026-0001"
}
```

- `callerName` must contain a first and last name.
- At least one of `phone` or `email` is required.
- `serviceRequested` is required.
- `callOutcome` and `callSummary` have safe defaults if omitted.
- Phone and email are normalized before lookup.
- Customer lookup searches Jobber by phone first, then email.
- New customers are created with the supplied contact details.
- A service request is created and linked using the Jobber customer ID. The service requested, call outcome and summary are recorded in the request form details.
- Use a unique `Idempotency-Key` header for each call event. Alternatively, provide `externalCallId` in the JSON payload. Results are retained for 24 hours to make retries safer.

## Calling the webhook

Set `CALL_LEAD_WEBHOOK_KEY` as a Cloudflare Worker secret. Send it in the Authorization header; never put it in a URL or commit it to GitHub.

Preview (read-only):

```bash
curl -X POST "https://jobber-oauth-callback.adegunwa3.workers.dev/webhook/call-lead/preview" \
  -H "Authorization: Bearer YOUR_CALL_LEAD_WEBHOOK_KEY" \
  -H "Content-Type: application/json" \
  -d '{"callerName":"Jordan Taylor","phone":"+12025550123","serviceRequested":"Lawn maintenance","callOutcome":"Qualified lead","callSummary":"Caller requested an estimate."}'
```

Create or match a customer and create the linked request:

```bash
curl -X POST "https://jobber-oauth-callback.adegunwa3.workers.dev/webhook/call-lead" \
  -H "Authorization: Bearer YOUR_CALL_LEAD_WEBHOOK_KEY" \
  -H "Idempotency-Key: call-demo-2026-0001" \
  -H "Content-Type: application/json" \
  -d '{"callerName":"Jordan Taylor","phone":"+12025550123","serviceRequested":"Lawn maintenance","callOutcome":"Qualified lead","callSummary":"Caller requested an estimate."}'
```

The preview endpoint does not write to Jobber. The live endpoint creates records, so use clearly marked dummy data in the developer test account during testing.

## Required Cloudflare configuration

The Worker must have the KV binding `JOBBER_KV` pointing to the namespace in `wrangler.toml`.

Set these in **Cloudflare Worker → Settings → Variables and Secrets**. Do not commit secrets or paste them into chat.

| Name | Type | Purpose |
|---|---|---|
| `JOBBER_CLIENT_ID` | Variable | Client ID from the Jobber Developer Center. |
| `JOBBER_CLIENT_SECRET` | Secret | Client secret from the Jobber Developer Center. |
| `JOBBER_TOKEN_ENCRYPTION_KEY` | Secret | Base64-encoded 32-byte key used for AES-256-GCM token encryption. |
| `JOBBER_ADMIN_KEY` | Secret | Random private key required to call `/account`. |
| `CALL_LEAD_WEBHOOK_KEY` | Secret | Independent bearer key required by both lead webhook endpoints. |

Generate independent random values for the encryption and admin keys. In PowerShell, run this twice:

```powershell
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
$bytes = New-Object byte[] 32
$rng.GetBytes($bytes)
[Convert]::ToBase64String($bytes)
$rng.Dispose()
```

Use one output for `JOBBER_TOKEN_ENCRYPTION_KEY`. Use a separate random value for `JOBBER_ADMIN_KEY` and `CALL_LEAD_WEBHOOK_KEY`. Store them only as Cloudflare secrets.

## Jobber app settings

Configure the Jobber app with:

- Callback URL: `https://jobber-oauth-callback.adegunwa3.workers.dev/callback`
- Scopes: Clients Read + Write; Requests Read + Write.
- Keep refresh-token rotation enabled.
- No other scopes are needed for the current milestone.

The callback URL in the Worker source must exactly match the URL registered in Jobber.

## Deployment

Cloudflare Workers Builds is connected to this repository's `main` branch and deploys with `npx wrangler deploy`.

## Security and reliability notes

- OAuth state is random, stored for 10 minutes, validated once, and deleted on use.
- PKCE S256 is used for the authorization-code flow.
- Access and refresh tokens are encrypted with AES-GCM before being written to KV.
- The refresh-token record is overwritten immediately after a successful refresh-token rotation.
- The account endpoint is protected by a bearer key.
- Lead webhooks require a separate bearer key.
- Idempotency results and partial customer state are retained for 24 hours to make retries safer. KV-based locking is best-effort and is not a substitute for a transactional queue under high concurrency.
- Tokens, client secrets, and bearer credentials are never returned by the Worker.
- This is a portfolio prototype, not a production-certified integration. Before multi-customer production use, add per-tenant token isolation, durable atomic idempotency/locking, refresh concurrency control, audit logging, alerting, and formal security review.

## Roadmap

- [x] Create public project repository.
- [x] Implement OAuth state + PKCE callback flow.
- [x] Encrypt tokens before KV storage.
- [x] Add refresh-token rotation handling.
- [x] Configure Jobber credentials and complete live OAuth test.
- [x] Confirm live Jobber account query.
- [x] Inspect the live Jobber customer/request GraphQL schema.
- [x] Add authenticated call-agent webhook intake.
- [x] Find or create Jobber customers using phone/email matching.
- [x] Create a Jobber request associated with the customer.
- [x] Add payload validation, idempotency and retry handling.
- [ ] Add the webhook secret in Cloudflare and run read-only preview tests.
- [ ] Run an approved dummy customer/request creation test.
- [ ] Connect Make.com HTTP modules to the webhook.
- [ ] Add test payloads, demo recording, and setup walkthrough.
