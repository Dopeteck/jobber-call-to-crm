const JOBBER_API = "https://api.getjobber.com/api/graphql";
const JOBBER_TOKEN_URL = "https://api.getjobber.com/api/oauth/token";
const CALLBACK_URL = "https://jobber-oauth-callback.adegunwa3.workers.dev/callback";
const API_VERSION = "2025-04-16";
const TOKEN_KEY = "jobber:tokens:default";

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    try {
      if (request.method === "GET" && url.pathname === "/health") {
        return json({ ok: true, service: "jobber-call-to-crm", version: "0.1.0" });
      }

      if (request.method === "GET" && url.pathname === "/connect") {
        requireConfig(env, ["JOBBER_CLIENT_ID", "JOBBER_CLIENT_SECRET", "JOBBER_TOKEN_ENCRYPTION_KEY"]);
        const state = randomString(32);
        const verifier = randomString(48);
        const challenge = await sha256url(verifier);
        await env.JOBBER_KV.put(`oauth:state:${state}`, verifier, { expirationTtl: 600 });

        const authorize = new URL("https://api.getjobber.com/api/oauth/authorize");
        authorize.searchParams.set("response_type", "code");
        authorize.searchParams.set("client_id", env.JOBBER_CLIENT_ID);
        authorize.searchParams.set("redirect_uri", CALLBACK_URL);
        authorize.searchParams.set("state", state);
        authorize.searchParams.set("code_challenge", challenge);
        authorize.searchParams.set("code_challenge_method", "S256");
        return Response.redirect(authorize.toString(), 302);
      }

      if (request.method === "GET" && url.pathname === "/callback") {
        requireConfig(env, ["JOBBER_CLIENT_ID", "JOBBER_CLIENT_SECRET", "JOBBER_TOKEN_ENCRYPTION_KEY"]);
        const code = url.searchParams.get("code");
        const state = url.searchParams.get("state");
        const oauthError = url.searchParams.get("error");
        if (oauthError) return htmlPage("Authorization not completed", "Jobber returned an authorization error. You can close this page.");
        if (!code || !state) return json({ error: "Missing OAuth code or state." }, 400);

        const verifier = await env.JOBBER_KV.get(`oauth:state:${state}`);
        if (!verifier) return json({ error: "Invalid or expired OAuth state. Start again at /connect." }, 400);
        await env.JOBBER_KV.delete(`oauth:state:${state}`);

        const body = new URLSearchParams({
          client_id: env.JOBBER_CLIENT_ID,
          client_secret: env.JOBBER_CLIENT_SECRET,
          grant_type: "authorization_code",
          code,
          redirect_uri: CALLBACK_URL,
          code_verifier: verifier
        });
        const tokenResponse = await fetch(JOBBER_TOKEN_URL, {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json" },
          body
        });
        const tokenData = await tokenResponse.json().catch(() => ({}));
        if (!tokenResponse.ok || !tokenData.access_token || !tokenData.refresh_token) {
          console.error("Jobber token exchange failed:", tokenResponse.status);
          return json({ error: "Jobber token exchange failed. Check app credentials, callback URL, and OAuth settings." }, 502);
        }
        await saveTokens(env, tokenData);
        return htmlPage("Jobber connected", "Authorization succeeded. Your Jobber connection is stored. You can close this page.");
      }

      if (request.method === "GET" && url.pathname === "/verify") {
        // Read-only connection check. Keep the response minimal and rate-limit public checks.
        const lastCheck = await env.JOBBER_KV.get("verify:last-check");
        if (lastCheck && Date.now() - Number(lastCheck) < 15000) {
          return json({ checked: false, message: "Please wait before checking again." }, 429);
        }
        await env.JOBBER_KV.put("verify:last-check", String(Date.now()), { expirationTtl: 60 });
        try {
          const token = await getValidAccessToken(env);
          const result = await jobberGraphQL(token, `query AccountCheck { account { id name } }`);
          if (result.errors?.length || !result.data?.account?.id) {
            console.error("Jobber verification query returned GraphQL errors or no account.");
            return json({ checked: true, connected: false, api: "error" }, 502);
          }
          return json({ checked: true, connected: true, api: "ok" });
        } catch (error) {
          console.error("Jobber verification failed:", error?.message || "unknown error");
          return json({ checked: true, connected: false, api: "error" }, 502);
        }
      }

      if (request.method === "GET" && url.pathname === "/schema-check") {
        // Public, rate-limited schema metadata only; no account/customer records are returned.
        const lastCheck = await env.JOBBER_KV.get("schema:last-check");
        if (lastCheck && Date.now() - Number(lastCheck) < 15000) {
          return json({ checked: false, message: "Please wait before checking again." }, 429);
        }
        await env.JOBBER_KV.put("schema:last-check", String(Date.now()), { expirationTtl: 60 });
        const token = await getValidAccessToken(env);
        const introspection = `
          query IntegrationSchema {
            __schema {
              queryType {
                fields {
                  name
                  args {
                    name
                    type { kind name ofType { kind name ofType { kind name ofType { kind name } } } }
                  }
                }
              }
              mutationType {
                fields {
                  name
                  args {
                    name
                    type { kind name ofType { kind name ofType { kind name ofType { kind name } } } }
                  }
                }
              }
              types {
                name
                kind
                enumValues { name }
                inputFields {
                  name
                  type { kind name ofType { kind name ofType { kind name ofType { kind name } } } }
                }
              }
            }
          }
        `;
        const result = await jobberGraphQL(token, introspection);
        if (result.errors?.length || !result.data?.__schema) {
          console.error("Jobber schema introspection failed.");
          return json({
            checked: true,
            schemaAvailable: false,
            error: "Schema inspection was not available.",
            schemaErrors: (result.errors || []).map(error => error.message).slice(0, 5)
          }, 502);
        }
        const schema = result.data.__schema;
        const wantedQueries = new Set(["clients", "client"]);
        const wantedMutations = new Set(["clientCreate", "requestCreate"]);
        const queryFields = schema.queryType.fields.filter(field => wantedQueries.has(field.name));
        const mutationFields = schema.mutationType.fields.filter(field => wantedMutations.has(field.name));
        const typeMap = new Map(schema.types.map(type => [type.name, type]));
        const referenced = new Set();
        const collectNames = (type) => {
          if (!type) return;
          if (type.name) referenced.add(type.name);
          if (type.ofType) collectNames(type.ofType);
        };
        [...queryFields, ...mutationFields].forEach(field => field.args.forEach(arg => collectNames(arg.type)));
        const queue = [...referenced];
        const visited = new Set();
        const typeLabel = (type) => {
          if (!type) return "Unknown";
          if (type.kind === "NON_NULL") return `${typeLabel(type.ofType)}!`;
          if (type.kind === "LIST") return `[${typeLabel(type.ofType)}]`;
          return type.name || "Unknown";
        };
        const inputTypes = [];
        while (queue.length) {
          const typeName = queue.shift();
          if (visited.has(typeName)) continue;
          visited.add(typeName);
          const type = typeMap.get(typeName);
          if (!type || !["INPUT_OBJECT", "ENUM"].includes(type.kind)) continue;
          inputTypes.push({
            name: type.name,
            kind: type.kind,
            fields: (type.inputFields || []).map(field => ({ name: field.name, type: typeLabel(field.type) })),
            enumValues: (type.enumValues || []).map(value => value.name)
          });
          for (const field of type.inputFields || []) {
            collectNames(field.type);
            for (const name of referenced) {
              if (!visited.has(name) && !queue.includes(name)) queue.push(name);
            }
          }
        }
        const summarizeRootFields = fields => fields.map(field => ({
          name: field.name,
          args: field.args.map(arg => ({ name: arg.name, type: typeLabel(arg.type) }))
        }));
        return json({
          checked: true,
          schemaAvailable: true,
          queryFields: summarizeRootFields(queryFields),
          mutationFields: summarizeRootFields(mutationFields),
          inputTypes
        });
      }

      if (request.method === "POST" &&
          (url.pathname === "/webhook/call-lead/preview" || url.pathname === "/webhook/call-lead")) {
        requireWebhook(request, env);
        const contentLength = Number(request.headers.get("Content-Length") || 0);
        if (contentLength > 20000) return json({ error: "Payload is too large." }, 413);
        let payload;
        try {
          payload = await request.json();
        } catch {
          return json({ error: "Request body must be valid JSON." }, 400);
        }
        const lead = normalizeLead(payload);
        if (lead.error) return json({ error: lead.error }, 422);

        const token = await getValidAccessToken(env);
        const match = await findJobberClient(token, lead);
        if (url.pathname.endsWith("/preview")) {
          return json({
            valid: true,
            matchedExistingCustomer: Boolean(match),
            matchedBy: match?.matchedBy || null,
            customer: match?.client ? {
              id: match.client.id,
              firstName: match.client.firstName,
              lastName: match.client.lastName
            } : null,
            wouldCreateCustomer: !match,
            wouldCreateRequest: true,
            note: "Preview only. No Jobber records were created or changed."
          });
        }

        const idempotencyKey = request.headers.get("Idempotency-Key") || lead.externalCallId;
        if (!idempotencyKey || idempotencyKey.length < 8 || idempotencyKey.length > 128) {
          return json({ error: "Provide an Idempotency-Key header or externalCallId between 8 and 128 characters." }, 400);
        }
        const keyHash = await sha256url(idempotencyKey);
        const resultKey = `lead:result:${keyHash}`;
        const customerKey = `lead:customer:${keyHash}`;
        const lockKey = `lead:lock:${keyHash}`;
        const previous = await env.JOBBER_KV.get(resultKey);
        if (previous) return json({ ...JSON.parse(previous), idempotentReplay: true });
        if (await env.JOBBER_KV.get(lockKey)) {
          return json({ error: "This lead is already being processed. Retry shortly with the same idempotency key." }, 409);
        }

        await env.JOBBER_KV.put(lockKey, "1", { expirationTtl: 180 });
        try {
          let customerRecord = await env.JOBBER_KV.get(customerKey);
          let customer;
          let createdCustomer = false;
          if (customerRecord) {
            customer = JSON.parse(customerRecord);
          } else if (match?.client) {
            customer = match.client;
          } else {
            const clientInput = {
              firstName: lead.firstName,
              lastName: lead.lastName,
              sourceAttribution: { sourceText: "AI Call Agent" }
            };
            if (lead.phone) {
              clientInput.phones = [{ description: "MAIN", number: lead.phone, primary: true, smsAllowed: false }];
            }
            if (lead.email) {
              clientInput.emails = [{ description: "MAIN", address: lead.email, primary: true }];
            }
            const created = await jobberGraphQL(token, `
              mutation CreateCallLeadClient($input: ClientCreateInput!) {
                clientCreate(input: $input) {
                  client { id firstName lastName jobberWebUri }
                  userErrors { message path }
                }
              }
            `, { input: clientInput });
            if (created.errors?.length) {
              return json({ error: "Jobber rejected the customer creation request.", details: created.errors.map(e => e.message) }, 502);
            }
            const payload = created.data?.clientCreate;
            if (payload?.userErrors?.length || !payload?.client?.id) {
              return json({ error: "Jobber could not create the customer.", details: (payload?.userErrors || []).map(e => ({ message: e.message, path: e.path })) }, 422);
            }
            customer = payload.client;
            createdCustomer = true;
          }

          await env.JOBBER_KV.put(customerKey, JSON.stringify(customer), { expirationTtl: 86400 });
          const requestInput = {
            clientId: customer.id,
            title: `Call enquiry: ${lead.serviceRequested}`,
            leadSource: "AI Call Agent",
            requestDetails: {
              form: {
                sections: [{
                  label: "Call details",
                  items: [
                    { label: "Service requested", answerText: lead.serviceRequested },
                    { label: "Call outcome", answerText: lead.callOutcome },
                    { label: "Call summary", answerText: lead.callSummary }
                  ]
                }]
              }
            }
          };
          const createdRequest = await jobberGraphQL(token, `
            mutation CreateCallLeadRequest($input: RequestCreateInput!) {
              requestCreate(input: $input) {
                request { id title requestStatus jobberWebUri client { id } }
                userErrors { message path }
              }
            }
          `, { input: requestInput });
          if (createdRequest.errors?.length) {
            return json({
              error: "Jobber rejected the service request creation.",
              customerId: customer.id,
              customerCreated: createdCustomer,
              details: createdRequest.errors.map(e => e.message)
            }, 502);
          }
          const requestPayload = createdRequest.data?.requestCreate;
          if (requestPayload?.userErrors?.length || !requestPayload?.request?.id) {
            return json({
              error: "The customer was identified, but Jobber could not create the service request.",
              customerId: customer.id,
              customerCreated: createdCustomer,
              details: (requestPayload?.userErrors || []).map(e => ({ message: e.message, path: e.path }))
            }, 422);
          }

          const response = {
            success: true,
            customerCreated: createdCustomer,
            customerId: customer.id,
            customerUrl: customer.jobberWebUri || null,
            requestId: requestPayload.request.id,
            requestUrl: requestPayload.request.jobberWebUri || null,
            requestTitle: requestPayload.request.title,
            matchedExistingCustomer: Boolean(match?.client),
            source: "AI Call Agent"
          };
          await env.JOBBER_KV.put(resultKey, JSON.stringify(response), { expirationTtl: 86400 });
          await env.JOBBER_KV.delete(customerKey);
          return json(response, 201);
        } finally {
          await env.JOBBER_KV.delete(lockKey);
        }
      }

      if (request.method === "GET" && url.pathname === "/account") {
        requireAdmin(request, env);
        const token = await getValidAccessToken(env);
        const result = await jobberGraphQL(token, `query AccountCheck { account { id name } }`);
        if (result.errors?.length) return json({ error: "Jobber account query failed.", details: result.errors.map(e => e.message) }, 502);
        return json({ connected: true, account: result.data?.account ?? null });
      }

      return json({ error: "Not found." }, 404);
    } catch (error) {
      if (error instanceof Response) return error;
      console.error("Worker request failed:", error?.message || "unknown error");
      return json({ error: "Request failed. Check Worker logs for details." }, 500);
    }
  }
};

function requireWebhook(request, env) {
  requireConfig(env, ["CALL_LEAD_WEBHOOK_KEY"]);
  const supplied = request.headers.get("Authorization") || "";
  if (supplied !== `Bearer ${env.CALL_LEAD_WEBHOOK_KEY}`) {
    throw new Response("Unauthorized", { status: 401 });
  }
}

function normalizeLead(payload) {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    return { error: "Payload must be a JSON object." };
  }
  const callerName = String(payload.callerName || "").trim().replace(/\\s+/g, " ");
  const nameParts = callerName.split(" ").filter(Boolean);
  if (nameParts.length < 2) return { error: "callerName must include a first and last name." };
  const phoneRaw = String(payload.phone || "").trim();
  const phone = phoneRaw ? phoneRaw.replace(/[^\\d+]/g, "") : "";
  if (phone && (!/^\\+?\\d{7,15}$/.test(phone) || (phone.match(/\\+/g) || []).length > 1 || (phone.includes("+") && !phone.startsWith("+")))) {
    return { error: "phone must contain 7–15 digits and may start with +." };
  }
  const email = String(payload.email || "").trim().toLowerCase();
  if (email && !/^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(email)) {
    return { error: "email is not valid." };
  }
  if (!phone && !email) return { error: "Provide at least a phone number or email address." };
  const serviceRequested = String(payload.serviceRequested || "").trim();
  if (!serviceRequested || serviceRequested.length > 300) return { error: "serviceRequested is required and must be 300 characters or fewer." };
  const callOutcome = String(payload.callOutcome || "Not specified").trim().slice(0, 200);
  const callSummary = String(payload.callSummary || "No call summary provided.").trim().slice(0, 2000);
  return {
    firstName: nameParts.slice(0, -1).join(" "),
    lastName: nameParts[nameParts.length - 1],
    phone: phone || null,
    email: email || null,
    serviceRequested,
    callOutcome,
    callSummary,
    externalCallId: String(payload.externalCallId || "").trim()
  };
}

async function findJobberClient(accessToken, lead) {
  const search = async (term, field) => {
    const result = await jobberGraphQL(accessToken, `
      query FindCallLeadCustomer($term: String!) {
        clients(first: 10, searchTerm: $term, searchFields: [${field}]) {
          nodes { id firstName lastName phone email defaultPhones defaultEmails jobberWebUri }
        }
      }
    `, { term });
    if (result.errors?.length) throw new Error("Jobber customer lookup failed.");
    return result.data?.clients?.nodes || [];
  };

  if (lead.phone) {
    const clients = await search(lead.phone, "PHONES");
    const match = clients.find(client =>
      [client.phone, ...(client.defaultPhones || [])].some(value => normalizePhoneForMatch(value) === normalizePhoneForMatch(lead.phone))
    );
    if (match) return { client: match, matchedBy: "phone" };
  }
  if (lead.email) {
    const clients = await search(lead.email, "EMAILS");
    const match = clients.find(client =>
      [client.email, ...(client.defaultEmails || [])].some(value => String(value || "").trim().toLowerCase() === lead.email)
    );
    if (match) return { client: match, matchedBy: "email" };
  }
  return null;
}

function normalizePhoneForMatch(value) {
  return String(value || "").replace(/\\D/g, "");
}

function requireConfig(env, names) {
  const missing = names.filter(name => !env[name]);
  if (missing.length) throw new Error(`Missing configuration: ${missing.join(", ")}`);
}

function requireAdmin(request, env) {
  requireConfig(env, ["JOBBER_ADMIN_KEY"]);
  const supplied = request.headers.get("Authorization") || "";
  if (supplied !== `Bearer ${env.JOBBER_ADMIN_KEY}`) {
    throw new Response("Unauthorized", { status: 401 });
  }
}

function randomString(bytes) {
  const data = crypto.getRandomValues(new Uint8Array(bytes));
  return b64url(data);
}

function b64url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

async function sha256url(value) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return b64url(new Uint8Array(digest));
}

async function encryptionKey(env) {
  requireConfig(env, ["JOBBER_TOKEN_ENCRYPTION_KEY"]);
  const raw = Uint8Array.from(atob(env.JOBBER_TOKEN_ENCRYPTION_KEY), c => c.charCodeAt(0));
  if (raw.length !== 32) throw new Error("JOBBER_TOKEN_ENCRYPTION_KEY must be a base64-encoded 32-byte key.");
  return crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
}

async function encryptJson(env, value) {
  const key = await encryptionKey(env);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plaintext = new TextEncoder().encode(JSON.stringify(value));
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plaintext);
  return JSON.stringify({ iv: b64url(iv), data: b64url(new Uint8Array(ciphertext)) });
}

async function decryptJson(env, encrypted) {
  const record = JSON.parse(encrypted);
  const key = await encryptionKey(env);
  const iv = Uint8Array.from(atob(record.iv.replace(/-/g, "+").replace(/_/g, "/") + "==".slice((record.iv.length + 2) % 4)), c => c.charCodeAt(0));
  const data = Uint8Array.from(atob(record.data.replace(/-/g, "+").replace(/_/g, "/") + "==".slice((record.data.length + 2) % 4)), c => c.charCodeAt(0));
  const plaintext = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, data);
  return JSON.parse(new TextDecoder().decode(plaintext));
}

async function saveTokens(env, tokenData) {
  const now = Date.now();
  const record = {
    access_token: tokenData.access_token,
    refresh_token: tokenData.refresh_token,
    expires_at: now + (Number(tokenData.expires_in) || 3600) * 1000,
    token_type: tokenData.token_type || "Bearer"
  };
  await env.JOBBER_KV.put(TOKEN_KEY, await encryptJson(env, record));
}

async function getValidAccessToken(env) {
  const stored = await env.JOBBER_KV.get(TOKEN_KEY);
  if (!stored) throw new Error("Jobber is not connected. Visit /connect first.");
  const tokens = await decryptJson(env, stored);
  if (tokens.expires_at > Date.now() + 120000) return tokens.access_token;

  const body = new URLSearchParams({
    client_id: env.JOBBER_CLIENT_ID,
    client_secret: env.JOBBER_CLIENT_SECRET,
    grant_type: "refresh_token",
    refresh_token: tokens.refresh_token
  });
  const response = await fetch(JOBBER_TOKEN_URL, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json" },
    body
  });
  const refreshed = await response.json().catch(() => ({}));
  if (!response.ok || !refreshed.access_token || !refreshed.refresh_token) {
    console.error("Jobber token refresh failed:", response.status);
    throw new Error("Jobber authorization expired. Reconnect at /connect.");
  }
  // Jobber rotates refresh tokens: persist the newly returned token immediately.
  await saveTokens(env, refreshed);
  return refreshed.access_token;
}

async function jobberGraphQL(accessToken, query, variables = {}) {
  const response = await fetch(JOBBER_API, {
    method: "POST",
    headers: {
      "Authorization": `Bearer ${accessToken}`,
      "Content-Type": "application/json",
      "X-JOBBER-GRAPHQL-VERSION": API_VERSION
    },
    body: JSON.stringify({ query, variables })
  });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(`Jobber API returned HTTP ${response.status}`);
  return payload;
}

function json(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" }
  });
}

function htmlPage(title, message) {
  return new Response(`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>${title}</title><body style="font:16px system-ui;max-width:620px;margin:12vh auto;padding:24px;color:#172033"><h1>${title}</h1><p>${message}</p></body></html>`, {
    headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" }
  });
}
