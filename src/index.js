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
