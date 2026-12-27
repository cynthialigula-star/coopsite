import {
  randomBytes,
  createHash,
  createCipheriv,
  createDecipheriv
} from "node:crypto";

const COOKIE_NAME = "coop_session";
const COOKIE_BASE = `${COOKIE_NAME}=; HttpOnly; Secure; SameSite=Lax; Path=/`;

function getKey() {
  const secret = process.env.SESSION_SECRET;
  if (!secret || secret.length < 32) {
    throw new Error("SESSION_SECRET must be at least 32 characters.");
  }
  return createHash("sha256").update(secret).digest();
}

function encrypt(data) {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", getKey(), iv);
  const encrypted = Buffer.concat([
    cipher.update(JSON.stringify(data), "utf8"),
    cipher.final()
  ]);
  return [
    iv.toString("base64url"),
    cipher.getAuthTag().toString("base64url"),
    encrypted.toString("base64url")
  ].join(".");
}

function decrypt(value) {
  const [ivText, tagText, dataText] = String(value || "").split(".");
  if (!ivText || !tagText || !dataText) throw new Error("Invalid session.");
  const decipher = createDecipheriv(
    "aes-256-gcm",
    getKey(),
    Buffer.from(ivText, "base64url")
  );
  decipher.setAuthTag(Buffer.from(tagText, "base64url"));
  const decrypted = Buffer.concat([
    decipher.update(Buffer.from(dataText, "base64url")),
    decipher.final()
  ]);
  return JSON.parse(decrypted.toString("utf8"));
}

function readCookie(req, name) {
  const cookies = req.headers.cookie || "";
  const item = cookies.split(";").map(x => x.trim())
    .find(x => x.startsWith(name + "="));
  return item ? decodeURIComponent(item.slice(name.length + 1)) : null;
}

function sendJson(res, status, data, headers = {}) {
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Cache-Control", "no-store");
  for (const [key, value] of Object.entries(headers)) res.setHeader(key, value);
  res.end(JSON.stringify(data));
}

function setSessionCookie(value, maxAge) {
  return `${COOKIE_NAME}=${encodeURIComponent(value)}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${maxAge}`;
}

async function readBody(req) {
  let raw = "";
  for await (const chunk of req) raw += chunk;
  if (raw.length > 16384) throw new Error("Request body too large.");
  return raw ? JSON.parse(raw) : {};
}

export default async function handler(req, res) {
  const clientId = process.env.DERIV_CLIENT_ID;
  const redirectUri = process.env.DERIV_REDIRECT_URI;
  if (!clientId || !redirectUri || !process.env.SESSION_SECRET) {
    return sendJson(res, 500, {
      error: "Server authentication settings are missing. Check Vercel environment variables."
    });
  }

  const url = new URL(req.url, `https://${req.headers.host || "localhost"}`);
  const action = url.searchParams.get("action");

  try {
    if (req.method === "GET" && action === "start") {
      const verifier = randomBytes(32).toString("base64url");
      const state = randomBytes(32).toString("base64url");
      const challenge = createHash("sha256").update(verifier).digest("base64url");
      const authUrl = new URL("https://auth.deriv.com/oauth2/auth");
      authUrl.searchParams.set("response_type", "code");
      authUrl.searchParams.set("client_id", clientId);
      authUrl.searchParams.set("redirect_uri", redirectUri);
      authUrl.searchParams.set("scope", "trade");
      authUrl.searchParams.set("state", state);
      authUrl.searchParams.set("code_challenge", challenge);
      authUrl.searchParams.set("code_challenge_method", "S256");
      const session = encrypt({ verifier, state, expiresAt: Date.now() + 10 * 60 * 1000 });
      res.statusCode = 302;
      res.setHeader("Location", authUrl.toString());
      res.setHeader("Set-Cookie", setSessionCookie(session, 600));
      res.setHeader("Cache-Control", "no-store");
      return res.end();
    }

    if (req.method === "GET" && action === "status") {
      const saved = readCookie(req, COOKIE_NAME);
      if (!saved) return sendJson(res, 200, { authenticated: false });
      const session = decrypt(saved);
      if (!session.accessToken || !session.expiresAt || session.expiresAt <= Date.now()) {
        return sendJson(res, 200, { authenticated: false }, {
          "Set-Cookie": `${COOKIE_BASE}; Max-Age=0`
        });
      }
      return sendJson(res, 200, {
        authenticated: true,
        expiresAt: session.expiresAt
      });
    }

    if (req.method === "GET" && action === "accounts") {
      const saved = readCookie(req, COOKIE_NAME);
      if (!saved) return sendJson(res, 401, { error: "Please connect your Deriv account first." });
      const session = decrypt(saved);
      if (!session.accessToken || !session.expiresAt || session.expiresAt <= Date.now()) {
        return sendJson(res, 401, { error: "Your Deriv session has expired. Please reconnect." }, {
          "Set-Cookie": `${COOKIE_BASE}; Max-Age=0`
        });
      }

      const accountsResponse = await fetch("https://api.derivws.com/trading/v1/options/accounts", {
        method: "GET",
        headers: {
          "Authorization": `Bearer ${session.accessToken}`,
          "Accept": "application/json"
        },
        signal: AbortSignal.timeout(10000)
      });
      const accountsData = await accountsResponse.json();
      if (!accountsResponse.ok) {
        const status = accountsResponse.status === 401 ? 401 :
          accountsResponse.status === 403 ? 403 : 502;
        return sendJson(res, status, {
          error: status === 401
            ? "Deriv rejected the saved session. Please reconnect."
            : status === 403
              ? "Deriv did not grant permission to read account details."
              : "Could not retrieve Deriv accounts. Please try again."
        });
      }
      return sendJson(res, 200, { success: true, data: accountsData.data ?? [] });
    }


    if (req.method === "POST" && action === "otp") {
      const origin = req.headers.origin;
      const requestOrigin = `https://${req.headers.host}`;
      if (origin && new URL(origin).origin !== new URL(requestOrigin).origin) {
        return sendJson(res, 403, { error: "Invalid request origin." });
      }
      const saved = readCookie(req, COOKIE_NAME);
      if (!saved) return sendJson(res, 401, { error: "Please connect your Deriv account first." });
      const session = decrypt(saved);
      if (!session.accessToken || !session.expiresAt || session.expiresAt <= Date.now()) {
        return sendJson(res, 401, { error: "Your Deriv session has expired. Please reconnect." }, {
          "Set-Cookie": `${COOKIE_BASE}; Max-Age=0`
        });
      }
      const body = await readBody(req);
      const accountId = String(body.account_id || "").trim();
      if (!/^[A-Z0-9_-]{4,64}$/i.test(accountId)) {
        return sendJson(res, 400, { error: "Choose a valid Deriv Options account." });
      }
      const accountResponse = await fetch("https://api.derivws.com/trading/v1/options/accounts", {
        headers: { "Authorization": `Bearer ${session.accessToken}`, "Accept": "application/json" },
        signal: AbortSignal.timeout(10000)
      });
      const accountPayload = await accountResponse.json();
      if (!accountResponse.ok) return sendJson(res, 502, { error: "Could not verify the selected Deriv account." });
      const rawAccounts = accountPayload.data;
      const accounts = Array.isArray(rawAccounts) ? rawAccounts :
        (rawAccounts && Array.isArray(rawAccounts.accounts) ? rawAccounts.accounts :
        (rawAccounts && typeof rawAccounts === "object" ? [rawAccounts] : []));
      const selected = accounts.find(item => item && item.account_id === accountId);
      if (!selected) {
        return sendJson(res, 403, { error: "The selected account does not belong to your authenticated Deriv session." });
      }
      const accountType = String(selected.account_type || "").toLowerCase();
      if (!["demo", "real"].includes(accountType)) {
        return sendJson(res, 403, { error: "Only verified Deriv demo or real Options accounts can be connected." });
      }
      const otpResponse = await fetch(
        `https://api.derivws.com/trading/v1/options/accounts/${encodeURIComponent(accountId)}/otp`,
        {
          method: "POST",
          headers: { "Authorization": `Bearer ${session.accessToken}`, "Accept": "application/json" },
          signal: AbortSignal.timeout(10000)
        }
      );
      const otpPayload = await otpResponse.json();
      const wsUrl = otpPayload && otpPayload.data && otpPayload.data.url;
      const expectedWsPath = `/trading/v1/options/ws/${accountType}`;
      let validWsUrl = false;
      try {
        const parsedWsUrl = new URL(wsUrl);
        validWsUrl = parsedWsUrl.protocol === "wss:" &&
          parsedWsUrl.hostname === "api.derivws.com" &&
          parsedWsUrl.pathname === expectedWsPath &&
          Boolean(parsedWsUrl.searchParams.get("otp"));
      } catch {}
      if (!otpResponse.ok || !validWsUrl) {
        return sendJson(res, 502, { error: "Deriv could not create the expected secure account connection. Please try again." });
      }
      return sendJson(res, 200, { success: true, url: wsUrl, account_type: accountType });
    }

    if (req.method === "POST") {
      const origin = req.headers.origin;
      const requestOrigin = `https://${req.headers.host}`;
      if (origin && new URL(origin).origin !== new URL(requestOrigin).origin) {
        return sendJson(res, 403, { error: "Invalid request origin." });
      }

      const saved = readCookie(req, COOKIE_NAME);
      if (!saved) return sendJson(res, 400, {
        error: "Login session expired. Please try again."
      });

      const session = decrypt(saved);
      const body = await readBody(req);
      if (!body.code || !body.state || body.state !== session.state ||
          !session.expiresAt || session.expiresAt <= Date.now()) {
        return sendJson(res, 400, {
          error: "Login verification failed. Please try again."
        });
      }

      const tokenResponse = await fetch("https://auth.deriv.com/oauth2/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          client_id: clientId,
          code: body.code,
          code_verifier: session.verifier,
          redirect_uri: redirectUri
        })
      });
      const tokenData = await tokenResponse.json();
      if (!tokenResponse.ok || !tokenData.access_token) {
        return sendJson(res, 400, {
          error: "Deriv authorization failed. Please try logging in again."
        });
      }
      const lifetime = Number(tokenData.expires_in);
      if (!Number.isFinite(lifetime) || lifetime <= 0) {
        return sendJson(res, 502, { error: "Deriv returned an invalid token lifetime." });
      }
      const expiresAt = Date.now() + lifetime * 1000;
      const authenticatedSession = encrypt({
        accessToken: tokenData.access_token,
        expiresAt
      });
      return sendJson(res, 200, {
        success: true,
        authenticated: true,
        expiresAt
      }, {
        "Set-Cookie": setSessionCookie(authenticatedSession, Math.min(lifetime, 2592000))
      });
    }

    res.setHeader("Allow", "GET, POST");
    return sendJson(res, 405, { error: "Method not allowed." });
  } catch {
    return sendJson(res, 500, {
      error: "Authentication service error. Check server settings."
    });
  }
}
