
import {
  randomBytes,
  createHash,
  createCipheriv,
  createDecipheriv
} from "node:crypto";

const COOKIE_NAME = "coop_session";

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
  const [ivText, tagText, dataText] = value.split(".");

  if (!ivText || !tagText || !dataText) {
    throw new Error("Invalid session.");
  }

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

function readCookie(request, name) {
  const cookies = request.headers.get("cookie") || "";

  const item = cookies
    .split(";")
    .map(part => part.trim())
    .find(part => part.startsWith(name + "="));

  return item ? item.slice(name.length + 1) : null;
}

function json(data, status = 200, extraHeaders = {}) {
  return Response.json(data, {
    status,
    headers: {
      "Cache-Control": "no-store",
      ...extraHeaders
    }
  });
}

function cookie(value, maxAge) {
  return `${COOKIE_NAME}=${value}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${maxAge}`;
}

export default {
  async fetch(request) {
    const clientId = process.env.DERIV_CLIENT_ID;
    const redirectUri = process.env.DERIV_REDIRECT_URI;

    if (!clientId || !redirectUri || !process.env.SESSION_SECRET) {
      return json({
        error: "Server authentication settings are missing."
      }, 500);
    }

    const url = new URL(request.url);
    const action = url.searchParams.get("action");

    try {
      // Start Deriv OAuth login
      if (request.method === "GET" && action === "start") {
        const verifier = randomBytes(32).toString("base64url");
        const state = randomBytes(32).toString("base64url");

        const challenge = createHash("sha256")
          .update(verifier)
          .digest("base64url");

        const authUrl = new URL(
          "https://auth.deriv.com/oauth2/auth"
        );

        authUrl.searchParams.set("response_type", "code");
        authUrl.searchParams.set("client_id", clientId);
        authUrl.searchParams.set("redirect_uri", redirectUri);
        authUrl.searchParams.set("scope", "trade");
        authUrl.searchParams.set("state", state);
        authUrl.searchParams.set("code_challenge", challenge);
        authUrl.searchParams.set("code_challenge_method", "S256");

        const session = encrypt({
          verifier,
          state,
          expiresAt: Date.now() + 10 * 60 * 1000
        });

        return new Response(null, {
          status: 302,
          headers: {
            Location: authUrl.toString(),
            "Set-Cookie": cookie(session, 600),
            "Cache-Control": "no-store"
          }
        });
      }

      // Check whether the user has an active login
      if (request.method === "GET" && action === "status") {
        const saved = readCookie(request, COOKIE_NAME);

        if (!saved) {
          return json({ authenticated: false });
        }

        const session = decrypt(saved);

        if (
          !session.accessToken ||
          !session.expiresAt ||
          session.expiresAt <= Date.now()
        ) {
          return json({ authenticated: false });
        }

        return json({
          authenticated: true,
          expiresAt: session.expiresAt
        });
      }

      // Handle the authorization code sent by the homepage
      if (request.method === "POST") {
        const origin = request.headers.get("origin");

        if (origin && new URL(origin).origin !== url.origin) {
          return json({ error: "Invalid request origin." }, 403);
        }

        const saved = readCookie(request, COOKIE_NAME);

        if (!saved) {
          return json({
            error: "Login session expired. Please try again."
          }, 400);
        }

        const session = decrypt(saved);
        const body = await request.json();

        if (
          !body.code ||
          !body.state ||
          body.state !== session.state ||
          session.expiresAt <= Date.now()
        ) {
          return json({
            error: "Login verification failed. Please try again."
          }, 400);
        }

        const tokenResponse = await fetch(
          "https://auth.deriv.com/oauth2/token",
          {
            method: "POST",
            headers: {
              "Content-Type": "application/x-www-form-urlencoded"
            },
            body: new URLSearchParams({
              grant_type: "authorization_code",
              client_id: clientId,
              code: body.code,
              code_verifier: session.verifier,
              redirect_uri: redirectUri
            })
          }
        );

        const tokenData = await tokenResponse.json();

        if (!tokenResponse.ok || !tokenData.access_token) {
          return json({
            error: "Deriv authorization failed. Please try logging in again."
          }, 400);
        }

        const lifetime = Number(tokenData.expires_in);

        if (!Number.isFinite(lifetime) || lifetime <= 0) {
          return json({
            error: "Deriv returned an invalid token lifetime."
          }, 502);
        }

        const expiresAt = Date.now() + lifetime * 1000;

        const authenticatedSession = encrypt({
          accessToken: tokenData.access_token,
          expiresAt
        });

        return json(
          {
            success: true,
            authenticated: true,
            expiresAt
          },
          200,
          {
            "Set-Cookie": cookie(
              authenticatedSession,
              Math.min(lifetime, 2592000)
            )
          }
        );
      }

      return json({ error: "Method not allowed." }, 405);

    } catch (error) {
      return json({
        error: "Authentication service error. Check server settings."
      }, 500);
    }
  }
};

