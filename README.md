# CoopSite

CoopSite is an independent Deriv market-monitoring and trading-workspace project.

## Currently implemented

- Static dashboard served from `index.html`.
- Public Deriv WebSocket connection for active Synthetic Indices and live ticks.
- Market search and selection.
- Tick history display for the selected market.
- Deriv OAuth 2.0 Authorization Code flow with PKCE in `api/auth.mjs`.
- Encrypted, HttpOnly, Secure, SameSite=Lax session cookie.
- Secure Deriv Options account listing for the authenticated user.
- Account-specific OTP generation and authenticated WebSocket connections for verified demo and real accounts.
- Live account balance streaming.
- One-minute Rise/Fall proposal preview for demo accounts.
- Manually confirmed DEMO purchase flow with a maximum stake of USD 0.50.
- Contract status monitoring and open-position recovery through the account portfolio after reconnect.

## Not yet implemented

The analyzer, scanner, bulk trader, Matches bot, and Rise & Fall bot remain placeholders. REAL-account contract purchases are deliberately disabled. The DEMO purchase flow is newly implemented and still requires hands-on validation against a Deriv demo account, including proposal acceptance, purchase response, portfolio recovery, settlement updates, reconnects, and timeout/rejection cases. Do not treat the project as a production-ready trading bot.

## Required Vercel environment variables

Set these for the Production environment:

- `DERIV_CLIENT_ID`: OAuth application ID from Deriv.
- `DERIV_REDIRECT_URI`: Exact HTTPS redirect URI registered in the Deriv OAuth application.
- `SESSION_SECRET`: Random secret of at least 32 characters. Keep it private.

The redirect URI must match exactly in the Deriv application settings and Vercel.

## Deployment

The project is deployed on Vercel from the `main` branch. It currently uses a static HTML entry point and a Vercel Node.js function at `api/auth.mjs`.

## Safety

Real-money trading must remain disabled until account selection, authenticated WebSocket setup, proposal validation, trade execution, loss limits, duplicate-order protection, and demo-account testing have all been implemented and verified.
