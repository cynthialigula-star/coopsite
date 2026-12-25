# CoopSite

CoopSite is an independent Deriv market-monitoring and trading-workspace project.

## Currently implemented

- Static dashboard served from `index.html`.
- Public Deriv WebSocket connection for active Synthetic Indices and live ticks.
- Market search and selection.
- Tick history display for the selected market.
- Deriv OAuth 2.0 Authorization Code flow with PKCE in `api/auth.mjs`.
- Encrypted, HttpOnly, Secure, SameSite=Lax session cookie.

## Not yet implemented

The dashboard's analyzer, scanner, manual trader, bulk trader, Matches bot, and Rise & Fall bot are currently placeholders. The current backend verifies Deriv login but does not yet expose authenticated account data, create trading WebSocket sessions, request proposals, or place/monitor contracts. Do not treat the project as a live trading bot.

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
