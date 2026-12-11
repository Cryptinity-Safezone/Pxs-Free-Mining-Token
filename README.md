# PXS Coin — Supabase-ready Node.js app

## Included
- Existing single-page PXS Coin frontend, now placed in `public/index.html`.
- Reference-matched PXS registration artwork, dashboard hero artwork, and optimized official coin logo in `public/assets/`.
- Node.js backend with an optional Supabase-backed API mode.
- Existing SQLite API retained as a local compatibility mode if Supabase environment variables are absent.
- Render blueprint and `.env.example`.

## Supabase production mode

Set all four variables in the hosting provider's private environment settings:

| Variable | Value |
|---|---|
| `SUPABASE_URL` | Your Supabase project URL |
| `SUPABASE_PUBLISHABLE_KEY` | The active publishable key |
| `SUPABASE_SECRET_KEY` | Your private `sb_secret_...` key |
| `APP_URL` | The exact deployed website URL, e.g. `https://your-app.onrender.com` |

**Never** add the secret key to `public/index.html`, a `NEXT_PUBLIC_` variable, Git, or chat.

The app uses Supabase Auth for signup/login/password recovery and the `pxs_coin` schema for profile, wallet, mining-session and daily-reward data. Mining start/claim and daily rewards call the existing authenticated database RPC functions.

## Supabase dashboard checklist before production

1. In **Authentication → URL Configuration**, set Site URL to the deployed `APP_URL`.
2. Add the deployed `APP_URL` (and local development URL if needed) to Redirect URLs.
3. Ensure Email provider is enabled and email confirmations are configured. Configure a production SMTP provider before public launch; Supabase's default email service is rate-limited.
4. Ensure `pxs_coin` is listed under **API → Exposed schemas**.
5. Keep the `sb_secret_...` key only in Render's private environment variables.
6. Verify the `handle_new_auth_user` trigger is enabled and the three RPCs exist:
   `pxs_coin.start_mining()`, `pxs_coin.claim_mining()`, `pxs_coin.claim_daily_reward()`.

## Deploy to Render

1. Push this folder to a private GitHub repository.
2. In Render, create a **Web Service** from that repository.
3. Render can use `render.yaml`, or set Build Command `npm install` and Start Command `npm start`.
4. Add the four environment variables above in Render. Do not paste the secret into source files.
5. Deploy, then open the service URL.

The free Render instance may sleep when idle; choose an always-on plan for a production-facing rewards app.

## Run locally

Requires Node.js 22.13+.

```sh
cp .env.example .env
# Fill in real values locally; do not commit .env
npm start
npm test
```

The server reads environment variables from the process environment; use your shell or a local dotenv loader if you want automatic `.env` loading.

## Current limitations to resolve before public launch

- Referral bonus qualification and payout need a dedicated, atomic database function tied to verified email and mining threshold. The current referral table is created on signup, but this package does not yet pay the referral reward.
- Wallet withdrawal/transfer functionality is not implemented; balances are pre-launch reward points and have no cash value.
- Transaction history, notifications, admin dashboard and announcements are not yet wired into the frontend.
- The UI's live mining counter is an estimate; authoritative earnings are calculated by PostgreSQL when the session is claimed.
- Legacy SQLite accounts are not automatically imported into Supabase Auth. A controlled account migration is required if there are existing users.
- Verify email confirmation and password recovery end-to-end after configuring Supabase Auth redirect URLs and SMTP.
- Do not market the simulated pre-launch reward points as blockchain mining or a tradable token.
