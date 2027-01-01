# Redline Dusk

## Run it on your computer
1. Install Node.js 18 or newer.
2. In this folder run `node server.js` (nothing to install).
3. Open http://localhost:3000. To try multiplayer, open a second window.

## Put it online (Render)
1. Make a GitHub repo and upload everything here, keeping `public/index.html` inside `public`.
2. On render.com choose New, then Web Service, and pick the repo.
3. Build command: `npm install`. Start command: `node server.js`.

**Accounts and saves are stored in `data/users.json`.** On Render's free plan that file is wiped whenever
the service restarts, redeploys or goes to sleep. To keep accounts, use a paid instance with a persistent
disk and set the `DATA_DIR` environment variable to the disk's folder, or move the data to a database.
Never upload `data/` to GitHub.

## Multiplayer
- One player creates a queue and becomes host. Others see it in the list and join.
- The host picks the map and can start early; bots fill empty seats. It starts by itself at 10.
- Keep the game tab visible during a race. The host's browser also drives the bots.
- Race results come from each player's browser, so a determined cheater can fake them.

## Accounts
- Passwords are stored as salted scrypt hashes. There is no password reset.
- "Don't forget me on this device" keeps you logged in and skips the captcha there.
- The captcha stops casual spam, not a determined bot.
