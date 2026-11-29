# VPanel

    pip install -r requirements.txt
    python server.py        # open http://localhost:5000

First account you register = Owner. Host `demo` adds a simulated server so you can try everything.

## Real servers
Needs `paramiko` (in requirements.txt). Add VPS -> IP, user, password or private key. Passwords/keys are stored encrypted (key in `.secret`).
Connect button gives the `ssh` command and an `ssh://` link that opens in Termius. Change Password runs `chpasswd` on the server.

## Google / Discord login
Set env vars before starting, redirect URI = `http://localhost:5000/auth/google/callback` (or `/auth/discord/callback`):

    GOOGLE_CLIENT_ID=... GOOGLE_CLIENT_SECRET=... DISCORD_CLIENT_ID=... DISCORD_CLIENT_SECRET=... python server.py

Google: console.cloud.google.com > APIs & Services > Credentials > OAuth client (Web).
Discord: discord.com/developers/applications > OAuth2.
For a public domain also set `BASE_URL=https://panel.example.com` and run behind HTTPS.
