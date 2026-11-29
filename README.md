# VPanel

VPS control panel: nodes, staff access, web console, password reset, Termius links, Google/Discord login, custom background.

## Install on a server (one command)

1. Upload this folder to a **public** GitHub repo (e.g. `youruser/vpanel`).
2. Open `install.sh`, change `YOUR_USER/vpanel` on the `REPO=` line to your repo, commit.
3. On your server, as root:

        VPanel  VPS control panel
  Status: not installed

   1) Install
   2) Update
   3) Uninstall
   4) Start      5) Stop      6) Restart
   7) Status and logs
   8) Change port / public URL
   9) Reset admin login to admin / admin
  10) Set Google / Discord login keys
   0) Exit

Choose an option: 1
Installing system packages…
✘ Set your GitHub repo first: edit REPO at the top of install.sh, or run  VPANEL_REPO=youruser/vpanel bash install.sh
Press Enter to continue…







   A menu opens: Install / Update / Uninstall / Start / Stop / Restart / Status / Change port / Reset admin / Google+Discord keys.
   Afterwards just type `vpanel` to open the menu again.

Login: **admin / admin** (change it in Settings). Allow the panel port (default 5000) in your firewall.

## Connect a node (VPS)
Panel -> All servers -> **Add node** -> enter node name + VPS IP -> copy the one command it shows -> run it on the VPS as root.
The node turns Online in a few seconds. First set **Settings -> Panel public URL** (e.g. `http://PANEL_IP:5000`) so the VPS can reach the panel.
Remove later: run the uninstall command shown in the node's setup page.

## Run without installer (local)
    pip install -r requirements.txt
    python server.py        # http://localhost:5000
    python server.py --reset-admin

## Notes
- Use HTTPS in front of the panel (Caddy/nginx) for real use, and set `TRUST_PROXY=1`. Node tokens travel over the panel URL.
- Google/Discord: redirect URI `<panel url>/auth/google/callback` and `/auth/discord/callback`; set keys from the menu (option 10).
- `host = demo` with "Advanced" adds a simulated server for testing.
