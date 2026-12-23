#!/usr/bin/env python3
"""KYGnus Mattermost Web GUI — full GUI management for mmctl.
https://kygnus.github.io | kygnus.co@proton.me
Licensed under MIT. See LICENSE."""
import json, os, re, secrets, shlex, shutil, subprocess, time, socket
from pathlib import Path
from urllib.parse import urlparse
from flask import Flask, abort, redirect, render_template_string, request, session

# --------------------------------------------------------------------------- #
# Configuration (all via environment variables)
# --------------------------------------------------------------------------- #
BASE = Path(__file__).resolve().parent
MMCTL = os.getenv("MMCTL") or next((str(p) for p in (BASE / "mmctl", BASE / "bin/mmctl")
        if p.is_file()), shutil.which("mmctl"))
LOCAL = os.getenv("MMCTL_LOCAL") == "1"
PASSWORD = os.getenv("WEBGUI_PASSWORD") or secrets.token_urlsafe(18)
SECRET = os.getenv("WEBGUI_SECRET")
HOST = os.getenv("WEBGUI_HOST", "127.0.0.1")
PORT = int(os.getenv("WEBGUI_PORT", "8085"))
SERVICE = os.getenv("MM_SERVICE", "mattermost")
MM_CONFIG = os.getenv("MM_CONFIG", "/opt/mattermost/config/config.json")
SYSTEMD = os.path.isdir("/run/systemd/system")
RISKY = {"delete", "permanentdelete", "deactivate", "archive", "remove", "reset",
         "revoke", "purge", "disable", "demote", "stop", "restart", "set", "patch",
         "migrate", "unarchive", "restore", "activate", "enable"}

app = Flask(__name__)
if SECRET:
    app.secret_key = SECRET.encode() if isinstance(SECRET, str) else SECRET
else:
    app.secret_key = secrets.token_bytes(32)
app.config.update(SESSION_COOKIE_SAMESITE="Strict",
                  SESSION_COOKIE_HTTPONLY=True,
                  MAX_CONTENT_LENGTH=1024 * 1024)


def ensure_safe_startup():
    """Refuse to start exposed without a stable secret key."""
    if HOST not in ("127.0.0.1", "localhost", "::1") and not SECRET:
        raise SystemExit(
            "Refusing to bind on a non-local address without WEBGUI_SECRET.\n"
            "Set WEBGUI_SECRET to a long random string (e.g. `openssl rand -hex 32`),\n"
            "or run behind a reverse proxy on 127.0.0.1.")


# --------------------------------------------------------------------------- #
# mmctl helpers
# --------------------------------------------------------------------------- #
def run(args, timeout=90):
    cmd = [MMCTL] + (["--local"] if LOCAL else []) + args
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           stdin=subprocess.DEVNULL)
        return r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired:
        return 124, "", "Timed out."
    except OSError as e:
        return 127, "", str(e)


def listing(args):
    code, out, _ = run(args + ["--json"])
    if code != 0:
        return None
    try:
        m = re.search(r"^[ \t]*[\[{]", out, re.M)
        if not m:
            return None
        data = json.JSONDecoder().raw_decode(out[m.start():])[0]
    except (ValueError, AttributeError):
        return None
    return data if isinstance(data, list) else [data]


def ok(res):
    code, out, err = res
    text = "\n".join(l for l in ((err or "") + "\n" + (out or "")).splitlines()
                     if l.strip() and not l.startswith("Warning:"))
    session["flash"] = "Done." if code == 0 else "Failed: " + (text[-400:] or "unknown error")
    if code == 0:
        return True, (out or "").strip()
    return False, ((err or out) or "Command failed").strip()


def sh(cmd):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=60,
                           stdin=subprocess.DEVNULL)
        return r.returncode, (r.stdout + r.stderr).strip()
    except (OSError, subprocess.TimeoutExpired) as e:
        return 1, str(e)


def running(name):
    return sh(["systemctl", "is-active", name] if SYSTEMD else ["service", name, "status"])[0] == 0


def database():
    try:
        sql = json.loads(Path(MM_CONFIG).read_text())["SqlSettings"]
    except (OSError, ValueError, KeyError):
        sql = {}
    driver = os.getenv("MM_SQLSETTINGS_DRIVERNAME") or sql.get("DriverName", "")
    dsn = os.getenv("MM_SQLSETTINGS_DATASOURCE") or sql.get("DataSource", "")
    if driver not in ("postgres", "mysql"):
        return "Database", "config not readable", False
    try:
        if driver == "postgres":
            u = urlparse(dsn)
            host, port = u.hostname or "localhost", u.port or 5432
        else:
            m = re.search(r"@tcp\(([^:)]+):?(\d*)\)", dsn)
            host, port = (m[1], int(m[2] or 3306)) if m else ("localhost", 3306)
        socket.create_connection((host, port), 3).close()
        good = True
    except (OSError, ValueError):
        good = False
    name = "PostgreSQL" if driver == "postgres" else "MySQL"
    services = ["postgresql"] if driver == "postgres" else ["mysql", "mariadb"]
    local = "local service running" if any(map(running, services)) else "no local service running"
    return name, f"port {'reachable' if good else 'unreachable'}, {local}", good


def fmt_ts(ms):
    return time.strftime("%d %b %Y %H:%M", time.gmtime(ms / 1000)) if ms else ""


def enrich_user(u):
    return dict(
        id=u.get("id", ""), username=u.get("username", ""), email=u.get("email", ""),
        first_name=u.get("first_name", ""), last_name=u.get("last_name", ""),
        nickname=u.get("nickname", ""), position=u.get("position", ""),
        roles=u.get("roles", ""), locale=u.get("locale", ""),
        email_verified=bool(u.get("email_verified")), mfa=bool(u.get("mfa_active")),
        is_bot=bool(u.get("is_bot")), deactivated=bool(u.get("delete_at")),
        auth_service=u.get("auth_service", "") or "mmctl",
        created=fmt_ts(u.get("create_at")), last_activity=fmt_ts(u.get("last_activity_at")),
        kind=("Deactivated" if u.get("delete_at") else "Bot" if u.get("is_bot")
              else "Admin" if "system_admin" in (u.get("roles") or "") else "Member"),
        hue=sum(map(ord, u.get("username", ""))) * 47 % 360,
    )


def weak(pw, user, email):
    low = pw.lower()
    return not (len(pw) >= 14 and all(re.search(p, pw) for p in
                (r"[A-Z]", r"[a-z]", r"[0-9]", r"[^a-zA-Z0-9]"))
                and not re.search(r"[\s|]", pw)
                and user.lower() not in low and email.split("@")[0].lower() not in low
                and not re.search(r"1234|abcd|qwer|password|admin|1111|0000", pw)
                and not re.search(r"(.)\1\1\1", pw))


def valid_username(s):
    return bool(re.fullmatch(r"[a-z0-9_][a-z0-9._-]{1,21}", s or ""))


def valid_slug(s):
    return bool(re.fullmatch(r"[a-z0-9][a-z0-9-]{1,63}", s or ""))


# --------------------------------------------------------------------------- #
# Template
# --------------------------------------------------------------------------- #
PAGE = r"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>KYGnus · Mattermost</title>
<link href="https://fonts.googleapis.com/css2?family=Sora:wght@600;700&family=IBM+Plex+Sans:wght@400;500;600&display=swap" rel="stylesheet">
<script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
<style>
:root{--bg:#f3f5f4;--card:#fff;--ink:#102a2e;--muted:#6b7a7d;--line:#e2e8e6;
  --teal:#1f6b5c;--teal-dark:#0f3b34;--teal-soft:#e6f1ee;--teal-ring:#2f8f7a;
  --peach:#f3b89c;--green:#8fc7a4;--red:#c95c5c;--gold:#d9a441;color-scheme:light}
@media(prefers-color-scheme:dark){:root{--bg:#0d1a1b;--card:#13282a;--ink:#e6efec;
  --muted:#93a8a6;--line:#22403f;--teal:#3aa08a;--teal-dark:#1a4b43;--teal-soft:#173533;
  --teal-ring:#4fb8a0;--peach:#d99a7a;--green:#7ab890;--red:#e07a7a;--gold:#e0b55f;color-scheme:dark}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 'IBM Plex Sans',sans-serif}
a{color:inherit}
.topbar{background:var(--teal-dark);color:#fff;display:flex;align-items:center;gap:26px;padding:0 28px;height:64px;position:sticky;top:0;z-index:20}
.topbar .logo{font:700 22px Sora,sans-serif;display:flex;align-items:center;gap:10px;color:#fff;text-decoration:none}
.topbar .logo .mark{width:30px;height:30px;border-radius:9px;background:var(--teal-ring);display:inline-grid;place-items:center;font-size:15px;color:#fff}
.topbar nav{display:flex;gap:22px;font-size:14px}
.topbar nav a{color:#cfe2de;text-decoration:none;padding:6px 0}
.topbar nav a:hover,.topbar nav a.active{color:#fff;border-bottom:2px solid var(--teal-ring)}
.topbar .spacer{flex:1}
.topbar .action{background:var(--teal-ring);color:#fff;text-decoration:none;padding:10px 18px;border-radius:8px;font-weight:600;font-size:14px}
.topbar .action:hover{background:var(--teal)}
.topbar .user{display:flex;align-items:center;gap:10px;font-size:13px}
.topbar .user .ava{width:34px;height:34px;border-radius:50%;background:#cfe2de;color:var(--teal-dark);display:grid;place-items:center;font-weight:700}
.wrap{max-width:1240px;margin:0 auto;padding:30px 28px 60px}
h1{font:600 28px Sora,sans-serif;margin:0 0 22px;color:var(--ink)}
h2{font:600 16px Sora,sans-serif;margin:0 0 14px}
section.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:20px;margin-bottom:18px}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:16px;margin-bottom:18px}
.kpi{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:18px 20px;position:relative;overflow:hidden}
.kpi .label{font-size:13px;color:var(--muted);display:flex;align-items:center;justify-content:space-between}
.kpi .label .arrow{width:26px;height:26px;border-radius:50%;border:1px solid var(--line);display:grid;place-items:center;color:var(--muted);font-size:13px}
.kpi .value{font:700 42px Sora,sans-serif;line-height:1.05;margin:10px 0 4px;color:var(--ink)}
.kpi .value small{font-size:16px;font-weight:600;color:var(--muted);margin-left:2px}
.kpi .foot{font-size:12px;color:var(--muted)}
.kpi .accent{position:absolute;left:0;right:0;bottom:0;height:4px;background:var(--line)}
.kpi.peach .accent{background:var(--peach)}.kpi.green .accent{background:var(--green)}.kpi.teal .accent{background:var(--teal-ring)}
.chartrow{display:grid;grid-template-columns:1fr 1fr;gap:18px;margin-bottom:18px}
.chartrow section{margin:0}
@media(max-width:760px){.chartrow{grid-template-columns:1fr}}
.cols{display:grid;grid-template-columns:1.15fr .85fr;gap:18px}
.cols > div > section{margin-bottom:18px}
@media(max-width:980px){.cols{grid-template-columns:1fr}}
.searchrow{display:flex;gap:10px;margin-bottom:14px}
.searchrow input{flex:1;padding:11px 14px;border:1px solid var(--line);border-radius:8px;background:var(--bg);color:var(--ink);font:14px 'IBM Plex Sans',sans-serif}
.searchrow button{padding:11px 20px;border-radius:8px;background:var(--teal-ring);color:#fff;border:0;font-weight:600;cursor:pointer}
.tabs{display:flex;gap:26px;border-bottom:1px solid var(--line);margin-bottom:14px;font-size:13px}
.tabs a{padding:8px 0;color:var(--muted);text-decoration:none;border-bottom:2px solid transparent;margin-bottom:-1px}
.tabs a.active{color:var(--teal);border-color:var(--teal);font-weight:600}
table{width:100%;border-collapse:collapse}
td,th{border-bottom:1px solid var(--line);padding:9px 8px;text-align:left;vertical-align:middle;font-size:14px}
th{font-weight:600;font-size:12px;color:var(--muted);white-space:nowrap}
.more{display:block;text-align:center;color:var(--teal);text-decoration:none;padding-top:12px;font-size:14px}
.more:hover{text-decoration:underline}
table.users{table-layout:fixed}
table.users td, table.users th{padding:10px 8px;overflow:hidden;text-overflow:ellipsis}
table.users .c-av{width:52px;text-align:center}
table.users .c-user{width:16%}.users .c-email{width:20%}.users .c-name{width:14%}
table.users .c-role{width:12%}.users .c-auth{width:8%}.users .c-mfa{width:6%;text-align:center}
table.users .c-created{width:11%}.users .c-last{width:11%}.users .c-act{width:170px}
table.users .cell-main{font-weight:600;color:var(--ink);display:block;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
table.users .cell-sub{display:block;font-size:12px;color:var(--muted);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.actions{display:flex;flex-direction:column;gap:6px;align-items:stretch}
.actions a,.actions button{display:block;text-align:center;white-space:nowrap;padding:7px 10px;font-size:12.5px;font-weight:600;border-radius:7px;text-decoration:none;border:1px solid var(--line);background:var(--card);color:var(--ink);line-height:1.2;cursor:pointer;font-family:inherit;margin:0}
.actions a:hover,.actions button:hover{border-color:var(--teal-ring);color:var(--teal)}
.actions .primary{background:var(--teal-ring);color:#fff;border-color:var(--teal-ring)}.actions .primary:hover{background:var(--teal)}
.actions .warn{background:var(--gold);color:#102a2e;border-color:var(--gold)}.actions .warn:hover{filter:brightness(.95)}
.actions .ok{background:var(--green);color:#102a2e;border-color:var(--green)}
.actions .danger{background:var(--red);color:#fff;border-color:var(--red)}
.actions.row{flex-direction:row;flex-wrap:wrap}
.listrow{display:flex;align-items:center;gap:14px;padding:14px 0;border-bottom:1px solid var(--line)}
.listrow:last-child{border-bottom:0}
.listrow .name{font-weight:600;color:var(--ink)}
.listrow .sub{font-size:12px;color:var(--muted);margin-top:2px}
.listrow .grow{flex:1;min-width:0}
.listrow .metric{font-weight:600;font-size:14px;margin-right:8px;white-space:nowrap}
.select-btn{border:1px solid var(--teal-ring);color:var(--teal);border-radius:7px;padding:7px 16px;font-size:13px;text-decoration:none;background:transparent;cursor:pointer;font-weight:600}
.select-btn:hover{background:var(--teal-soft)}
.ring{width:34px;height:34px;flex:none;display:grid;place-items:center;position:relative}
.ring svg{width:34px;height:34px;transform:rotate(-90deg)}
.ring circle{fill:none;stroke-width:4}.ring .track{stroke:var(--line)}.ring .bar{stroke:var(--teal-ring);stroke-linecap:round}
.ring span{position:absolute;font-size:10px;font-weight:700}
.svc-line{font-size:14px;margin:4px 0}.svc-line b{color:var(--ink)}
.dot{display:inline-block;width:10px;height:10px;border-radius:50%;background:var(--red);margin-right:7px}.dot.on{background:var(--green)}
.btn{background:var(--teal-ring);color:#fff;border:0;border-radius:7px;padding:9px 18px;font-weight:600;cursor:pointer;text-decoration:none;display:inline-block;margin:4px 6px 4px 0;font-size:14px;font-family:inherit}
.btn:hover{background:var(--teal)}
.btn.danger{background:var(--red)}.btn.warn{background:var(--gold);color:#102a2e}
.btn.small{padding:5px 12px;font-size:13px}
input:not([type=checkbox]),textarea,select{width:100%;padding:10px;margin:6px 0 12px;border:1px solid var(--line);border-radius:7px;background:var(--bg);color:var(--ink);font:14px ui-monospace,monospace}
pre{overflow:auto;background:var(--teal-dark);color:#d8efe9;padding:14px;border-radius:8px;max-height:420px}
.row2{display:grid;grid-template-columns:1fr 1fr;gap:12px}.row3{display:grid;grid-template-columns:1fr 1fr 1fr;gap:12px}
.err{border-left:4px solid var(--gold);padding-left:10px}
footer{font-size:13px;color:var(--muted);margin-top:30px}footer a{color:var(--teal)}
.badge{display:inline-block;font-size:11px;padding:1px 7px;border-radius:10px;background:var(--line);margin:0 3px 3px 0}
.tag{border:1px solid var(--line);border-radius:20px;padding:2px 10px;font-size:12px}
.tag.Admin{background:var(--gold);color:#102a2e}.tag.Deactivated{background:var(--red);color:#fff}.tag.Bot{background:#7c5cbf;color:#fff}
.av{display:inline-grid;place-items:center;width:34px;height:34px;border-radius:50%;color:#fff;font-weight:600}
.chart-box{height:260px;position:relative}
fieldset{border:1px solid var(--line);border-radius:8px;margin:0 0 12px;padding:10px 14px}legend{font-weight:600;font-size:13px;color:var(--teal)}
.cmds{display:flex;flex-wrap:wrap;gap:8px}.cmds a{border:1px solid var(--line);border-radius:7px;padding:7px 12px;color:var(--ink);text-decoration:none}.cmds a:hover{border-color:var(--teal)}
@media(max-width:720px){.topbar{flex-wrap:wrap;height:auto;padding:10px 14px;gap:12px}.topbar nav{order:3;width:100%;overflow-x:auto}.wrap{padding:18px 14px 40px}.row2,.row3{grid-template-columns:1fr}}
</style></head><body>

{% if auth %}<header class="topbar">
  <a class="logo" href="/"><span class="mark">✦</span> KYGnus</a>
  <nav>
    <a href="/" class="{{'active' if view=='dash'}}">Dashboard</a>
    <a href="/users" class="{{'active' if view=='users'}}">Users</a>
    <a href="/teams" class="{{'active' if view=='teams'}}">Teams</a>
    <a href="/channels" class="{{'active' if view=='channels'}}">Channels</a>
    <a href="/system">System</a>
    <a href="/config">Config</a>
  </nav>
  <span class="spacer"></span>
  <a class="action" href="/user/create">Create User</a>
  <div class="user"><span class="ava">A</span><div>Admin<br><small style="color:#9dc7bd">Active</small></div>
  <form method="post" action="/logout" style="margin-left:8px"><input type="hidden" name="csrf" value="{{csrf}}">
  <button class="btn small" style="background:transparent;border:1px solid #9dc7bd;color:#9dc7bd;margin:0;padding:4px 10px;font-size:12px">Sign out</button></form></div>
</header>{% endif %}

<div class="wrap">
{% if msg %}<p class="err">{{msg}}</p>{% endif %}

{% if not auth %}
<h1><span style="color:var(--teal)">✦</span> KYGnus sign in</h1>
<section class="card"><form method="post"><input type="hidden" name="csrf" value="{{csrf}}">
<label>GUI password<input type="password" name="password" autofocus autocomplete="current-password"></label>
<button class="btn">Sign in</button></form></section>

{% elif view=='dash' %}<h1>Your Mattermost at a Glance</h1>
<div class="kpis">
  <div class="kpi peach"><div class="label">Total users <span class="arrow">↗</span></div>
    <div class="value">{{ stats[0][1] }}</div><div class="foot">{{ stats[1][1] }} active now</div><div class="accent"></div></div>
  <div class="kpi green"><div class="label">Active rate <span class="arrow">↗</span></div>
    <div class="value">{{ active_rate }}<small>%</small></div><div class="foot">of all accounts are active</div><div class="accent"></div></div>
  <div class="kpi teal"><div class="label">Teams <span class="arrow">↗</span></div>
    <div class="value">{{ stats[2][1] }}</div><div class="foot">{{ channels_count }} channels in total</div><div class="accent"></div></div>
</div>

<div class="cols">
  <div>
    <section class="card">
      <h2 style="display:flex;justify-content:space-between">Search users <a href="/users" class="arrow" style="width:26px;height:26px;border:1px solid var(--line);border-radius:50%;display:grid;place-items:center;color:var(--muted);text-decoration:none">↗</a></h2>
      <form method="get" action="/users" class="searchrow">
        <input name="q" placeholder="Enter a username or email..."><button>Search</button></form>
      <div class="tabs"><a class="active" href="/users">All users</a><a href="/users?filter=active">Active</a><a href="/users?filter=admin">Admins</a></div>
      <table><thead><tr><th>User</th><th>Email</th><th>Role</th><th></th></tr></thead><tbody>
      {% for u in recent_users %}
      <tr><td><b>{{u.username}}</b></td><td>{{u.email}}</td>
        <td><span class="tag {{u.kind}}">{{u.kind}}</span></td>
        <td style="text-align:right"><a class="select-btn" href="/user/edit?u={{u.username|urlencode}}">Select</a></td></tr>
      {% else %}<tr><td colspan="4" style="color:var(--muted)">No users yet.</td></tr>{% endfor %}
      </tbody></table>
      <a class="more" href="/users">Show more</a>
    </section>
    <section class="card">
      <h2 style="display:flex;justify-content:space-between">Your server <a href="/system" class="arrow" style="width:26px;height:26px;border:1px solid var(--line);border-radius:50%;display:grid;place-items:center;color:var(--muted);text-decoration:none">↗</a></h2>
      <div class="svc-line"><span class="dot {{'on' if status[0][2]}}"></span><b>Mattermost</b> — {{status[0][1]}}</div>
      <div class="svc-line"><span class="dot {{'on' if status[1][2]}}"></span><b>{{status[1][0]}}</b> — {{status[1][1]}}</div>
      <div style="margin-top:14px">
        <form method="post" style="display:inline"><input type="hidden" name="csrf" value="{{csrf}}"><input type="hidden" name="action" value="start"><button class="btn small">Start</button></form>
        <form method="post" style="display:inline"><input type="hidden" name="csrf" value="{{csrf}}"><input type="hidden" name="action" value="restart"><input type="hidden" name="sure" value="1"><button class="btn small warn">Restart</button></form>
        <form method="post" style="display:inline"><input type="hidden" name="csrf" value="{{csrf}}"><input type="hidden" name="action" value="stop"><input type="hidden" name="sure" value="1"><button class="btn small danger">Stop</button></form>
      </div>
    </section>
  </div>
  <div>
    <section class="card">
      <h2 style="display:flex;justify-content:space-between">Your teams <a href="/teams" class="arrow" style="width:26px;height:26px;border:1px solid var(--line);border-radius:50%;display:grid;place-items:center;color:var(--muted);text-decoration:none">↗</a></h2>
      {% for t in top_teams %}
      <div class="listrow"><div class="grow"><div class="name">{{t.display_name}}</div><div class="sub">{{t.name}} · {{t.type}}</div></div>
        <div class="metric">{{t.members_label}}</div>
        <a class="select-btn" href="/team/edit?t={{t.name|urlencode}}">Select</a></div>
      {% else %}<div style="color:var(--muted)">No teams yet.</div>{% endfor %}
      <a class="more" href="/teams">Show more</a>
    </section>
    <section class="card">
      <h2 style="display:flex;justify-content:space-between">Health overview <a href="/system" class="arrow" style="width:26px;height:26px;border:1px solid var(--line);border-radius:50%;display:grid;place-items:center;color:var(--muted);text-decoration:none">↗</a></h2>
      {% for name, pct, desc in health %}
      <div class="listrow"><div class="ring">
        <svg><circle class="track" cx="17" cy="17" r="14"/><circle class="bar" cx="17" cy="17" r="14" stroke-dasharray="{{pct*0.88}} 100"/></svg>
        <span>{{pct}}</span></div>
        <div class="grow"><div class="name">{{name}}</div><div class="sub">{{desc}}</div></div>
        <a class="select-btn" href="/system">Select</a></div>
      {% endfor %}
    </section>
  </div>
</div>

<div class="chartrow">
{% for title,cfg in pie_charts %}
  <section class="card"><b>{{title}}</b><div class="chart-box"><canvas id="pie-{{loop.index}}"></canvas></div></section>
{% endfor %}
</div>
<script>
{% for title,cfg in pie_charts %}
(function(){new Chart(document.getElementById('pie-{{loop.index}}'),{type:'pie',
data:{labels:{{cfg.names|tojson}},datasets:[{data:{{cfg.counts|tojson}},
backgroundColor:['#2f8f7a','#f3b89c','#d9a441','#7c5cbf','#8fc7a4','#c95c5c']}]},
options:{responsive:true,maintainAspectRatio:false,
plugins:{legend:{position:'bottom',labels:{color:getComputedStyle(document.body).color,boxWidth:12,padding:12}}}}});})();
{% endfor %}
</script>

{% elif view=='users' %}<h1>Users ({{people|length}})</h1>
<section class="card">
<input id="q" placeholder="Search name, email, role, auth service" oninput="for(const r of document.querySelectorAll('#t tbody tr'))r.hidden=!r.textContent.toLowerCase().includes(this.value.toLowerCase())" style="margin-bottom:14px">
<div style="overflow-x:auto"><table id="t" class="users"><thead><tr>
<th class="c-av"></th><th class="c-user">Username</th><th class="c-email">Email</th><th class="c-name">Name</th>
<th class="c-role">Role</th><th class="c-auth">Auth</th><th class="c-mfa">MFA</th>
<th class="c-created">Created</th><th class="c-last">Last activity</th><th class="c-act">Actions</th>
</tr></thead><tbody>{% for u in people %}<tr>
<td class="c-av"><span class="av" style="background:hsl({{u.hue}},55%,42%)">{{u.username[:1]|upper}}</span></td>
<td><span class="cell-main" title="{{u.username}}">{{u.username}}</span>{% if u.nickname %}<span class="cell-sub" title="{{u.nickname}}">{{u.nickname}}</span>{% endif %}</td>
<td><span class="cell-main" title="{{u.email}}" style="font-weight:400">{{u.email}}</span>{% if u.email_verified %}<span class="badge">verified</span>{% endif %}</td>
<td><span class="cell-main" style="font-weight:400" title="{{u.first_name}} {{u.last_name}}">{{u.first_name}} {{u.last_name}}</span>{% if u.position %}<span class="cell-sub" title="{{u.position}}">{{u.position}}</span>{% endif %}</td>
<td><span class="tag {{u.kind}}">{{u.kind}}</span><span class="cell-sub" title="{{u.roles}}">{{u.roles}}</span></td>
<td><span class="cell-sub" style="font-size:13px">{{u.auth_service}}</span></td>
<td class="c-mfa">{{'yes' if u.mfa else 'no'}}</td>
<td><span class="cell-sub" style="font-size:13px">{{u.created}}</span></td>
<td><span class="cell-sub" style="font-size:13px">{{u.last_activity}}</span></td>
<td class="c-act"><div class="actions">
<a class="primary" href="/user/edit?u={{u.username|urlencode}}">Edit</a>
<a href="/user/password?u={{u.username|urlencode}}">Password</a>
<form method="post" action="/user/action"><input type="hidden" name="csrf" value="{{csrf}}">
<input type="hidden" name="username" value="{{u.username}}">
<input type="hidden" name="action" value="{{'activate' if u.deactivated else 'deactivate'}}">
<button class="{{'ok' if u.deactivated else 'warn'}}">{{'Activate' if u.deactivated else 'Deactivate'}}</button></form>
</div></td></tr>{% endfor %}</tbody></table></div></section>

{% elif view=='user_new' %}<h1>Create user</h1>
<section class="card"><form method="post"><input type="hidden" name="csrf" value="{{csrf}}">
<div class="row2">
<label>Username<input name="username" required pattern="[a-z0-9_][a-z0-9._-]{1,21}" autocomplete="off"></label>
<label>Email<input name="email" type="email" required></label>
<label>First name<input name="first_name"></label><label>Last name<input name="last_name"></label>
<label>Nickname<input name="nickname"></label><label>Position<input name="position"></label>
</div>
<label>Password<input name="password" type="password" autocomplete="new-password" required></label>
<p><label><input type="checkbox" name="email_verified"> Email already verified</label></p>
<p><button class="btn">Create user</button><a class="btn" href="/users" style="background:#888">Cancel</a></p>
</form></section>

{% elif view=='user_edit' %}<h1>Edit user · {{user.username}}</h1>
<section class="card"><form method="post"><input type="hidden" name="csrf" value="{{csrf}}">
<input type="hidden" name="username" value="{{user.username}}">
<div class="row2">
<label>Email<input name="email" value="{{user.email}}"></label>
<label>Username<input value="{{user.username}}" disabled></label>
<label>First name<input name="first_name" value="{{user.first_name}}"></label>
<label>Last name<input name="last_name" value="{{user.last_name}}"></label>
<label>Nickname<input name="nickname" value="{{user.nickname}}"></label>
<label>Position<input name="position" value="{{user.position}}"></label>
<label>Locale<input name="locale" value="{{user.locale}}"></label>
<label>Roles<input name="roles" value="{{user.roles}}" placeholder="system_user system_admin"></label>
</div>
<p><label><input type="checkbox" name="email_verified" {{'checked' if user.email_verified}}> Email verified</label></p>
<p><button class="btn" name="action" value="update">Save changes</button>
<a class="btn" href="/users" style="background:#888">Cancel</a></p>
</form></section>
<section class="card"><b>Account actions</b>
<form method="post" action="/user/action" style="display:inline"><input type="hidden" name="csrf" value="{{csrf}}">
<input type="hidden" name="username" value="{{user.username}}">
<input type="hidden" name="action" value="{{'activate' if user.deactivated else 'deactivate'}}">
<button class="btn warn">{{'Activate' if user.deactivated else 'Deactivate'}} account</button></form>
<form method="post" action="/user/action" style="display:inline"><input type="hidden" name="csrf" value="{{csrf}}">
<input type="hidden" name="username" value="{{user.username}}"><input type="hidden" name="action" value="delete">
<button class="btn danger">Permanently delete</button></form>
</section>

{% elif view=='user_pw' %}<h1>Change password · {{username}}</h1>
<section class="card"><form method="post"><input type="hidden" name="csrf" value="{{csrf}}">
<input type="hidden" name="username" value="{{username}}">
<label>New password<input name="password" type="password" required autocomplete="new-password"></label>
<p><button class="btn">Change password</button><a class="btn" href="/users" style="background:#888">Cancel</a></p>
</form></section>

{% elif view=='bulk' %}<h1>Bulk user provisioning</h1>
<section class="card"><form method="post" enctype="multipart/form-data"><input type="hidden" name="csrf" value="{{csrf}}">
<p>One user per line: <code>username|email|password</code></p>
<input type="file" name="file"><textarea name="users" rows="8" placeholder="username|email|password"></textarea>
<label><input type="checkbox" name="dry" checked> Dry run</label><p><button class="btn">Process</button></p></form></section>
{% if rows is not none %}<section class="card"><p>{% for k,v in totals.items() %}<b>{{v}}</b> {{k|lower}} &nbsp; {% endfor %}</p>
<table>{% for r in rows %}<tr><td>{{r[0]}}</td><td>{{r[1]}}</td><td><b>{{r[2]}}</b></td><td>{{r[3]}}</td></tr>{% endfor %}</table></section>{% endif %}

{% elif view=='teams' %}<h1>Teams ({{teams|length}})</h1>
<section class="card"><a class="btn" href="/team/create">+ Create team</a></section>
<section class="card"><div style="overflow-x:auto"><table>
<thead><tr><th>Display name</th><th>Name</th><th>Type</th><th>Members</th><th>Created</th><th>Actions</th></tr></thead><tbody>
{% for t in teams %}<tr>
<td><b>{{t.display_name}}</b>{% if t.delete_at %} <span class="tag Deactivated">archived</span>{% endif %}</td>
<td>{{t.name}}</td><td>{{t.type}}</td><td>{{t.members_count if t.members_count is defined else '–'}}</td><td>{{t.created}}</td>
<td><div class="actions row">
<a class="primary" href="/team/edit?t={{t.name|urlencode}}">Edit</a>
<a href="/team/members?t={{t.name|urlencode}}">Members</a>
<a href="/channel/create?t={{t.name|urlencode}}">+ Channel</a></div></td>
</tr>{% endfor %}</tbody></table></div></section>

{% elif view=='team_new' %}<h1>Create team</h1>
<section class="card"><form method="post"><input type="hidden" name="csrf" value="{{csrf}}">
<div class="row2">
<label>Name (slug)<input name="name" required pattern="[a-z0-9][a-z0-9-]{1,63}" autocomplete="off"></label>
<label>Display name<input name="display_name" required></label>
<label>Type<select name="type"><option value="O">Open</option><option value="I">Invite only</option></select></label>
<label>Email<input name="email" type="email" placeholder="optional"></label>
</div>
<p><button class="btn">Create team</button><a class="btn" href="/teams" style="background:#888">Cancel</a></p>
</form></section>

{% elif view=='team_edit' %}<h1>Edit team · {{team.name}}</h1>
<section class="card"><form method="post"><input type="hidden" name="csrf" value="{{csrf}}">
<input type="hidden" name="name" value="{{team.name}}">
<div class="row2">
<label>Name<input value="{{team.name}}" disabled></label>
<label>Display name<input name="display_name" value="{{team.display_name}}"></label>
<label>Type<select name="type"><option value="O" {{'selected' if team.type=='O'}}>Open</option><option value="I" {{'selected' if team.type=='I'}}>Invite only</option></select></label>
<label>Email<input name="email" value="{{team.email}}"></label>
</div>
<p><button class="btn">Save changes</button><a class="btn" href="/teams" style="background:#888">Cancel</a></p>
</form></section>
<section class="card"><b>Team actions</b>
{% if team.delete_at %}
<form method="post" action="/team/action" style="display:inline"><input type="hidden" name="csrf" value="{{csrf}}">
<input type="hidden" name="name" value="{{team.name}}"><input type="hidden" name="a" value="restore">
<button class="btn warn">Restore team</button></form>
{% else %}
<form method="post" action="/team/action" style="display:inline"><input type="hidden" name="csrf" value="{{csrf}}">
<input type="hidden" name="name" value="{{team.name}}"><input type="hidden" name="a" value="archive">
<button class="btn warn">Archive team</button></form>{% endif %}
<form method="post" action="/team/action" style="display:inline"><input type="hidden" name="csrf" value="{{csrf}}">
<input type="hidden" name="name" value="{{team.name}}"><input type="hidden" name="a" value="delete">
<button class="btn danger">Delete team</button></form>
</section>

{% elif view=='team_members' %}<h1>Team members · {{team.name}}</h1>
<section class="card"><form method="post" action="/team/members"><input type="hidden" name="csrf" value="{{csrf}}">
<input type="hidden" name="t" value="{{team.name}}">
<label>Username<input name="add" placeholder="add user by username" required pattern="[a-z0-9_][a-z0-9._-]{1,21}"></label>
<button class="btn">Add member</button></form></section>
<section class="card"><table><thead><tr><th>Username</th><th>Roles</th><th>Actions</th></tr></thead><tbody>
{% for m in members %}<tr><td><b>{{m.username}}</b> {{m.nickname}}</td><td>{{m.roles}}</td>
<td><form method="post" action="/team/member/remove"><input type="hidden" name="csrf" value="{{csrf}}">
<input type="hidden" name="t" value="{{team.name}}"><input type="hidden" name="u" value="{{m.username}}">
<button class="btn small warn">Remove</button></form></td></tr>{% endfor %}</tbody></table></section>

{% elif view=='channels' %}<h1>Channels ({{channels|length}})</h1>
<section class="card"><a class="btn" href="/channel/create">+ Create channel</a></section>
<section class="card"><div style="overflow-x:auto"><table>
<thead><tr><th>Display name</th><th>Name</th><th>Team</th><th>Type</th><th>Purpose</th><th>Created</th><th>Actions</th></tr></thead><tbody>
{% for c in channels %}<tr>
<td><b>{{c.display_name}}</b>{% if c.delete_at %} <span class="tag Deactivated">archived</span>{% endif %}</td>
<td>{{c.name}}</td><td>{{c.team_name}}</td><td>{{'Private' if c.type in ('P','G') else 'Public'}}</td>
<td>{{c.purpose}}</td><td>{{c.created}}</td>
<td><div class="actions row">
<a class="primary" href="/channel/edit?c={{c.id|urlencode}}">Edit</a>
<a href="/channel/members?c={{c.id|urlencode}}">Members</a></div></td>
</tr>{% endfor %}</tbody></table></div></section>

{% elif view=='channel_new' %}<h1>Create channel</h1>
<section class="card"><form method="post"><input type="hidden" name="csrf" value="{{csrf}}">
<div class="row2">
<label>Team<select name="team" required>{% for t in teams %}<option value="{{t.name}}" {{'selected' if request.args.get('t')==t.name}}>{{t.display_name}} ({{t.name}})</option>{% endfor %}</select></label>
<label>Name (slug)<input name="name" required pattern="[a-z0-9][a-z0-9-]{1,63}"></label>
<label>Display name<input name="display_name" required></label>
<label>Type<select name="type"><option value="O">Public</option><option value="P">Private</option></select></label>
<label>Purpose<input name="purpose"></label><label>Header<input name="header"></label>
</div>
<p><button class="btn">Create channel</button><a class="btn" href="/channels" style="background:#888">Cancel</a></p>
</form></section>

{% elif view=='channel_edit' %}<h1>Edit channel · {{channel.name}}</h1>
<section class="card"><form method="post"><input type="hidden" name="csrf" value="{{csrf}}">
<input type="hidden" name="id" value="{{channel.id}}">
<div class="row2">
<label>Name<input value="{{channel.name}}" disabled></label>
<label>Display name<input name="display_name" value="{{channel.display_name}}"></label>
<label>Purpose<input name="purpose" value="{{channel.purpose}}"></label>
<label>Header<input name="header" value="{{channel.header}}"></label>
</div>
<p><button class="btn">Save changes</button><a class="btn" href="/channels" style="background:#888">Cancel</a></p>
</form></section>
<section class="card"><b>Channel actions</b>
{% if channel.delete_at %}
<form method="post" action="/channel/action" style="display:inline"><input type="hidden" name="csrf" value="{{csrf}}">
<input type="hidden" name="id" value="{{channel.id}}"><input type="hidden" name="a" value="unarchive">
<button class="btn warn">Unarchive channel</button></form>
{% else %}
<form method="post" action="/channel/action" style="display:inline"><input type="hidden" name="csrf" value="{{csrf}}">
<input type="hidden" name="id" value="{{channel.id}}"><input type="hidden" name="a" value="archive">
<button class="btn warn">Archive channel</button></form>{% endif %}
<form method="post" action="/channel/action" style="display:inline"><input type="hidden" name="csrf" value="{{csrf}}">
<input type="hidden" name="id" value="{{channel.id}}"><input type="hidden" name="a" value="delete">
<button class="btn danger">Delete channel</button></form>
</section>

{% elif view=='channel_members' %}<h1>Channel members · {{channel.name}}</h1>
<section class="card"><form method="post" action="/channel/members"><input type="hidden" name="csrf" value="{{csrf}}">
<input type="hidden" name="c" value="{{channel.id}}">
<label>Username<input name="add" placeholder="add user by username" required pattern="[a-z0-9_][a-z0-9._-]{1,21}"></label>
<button class="btn">Add member</button></form></section>
<section class="card"><table><thead><tr><th>Username</th><th>Roles</th><th>Actions</th></tr></thead><tbody>
{% for m in members %}<tr><td><b>{{m.username}}</b></td><td>{{m.roles}}</td>
<td><form method="post" action="/channel/member/remove"><input type="hidden" name="csrf" value="{{csrf}}">
<input type="hidden" name="c" value="{{channel.id}}"><input type="hidden" name="u" value="{{m.username}}">
<button class="btn small warn">Remove</button></form></td></tr>{% endfor %}</tbody></table></section>

{% elif view=='system' %}<h1>System status</h1>
<section class="card"><table>{% for k,v in sysinfo.items() %}<tr><th style="width:180px">{{k}}</th><td>{{v}}</td></tr>{% endfor %}</table></section>
<section class="card"><b>Busy state</b>
<form method="post" action="/system/busy" style="display:inline"><input type="hidden" name="csrf" value="{{csrf}}">
<button class="btn small warn">Set busy</button></form>
<form method="post" action="/system/clear-busy" style="display:inline"><input type="hidden" name="csrf" value="{{csrf}}">
<button class="btn small">Clear busy</button></form></section>

{% elif view=='config' %}<h1>Configuration</h1>
<section class="card"><form method="get" action="/config">
<label>Search keys<input name="q" value="{{q}}" placeholder="e.g. ServiceSettings, EmailSettings"></label>
<button class="btn">Filter</button></form></section>
{% for group, items in groups %}<section class="card"><b>{{group}}</b>
<table>{% for k,v in items %}<tr><th style="width:300px">{{k}}</th><td>
{% if v is mapping or (v is sequence and v is not string) or '***' in v|string %}{{v}}{% else %}
<form method="post" action="/config/set" style="display:flex;gap:8px"><input type="hidden" name="csrf" value="{{csrf}}">
<input type="hidden" name="path" value="{{group}}.{{k}}">
{% if v is boolean %}<select name="value"><option value="true" {{'selected' if v}}>On</option><option value="false" {{'selected' if not v}}>Off</option></select>
{% else %}<input name="value" value="{{v}}">{% endif %}<button class="btn small">Save</button></form>{% endif %}</td></tr>{% endfor %}</table></section>{% endfor %}
<section class="card"><b>Reload config from disk</b>
<form method="post" action="/config/reload"><input type="hidden" name="csrf" value="{{csrf}}">
<button class="btn warn">Reload</button></form></section>

{% elif view=='bots' %}<h1>Bots ({{bots|length}})</h1>
<section class="card"><table><thead><tr><th>Username</th><th>Display name</th><th>Owner</th><th>Disabled</th><th>Actions</th></tr></thead><tbody>
{% for b in bots %}<tr><td><b>{{b.username}}</b></td><td>{{b.display_name}}</td><td>{{b.owner_id}}</td><td>{{'yes' if b.delete_at else 'no'}}</td>
<td><div class="actions row">{% if not b.delete_at %}
<form method="post" action="/bot/disable"><input type="hidden" name="csrf" value="{{csrf}}">
<input type="hidden" name="b" value="{{b.username}}"><button class="warn">Disable</button></form>{% endif %}</div></td>
</tr>{% endfor %}</tbody></table></section>
<section class="card"><b>Create bot</b><form method="post" action="/bot/create"><input type="hidden" name="csrf" value="{{csrf}}">
<div class="row3"><label>Username<input name="username" required pattern="[a-z0-9_][a-z0-9._-]{1,21}"></label>
<label>Display name<input name="display_name" required></label><label>Description<input name="description"></label></div>
<button class="btn">Create bot</button></form></section>

{% elif view=='plugins' %}<h1>Plugins ({{plugins|length}})</h1>
<section class="card"><table><thead><tr><th>ID</th><th>Name</th><th>Version</th><th>State</th><th>Actions</th></tr></thead><tbody>
{% for p in plugins %}<tr><td>{{p.id}}</td><td>{{p.name}}</td><td>{{p.version}}</td><td>{{p.state}}</td>
<td><form method="post" action="/plugin/action"><input type="hidden" name="csrf" value="{{csrf}}">
<input type="hidden" name="p" value="{{p.id}}">
<input type="hidden" name="a" value="{{'disable' if p.state=='Enable' else 'enable'}}">
<button class="btn small {{'warn' if p.state=='Enable' else ''}}">{{'Disable' if p.state=='Enable' else 'Enable'}}</button></form></td>
</tr>{% endfor %}</tbody></table></section>

{% elif view=='license' %}<h1>License</h1>
<section class="card"><table>{% for line in license_text.splitlines() if line.strip() and not line.startswith('Warning') %}
{% set p=line.split(':',1) %}<tr><th>{{p[0]}}</th><td>{{p[1] if p|length>1}}</td></tr>{% endfor %}</table></section>
<section class="card"><b>Upload license</b>
<form method="post" action="/license/upload" enctype="multipart/form-data"><input type="hidden" name="csrf" value="{{csrf}}">
<input type="file" name="file"><button class="btn">Upload</button></form></section>

{% else %}<h1>mmctl {{path|join(' ')}}</h1>
{% if subs %}<section class="card cmds">{% for name,desc in subs.items() %}<a title="{{desc}}" href="/cmd?c={{(path+[name])|join(' ')|urlencode}}">{{name}}</a>{% endfor %}</section>{% endif %}
{% if path %}<section class="card"><form method="post"><input type="hidden" name="csrf" value="{{csrf}}">
<fieldset><legend>Arguments</legend>{% for t in targets %}<label>{{t|capitalize}}<input name="t{{loop.index0}}" autocomplete="off"></label>{% endfor %}</fieldset>
{% if flags %}<fieldset><legend>Options</legend>
{% for n,kind,desc in flags %}{% if kind %}<label>{{desc}}<input name="f_{{n}}" type="{{'password' if 'password' in n else 'text'}}"></label>
{% else %}<p><label><input type="checkbox" name="f_{{n}}"> {{desc}}</label></p>{% endif %}{% endfor %}</fieldset>{% endif %}
{% if risky %}<p><label><input type="checkbox" name="sure"> Confirm</label></p>{% endif %}
<button class="btn">Run</button></form></section>{% endif %}
{% if output is not none %}<section class="card"><b>{{'Done' if code==0 else 'Failed (exit %s)'%code}}</b>
{% if rows_out %}<table><thead><tr>{% for h in rows_out.headers %}<th>{{h}}</th>{% endfor %}</tr></thead><tbody>
{% for r in rows_out.rows %}<tr>{% for c in r %}<td>{{c}}</td>{% endfor %}</tr>{% endfor %}</tbody></table>{% endif %}
<details {{'open' if not rows_out}}><summary>Raw output</summary><pre>{{output}}</pre></details></section>{% endif %}
{% endif %}

<footer>KYGnus · <a href="https://kygnus.github.io" target="_blank" rel="noopener">kygnus.github.io</a> · <a href="mailto:kygnus.co@proton.me">kygnus.co@proton.me</a></footer>
</div>
<script>
const risky=/(deactivate|delete|remove|disable|archive|restart|stop|reload)/i;
document.addEventListener('click',e=>{const el=e.target.closest('a.btn,button');if(!el)return;
const f=el.closest('form');const what=el.textContent+' '+(el.getAttribute('href')||'').split('?')[0]+' '+(f?(f.querySelector('[name=action],[name=a]')||{}).value||'':'');
if(risky.test(what)&&!confirm(el.textContent.trim()+': are you sure?'))e.preventDefault();});
</script></body></html>"""


def page(**kw):
    session.setdefault("csrf", secrets.token_hex(16))
    base = dict(auth=session.get("ok"), csrf=session["csrf"], msg="", rows=None,
                rows_out=None, output=None, view="", pie_charts=[], status=[], stats=[],
                subs={}, path=[], targets=[], flags=[], risky=False, help="", code=0,
                people=[], teams=[], channels=[], user=None, username="", team=None,
                channel=None, members=[], totals={}, sysinfo={}, groups=[], q="",
                bots=[], plugins=[], license_text="", recent_users=[], top_teams=[],
                health=[], active_rate=0, channels_count=0)
    flash = session.pop("flash", "")
    kw["msg"] = kw.get("msg") or flash
    return render_template_string(PAGE, **{**base, **kw})


# --------------------------------------------------------------------------- #
# auth / CSRF
# --------------------------------------------------------------------------- #
@app.before_request
def guard():
    if request.method == "POST" and not secrets.compare_digest(
            request.form.get("csrf", "").encode(), session.get("csrf", "-").encode()):
        abort(400, "Session expired. Reload the page.")
    if request.endpoint not in ("login", "static") and not session.get("ok"):
        return redirect("/login")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        if secrets.compare_digest(request.form.get("password", "").encode(), PASSWORD.encode()):
            session.clear(); session["ok"] = True
            return redirect("/")
        time.sleep(2)
        return page(msg="Wrong password.")
    return page()


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect("/login")


# --------------------------------------------------------------------------- #
# Dashboard
# --------------------------------------------------------------------------- #
@app.route("/", methods=["GET", "POST"])
def dashboard():
    msg = ""
    if request.method == "POST":
        action = request.form.get("action")
        if action == "start":
            code, out = sh(["systemctl", action, SERVICE] if SYSTEMD else ["service", SERVICE, action])
            msg = f"Mattermost {action}: " + ("done" if code == 0 else out)
        elif action in ("stop", "restart"):
            if "sure" not in request.form:
                msg = "Tick the confirmation box first."
            else:
                code, out = sh(["systemctl", action, SERVICE] if SYSTEMD else ["service", SERVICE, action])
                msg = f"Mattermost {action}: " + ("done" if code == 0 else out)

    raw_users = listing(["user", "list", "--all"]) or []
    us = [enrich_user(u) for u in raw_users]
    teams_raw = listing(["team", "list"]) or []
    teams = [fmt_team(t) for t in teams_raw]
    active = sum(not u.get("delete_at") for u in raw_users)
    admins = sum("system_admin" in (u.get("roles") or "") for u in raw_users)
    bots = sum(bool(u.get("is_bot")) for u in raw_users)
    up = running(SERVICE)
    db_name, db_desc, db_ok = database()

    months = {}
    for u in raw_users:
        if u.get("create_at"):
            m = time.strftime("%Y-%m", time.gmtime(u["create_at"] / 1000))
            months[m] = months.get(m, 0) + 1
    months = sorted(months.items())[-12:]

    total = len(raw_users)
    active_rate = round(active * 100 / total) if total else 0
    channels = all_channels()

    stats = [("Total users", total), ("Active users", active), ("Teams", len(teams))]
    pie_charts = [
        ("User distribution", {"names": ["Active", "Deactivated", "Admins", "Bots"],
                                "counts": [active, total - active, admins, bots]}),
        ("New accounts by month", {"names": [m for m, _ in months] or ["No data"],
                                    "counts": [v for _, v in months] or [0]}),
    ]
    status = [("Mattermost", ("running" if up else "stopped") + (" (systemd)" if SYSTEMD else ""), up),
              (db_name, db_desc, db_ok)]

    top_teams = [{**t, "members_label": f"{t['members_count']} members"
                  if t.get("members_count") is not None else "—"} for t in teams[:4]]
    health = [("Mattermost service", 100 if up else 0, "running" if up else "stopped"),
              (db_name, 100 if db_ok else 0, db_desc)]
    recent_users = sorted(us, key=lambda u: u.get("created", ""), reverse=True)[:5]

    return page(view="dash", msg=msg, stats=stats, pie_charts=pie_charts, status=status,
                recent_users=recent_users, top_teams=top_teams, health=health,
                active_rate=active_rate, channels_count=len(channels))


# --------------------------------------------------------------------------- #
# Users
# --------------------------------------------------------------------------- #
@app.route("/users")
def user_list():
    q = request.args.get("q", "").strip().lower()
    flt = request.args.get("filter", "")
    data = listing(["user", "list", "--all"])
    people = [enrich_user(u) for u in sorted(data or [], key=lambda u: u.get("username", ""))]
    if q:
        people = [u for u in people if q in u["username"].lower() or q in u["email"].lower()]
    if flt == "active":
        people = [u for u in people if not u["deactivated"]]
    elif flt == "admin":
        people = [u for u in people if "system_admin" in u["roles"]]
    msg = "Could not list users." if data is None else ""
    return page(view="users", people=people, msg=msg)


@app.route("/user/create", methods=["GET", "POST"])
def user_create():
    if request.method == "POST":
        f = request.form
        username = f.get("username", "").strip()
        if not valid_username(username):
            return page(view="user_new", msg="Invalid username format.")
        args = ["user", "create", "--username", username,
                "--email", f.get("email", "").strip(),
                "--password", f.get("password", "")]
        for key, flag in (("first_name", "--firstname"), ("last_name", "--lastname"),
                           ("nickname", "--nickname"), ("position", "--position")):
            if f.get(key, "").strip():
                args += [flag, f[key].strip()]
        if "email_verified" in f:
            args.append("--email-verified=true")
        good, info = ok(run(args))
        if not good:
            return page(view="user_new", msg=info)
        return redirect("/users")
    return page(view="user_new")


@app.route("/user/edit", methods=["GET", "POST"])
def user_edit():
    username = request.values.get("username") or request.args.get("u", "")
    if not valid_username(username):
        abort(400)
    data = listing(["user", "search", username])
    user = next((u for u in (data or []) if u.get("username") == username), None)
    if not user:
        abort(404)
    user = enrich_user(user)
    if request.method == "POST":
        f = request.form
        args = ["user", "edit", username,
                "--email", f.get("email", "").strip(),
                "--firstname", f.get("first_name", "").strip(),
                "--lastname", f.get("last_name", "").strip(),
                "--nickname", f.get("nickname", "").strip(),
                "--position", f.get("position", "").strip(),
                "--locale", f.get("locale", "").strip(),
                "--roles", f.get("roles", "").strip()]
        if "email_verified" in f:
            args.append("--email-verified=true")
        good, info = ok(run(args))
        if not good:
            return page(view="user_edit", user=user, msg=info)
        return redirect("/users")
    return page(view="user_edit", user=user)


@app.route("/user/password", methods=["GET", "POST"])
def user_password():
    username = request.values.get("username") or request.args.get("u", "")
    if not valid_username(username):
        abort(400)
    if request.method == "POST":
        good, info = ok(run(["user", "change-password", username,
                             "--password", request.form.get("password", "")]))
        if not good:
            return page(view="user_pw", username=username, msg=info)
        return redirect("/users")
    return page(view="user_pw", username=username)


@app.route("/user/action", methods=["POST"])
def user_action():
    action = request.form.get("action")
    username = request.form.get("username", "")
    if not valid_username(username):
        return page(view="users", people=[], msg="Invalid username.")
    if action == "delete":
        ok(run(["user", "delete", username, "--confirm"]))
    elif action == "deactivate":
        ok(run(["user", "deactivate", username, "--confirm"]))
    elif action == "activate":
        ok(run(["user", "activate", username, "--confirm"]))
    return redirect("/users")


@app.route("/bulk", methods=["GET", "POST"])
def bulk():
    def provision(text, dry):
        rows, users, emails = [], set(), set()
        for n, line in enumerate(text.splitlines(), 1):
            if not line.strip() or line.startswith("#"):
                continue
            user, email, pw = (line.split("|", 2) + ["", ""])[:3]
            def add(s, note=""):
                rows.append((n, user, s, note))
            if not (user and email and pw):
                add("Invalid", "Missing field")
            elif not valid_username(user):
                add("Invalid", "Username format")
            elif not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9._%+-]*@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", email):
                add("Invalid", "Email")
            elif user in users or email.lower() in emails:
                add("Skipped", "Duplicate")
            else:
                users.add(user); emails.add(email.lower())
                if weak(pw, user, email):
                    add("Weak", "Password policy")
                elif dry:
                    add("Would create")
                else:
                    good, info = ok(run(["user", "create", "--username", user,
                                         "--email", email, "--password", pw]))
                    add("Created" if good else "Failed", "" if good else info.replace(pw, "***"))
        return rows
    rows, totals = None, {}
    if request.method == "POST":
        up = request.files.get("file")
        text = (up.read().decode("utf-8-sig", "replace") if up and up.filename
                else request.form.get("users", ""))
        rows = provision(text, "dry" in request.form)
        for r in rows:
            totals[r[2]] = totals.get(r[2], 0) + 1
    return page(view="bulk", rows=rows, totals=totals)


# --------------------------------------------------------------------------- #
# Teams
# --------------------------------------------------------------------------- #
def fmt_team(t):
    return dict(name=t.get("name", ""), display_name=t.get("display_name", ""),
                type=t.get("type", ""), email=t.get("email", ""),
                created=fmt_ts(t.get("create_at")), delete_at=t.get("delete_at"),
                members_count=t.get("members_count"))


def find_team(name):
    for t in listing(["team", "list"]) or []:
        if t.get("name") == name:
            return t
    return None


@app.route("/teams")
def teams_page():
    data = listing(["team", "list"]) or []
    return page(view="teams", teams=[fmt_team(t) for t in data])


@app.route("/team/create", methods=["GET", "POST"])
def team_create():
    if request.method == "POST":
        f = request.form
        name = f.get("name", "").strip()
        if not valid_slug(name):
            return page(view="team_new", msg="Invalid team slug.")
        args = ["team", "create", "--name", name,
                "--display-name", f.get("display_name", "").strip()]
        if f.get("type"):
            args += ["--type", f["type"]]
        if f.get("email"):
            args += ["--email", f["email"]]
        good, info = ok(run(args))
        if not good:
            return page(view="team_new", msg=info)
        return redirect("/teams")
    return page(view="team_new")


@app.route("/team/edit", methods=["GET", "POST"])
def team_edit():
    name = request.values.get("name") or request.args.get("t", "")
    team = find_team(name)
    if not team:
        abort(404)
    if request.method == "POST":
        f = request.form
        args = ["team", "modify", team["id"],
                "--display-name", f.get("display_name", "").strip(),
                "--type", f.get("type", "O")]
        if f.get("email"):
            args += ["--email", f["email"]]
        good, info = ok(run(args))
        if not good:
            return page(view="team_edit", team=fmt_team(team), msg=info)
        return redirect("/teams")
    return page(view="team_edit", team=fmt_team(team))


@app.route("/team/action", methods=["POST"])
def team_action():
    name, action = request.form.get("name", ""), request.form.get("a", "")
    team = find_team(name)
    if not team:
        abort(404)
    if action in ("archive", "restore", "delete"):
        ok(run(["team", action, team["id"], "--confirm"]))
    return redirect("/teams")


@app.route("/team/members", methods=["GET", "POST"])
def team_members():
    name = request.values.get("t", "")
    team = find_team(name)
    if not team:
        abort(404)
    if request.method == "POST":
        add = request.form.get("add", "").strip()
        if valid_username(add):
            ok(run(["team", "users", "add", team["id"], add]))
        return redirect(f"/team/members?t={name}")
    members_raw = listing(["user", "list", "--team", team["name"], "--all"]) or []
    members = [dict(username=m.get("username", ""), nickname=m.get("nickname", ""),
                    roles=m.get("scheme_roles", "") or m.get("roles", "")) for m in members_raw]
    return page(view="team_members", team=fmt_team(team), members=members)


@app.route("/team/member/remove", methods=["POST"])
def team_member_remove():
    name, user = request.form.get("t", ""), request.form.get("u", "")
    team = find_team(name)
    if team and valid_username(user):
        ok(run(["team", "users", "remove", team["id"], user]))
    return redirect(f"/team/members?t={name}")


# --------------------------------------------------------------------------- #
# Channels
# --------------------------------------------------------------------------- #
def fmt_channel(c):
    return dict(id=c.get("id", ""), name=c.get("name", ""),
                display_name=c.get("display_name", ""),
                team_name=c.get("team_name", c.get("team_id", "")),
                type=c.get("type", ""), purpose=c.get("purpose", ""),
                header=c.get("header", ""), created=fmt_ts(c.get("create_at")),
                delete_at=c.get("delete_at"))


def all_channels():
    found = []
    for t in listing(["team", "list"]) or []:
        for c in listing(["channel", "list", t["name"]]) or []:
            found.append({**c, "team_name": t["name"]})
    return found


def find_channel(cid):
    for c in all_channels():
        if c.get("id") == cid:
            return c
    return None


@app.route("/channels")
def channels_page():
    return page(view="channels", channels=[fmt_channel(c) for c in all_channels()])


@app.route("/channel/create", methods=["GET", "POST"])
def channel_create():
    teams_data = listing(["team", "list"]) or []
    if request.method == "POST":
        f = request.form
        name = f.get("name", "").strip()
        if not valid_slug(name):
            return page(view="channel_new", msg="Invalid channel slug.", teams=teams_data)
        args = ["channel", "create", "--team", f.get("team", ""),
                "--name", name, "--display-name", f.get("display_name", "").strip()]
        if f.get("type"):
            args += ["--type", f["type"]]
        if f.get("purpose"):
            args += ["--purpose", f["purpose"]]
        if f.get("header"):
            args += ["--header", f["header"]]
        good, info = ok(run(args))
        if not good:
            return page(view="channel_new", msg=info, teams=teams_data)
        return redirect("/channels")
    return page(view="channel_new", teams=teams_data)


@app.route("/channel/edit", methods=["GET", "POST"])
def channel_edit():
    cid = request.values.get("id") or request.args.get("c", "")
    ch = find_channel(cid)
    if not ch:
        abort(404)
    if request.method == "POST":
        f = request.form
        args = ["channel", "modify", cid, "--display-name", f.get("display_name", "").strip()]
        if f.get("purpose"):
            args += ["--purpose", f["purpose"]]
        if f.get("header"):
            args += ["--header", f["header"]]
        good, info = ok(run(args))
        if not good:
            return page(view="channel_edit", channel=fmt_channel(ch), msg=info)
        return redirect("/channels")
    return page(view="channel_edit", channel=fmt_channel(ch))


@app.route("/channel/action", methods=["POST"])
def channel_action():
    cid, action = request.form.get("id", ""), request.form.get("a", "")
    if action in ("archive", "unarchive", "delete"):
        ok(run(["channel", action, cid, "--confirm"]))
    return redirect("/channels")


@app.route("/channel/members", methods=["GET", "POST"])
def channel_members():
    cid = request.values.get("c", "")
    ch = find_channel(cid)
    if not ch:
        abort(404)
    if request.method == "POST":
        add = request.form.get("add", "").strip()
        if valid_username(add):
            ok(run(["channel", "users", "add", cid, add]))
        return redirect(f"/channel/members?c={cid}")
    members_raw = listing(["channel", "users", "list", cid]) or []
    members = [dict(username=m.get("username", ""), roles=m.get("roles", ""))
               for m in members_raw]
    return page(view="channel_members", channel=fmt_channel(ch), members=members)


@app.route("/channel/member/remove", methods=["POST"])
def channel_member_remove():
    cid, user = request.form.get("c", ""), request.form.get("u", "")
    if cid and valid_username(user):
        ok(run(["channel", "users", "remove", cid, user]))
    return redirect(f"/channel/members?c={cid}")


# --------------------------------------------------------------------------- #
# System / Config / Bots / Plugins / License
# --------------------------------------------------------------------------- #
@app.route("/system")
def system_page():
    info = {}
    data = listing(["system", "status"])
    if data:
        s = data[0] if isinstance(data, list) else data
        for k, v in s.items():
            info[k] = v
    info["service"] = "running" if running(SERVICE) else "stopped"
    db_name, db_desc, _ = database()
    info["database"] = f"{db_name} — {db_desc}"
    info["mmctl"] = MMCTL
    info["local_mode"] = "yes" if LOCAL else "no"
    return page(view="system", sysinfo=info)


@app.route("/system/busy", methods=["POST"])
def system_busy():
    ok(run(["system", "setbusy"]))
    return redirect("/system")


@app.route("/system/clear-busy", methods=["POST"])
def system_clear_busy():
    ok(run(["system", "clearbusy"]))
    return redirect("/system")


@app.route("/config")
def config_page():
    q = request.args.get("q", "").strip().lower()
    data = listing(["config", "show"]) or []
    cfg = data[0] if isinstance(data, list) and data else (data if isinstance(data, dict) else {})
    groups = []
    if isinstance(cfg, dict):
        for section, vals in cfg.items():
            if q and q not in section.lower():
                continue
            if isinstance(vals, dict):
                items = [(k, v) for k, v in vals.items() if not q or q in k.lower() or q in section.lower()]
                if items:
                    groups.append((section, items))
            else:
                groups.append((section, [("value", vals)]))
    return page(view="config", groups=groups, q=q)


@app.route("/config/set", methods=["POST"])
def config_set():
    path = request.form.get("path", "").strip()
    value = request.form.get("value", "")
    if path:
        ok(run(["config", "set", path, value]))
    return redirect("/config")


@app.route("/config/reload", methods=["POST"])
def config_reload():
    ok(run(["config", "reload"]))
    return redirect("/config")


@app.route("/bots")
def bots_page():
    data = listing(["bot", "list"]) or []
    bots = [dict(username=b.get("username", ""), display_name=b.get("display_name", ""),
                 owner_id=b.get("owner_id", ""), delete_at=b.get("delete_at")) for b in data]
    return page(view="bots", bots=bots)


@app.route("/bot/create", methods=["POST"])
def bot_create():
    f = request.form
    username = f.get("username", "").strip()
    if not valid_username(username):
        return redirect("/bots")
    args = ["bot", "create", "--username", username,
            "--display-name", f.get("display_name", "").strip()]
    if f.get("description"):
        args += ["--description", f["description"]]
    ok(run(args))
    return redirect("/bots")


@app.route("/bot/disable", methods=["POST"])
def bot_disable():
    b = request.form.get("b", "")
    if valid_username(b):
        ok(run(["bot", "disable", b, "--confirm"]))
    return redirect("/bots")


@app.route("/plugins")
def plugins_page():
    data = listing(["plugin", "list"]) or []
    plugins = [dict(id=p.get("id", ""), name=p.get("name", ""),
                    version=p.get("version", ""), state=p.get("state", "")) for p in data]
    return page(view="plugins", plugins=plugins)


@app.route("/plugin/action", methods=["POST"])
def plugin_action():
    pid, action = request.form.get("p", ""), request.form.get("a", "")
    if pid and action in ("enable", "disable"):
        ok(run(["plugin", action, pid]))
    return redirect("/plugins")


@app.route("/license")
def license_page():
    code, out, err = run(["license", "get"])
    text = out if code == 0 else (err or "No license information")
    return page(view="license", license_text=text)


@app.route("/license/upload", methods=["POST"])
def license_upload():
    up = request.files.get("file")
    if up and up.filename:
        tmp = "/tmp/mm_license_upload"
        up.save(tmp)
        ok(run(["license", "upload", tmp]))
    return redirect("/license")


# --------------------------------------------------------------------------- #
# Generic /cmd fallback
# --------------------------------------------------------------------------- #
def subcommands(path):
    out = run(path + ["--help"], 20)[1]
    m = re.search(r"Available Commands:\n(.*)", out, re.S)
    if not m:
        return {}, out
    block = re.split(r"\n\s*\n|\nFlags:", m.group(1))[0]
    found = re.findall(r"^\s+([a-z0-9][\w-]*)\s+(.*)$", block, re.M)
    return dict(found), out


def fields(help_text):
    usage = re.search(r"Usage:\n\s+(.*?)(?:\n\n|\Z)", help_text, re.S)
    usage_str = usage.group(1) if usage else ""
    targets = []
    for line in usage_str.splitlines():
        for token in line.split():
            if not token.startswith("-") and ("<" in token or "[" in token):
                t = token.strip("<>[]").rstrip(",")
                if t and t not in targets and t.lower() not in ("flags", "usage"):
                    targets.append(t)
    if not targets:
        targets = ["values (optional)"]
    block = re.search(r"\nFlags:\n(.*?)(?:\n\s*\n|\Z)", help_text, re.S)
    flags = re.findall(r"^\s+(?:-\w, )?--([\w-]+)(?: (\w+))?\s{2,}(.*)$",
                       block.group(1) if block else "", re.M)
    return targets, [f for f in flags if f[0] not in ("help", "confirm")]


def render_json_table(out):
    try:
        m = re.search(r"^[ \t]*[\[{]", out, re.M)
        if not m:
            return None
        data = json.JSONDecoder().raw_decode(out[m.start():])[0]
    except (ValueError, AttributeError):
        return None
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list) or not data:
        return None
    if isinstance(data[0], dict):
        headers = list(data[0].keys())
        rows = [[str(r.get(h, "")) for h in headers] for r in data if isinstance(r, dict)]
        return {"headers": headers, "rows": rows}
    return {"headers": ["value"], "rows": [[str(x)] for x in data]}


@app.route("/cmd", methods=["GET", "POST"])
def command():
    path = request.args.get("c", "").split()
    subs, help_text = subcommands([])
    for i, part in enumerate(path):
        if part not in subs:
            abort(404, "Unknown mmctl command.")
        subs, help_text = subcommands(path[:i + 1])
    risky = bool(RISKY & {w for p in path for w in p.split("-")})
    targets, flags = fields(help_text)
    ctx = dict(path=path, subs=subs, help=help_text, risky=risky, targets=targets, flags=flags)
    if request.method == "POST" and path:
        if risky and "sure" not in request.form:
            return page(msg="Tick the confirmation box.", **ctx)
        args = []
        for name, kind, _ in flags:
            v = request.form.get("f_" + name, "")
            if v:
                args.append(f"--{name}={v}" if kind else f"--{name}")
        try:
            values = [v for i in range(len(targets))
                      for v in shlex.split(request.form.get(f"t{i}", ""))]
        except ValueError as e:
            return page(msg=f"Check quotes: {e}", **ctx)
        if any(v.startswith("-") for v in values):
            return page(msg="Values cannot start with a dash.", **ctx)
        args += values
        if risky and "--confirm" in help_text and "--confirm" not in args:
            args.append("--confirm")
        code, out, err = run(path + args)
        ctx.update(code=code, output=(out + err).strip() or "(no output)",
                   rows_out=render_json_table(out) if code == 0 else None)
    return page(**ctx)


# --------------------------------------------------------------------------- #
if __name__ == "__main__":
    ensure_safe_startup()
    if not MMCTL:
        raise SystemExit("mmctl not found. Set MMCTL=/opt/mattermost/bin/mmctl")
    print(f"KYGnus GUI: http://{HOST}:{PORT}  mmctl: {MMCTL}")
    if not os.getenv("WEBGUI_PASSWORD"):
        print(f"One-time GUI password: {PASSWORD}")
    app.run(host=HOST, port=PORT, debug=False)
