# easymm

A self-hosted web GUI for [`mmctl`](https://docs.mattermost.com/manage/mmctl-command-line-tool.html).
Manage users, teams, channels, bots, plugins, config, and server status from a
browser — no commands to type.

<p align="center">
  <img src="image/easymm.png" alt="easymm dashboard" width="820">
</p>

> ⚠️ **This tool can delete users, teams, and channels.**
> Run it only on servers you control, bind it to `127.0.0.1`, and put it behind
> a reverse proxy with TLS and authentication. See [Security](#security).

---

## Table of contents

- [Features](#features)
- [Screenshots](#screenshots)
- [Requirements](#requirements)
- [Installation](#installation)
  - [Option 1 — Debian/Ubuntu `.deb` package](#option-1--debianubuntu-deb-package)
  - [Option 2 — Bare-metal with pip](#option-2--bare-metal-with-pip)
  - [Option 3 — Docker](#option-3--docker)
- [Configuration](#configuration)
- [Running easymm](#running-easymm)
- [Usage](#usage)
- [Security](#security)
- [Troubleshooting](#troubleshooting)
- [Building the `.deb` yourself](#building-the-deb-yourself)
- [Project layout](#project-layout)
- [Contributing](#contributing)
- [License](#license)
- [Author](#author)

---

## Features

- **Dashboard** with KPI cards and pie charts:
  - user distribution (active / deactivated / admins / bots)
  - new accounts by month (last 12 months)
  - service health (Mattermost + database)
- **Users** — list all fields, search, create, edit, change password, activate,
  deactivate, delete, bulk provisioning from CSV-like text.
- **Teams** — list, create, edit, archive, restore, delete, add/remove members.
- **Channels** — list, create, edit, archive, unarchive, delete, add/remove members.
- **System** — `mmctl system status`, busy/clear-busy, service Start/Restart/Stop,
  database reachability.
- **Configuration** — grouped key/value view, filter, edit single key, reload from disk.
- **Bots** — list, create, disable.
- **Plugins** — list, enable, disable.
- **License** — view and upload.
- **Advanced** — generic `/cmd` fallback for any mmctl subcommand not yet wrapped,
  with a form generated from `mmctl <path> --help`.

Everything runs from a single Python file (`easymm.py`). No database, no
JavaScript build step, no Node.js.

---

## Screenshots

| Dashboard | Users |
|---|---|
| ![Dashboard](screenshots/dashboard.png) | ![Users](screenshots/users.png) |

| Teams | Channels |
|---|---|
| ![Teams](screenshots/teams.png) | ![Channels](screenshots/channels.png) |

> Add your own PNGs under `screenshots/`.

---

## Requirements

- **Python** 3.10 or newer
- **Flask** 2.2+ (3.x recommended) — installed automatically by the `.deb` or `pip`
- **`mmctl`** installed on the same host, with access to the Mattermost server
- **Mattermost config** readable at `/opt/mattermost/config/config.json`
  (only used to read the database driver for the health check)
- **systemd** (optional) — only if you want the Start/Restart/Stop buttons
  on the dashboard to work

---

## Installation

### Option 1 — Debian/Ubuntu `.deb` package

**Recommended.** One command installs the app, its dependencies, and the
`easymm` command.

```bash
sudo apt install ./easymm_1.0.0_amd64.deb
