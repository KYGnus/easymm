# easymm

**Mattermost Administration, Simplified.**

A lightweight, self-hosted web-based administration interface for [Mattermost](https://mattermost.com/), powered by [`mmctl`](https://docs.mattermost.com/manage/mmctl-command-line-tool.html).

easymm provides a clean and intuitive interface for managing Mattermost users, teams, channels, bots, plugins, configuration, and server operations — without having to manually type administrative commands.

Developed by **KYGnus**, easymm aims to make Mattermost administration more accessible, efficient, and straightforward.

<p align="center">
  <img src="image/easymm.png" alt="easymm dashboard" width="820">
</p>

---

## Table of Contents

- [Features](#features)
- [Screenshots](#screenshots)
- [Requirements](#requirements)
- [Installation](#installation)
  - [Debian/Ubuntu Package](#debianubuntu-package)
  - [Bare-metal Installation](#bare-metal-installation)
  - [Docker Installation](#docker-installation)
- [Configuration](#configuration)
- [Running easymm](#running-easymm)
- [Usage](#usage)
- [Security](#security)
- [Troubleshooting](#troubleshooting)
- [Building the Debian Package](#building-the-debian-package)
- [Project Structure](#project-structure)
- [Contributing](#contributing)
- [License](#license)
- [Developer & Brand Information](#developer--brand-information)

---

<a id="features"></a>
## Features

easymm provides a centralized web interface for Mattermost administration.

### Dashboard
- Overview of Mattermost server status.
- User statistics and KPI cards.
- Active, deactivated, administrator, and bot distribution.
- Monthly account creation statistics.
- Mattermost and database health monitoring.

### User Management
- List and inspect user accounts.
- Search and filter users.
- Create and edit users.
- Change user passwords.
- Activate and deactivate accounts.
- Delete users.
- Bulk user provisioning.

### Team Management
- List existing teams.
- Create and edit teams.
- Archive and restore teams.
- Delete teams.
- Manage team membership.

### Channel Management
- List and inspect channels.
- Create and edit channels.
- Archive and unarchive channels.
- Delete channels.
- Add and remove channel members.

### System Administration
- Mattermost system status.
- Busy and clear-busy operations.
- Start, restart, and stop Mattermost services.
- Database connectivity checks.

### Configuration Management
- View grouped configuration settings.
- Search and filter configuration keys.
- Edit individual configuration values.
- Reload configuration from disk.

### Bot Management
- List existing bots.
- Create bots.
- Disable bots.

### Plugin Management
- List installed plugins.
- Enable plugins.
- Disable plugins.

### License Management
- View Mattermost license information.
- Upload a license file.

### Advanced Command Interface
- Execute additional `mmctl` commands.
- Automatically discover available subcommands.
- Generate command forms from `mmctl --help` output.
- Access administrative operations not yet covered by dedicated pages.

---

<a id="screenshots"></a>
## Screenshots

The following screenshots demonstrate the easymm administration interface.

| Dashboard | Users |
|---|---|
| ![Dashboard](screenshots/dashboard.png) | ![Users](screenshots/users.png) |

| Teams | Channels |
|---|---|
| ![Teams](screenshots/teams.png) | ![Channels](screenshots/channels.png) |

---

<a id="requirements"></a>
## Requirements

- Python 3.10 or newer.
- Flask 2.2 or newer.
- `mmctl` installed on the Mattermost server.
- Appropriate Mattermost administrative permissions.
- Access to Mattermost configuration where required.
- systemd (optional, for service management operations).

---

<a id="installation"></a>
## Installation

<a id="debianubuntu-package"></a>
### Debian/Ubuntu Package

**Recommended installation method.**

Install the Debian package:

```bash
sudo apt install ./easymm_1.0.0_amd64.deb
```

<a id="bare-metal-installation"></a>
### Bare-metal Installation

For manual installation, clone the repository and install the Python dependencies.

<a id="docker-installation"></a>
### Docker Installation

Docker deployment can be used for environments where containerized application management is preferred. Ensure the container has the required access to the Mattermost server and `mmctl`.

---

<a id="configuration"></a>
## Configuration

easymm supports environment-based configuration.

| Variable | Description |
|---|---|
| `MMCTL` | Path to the mmctl executable |
| `MMCTL_LOCAL` | Enable local mmctl execution |
| `WEBGUI_HOST` | Web interface bind address |
| `WEBGUI_PORT` | Web interface port |
| `WEBGUI_PASSWORD` | Web interface authentication password |
| `MM_SERVICE` | Mattermost system service name |

For production environments, use appropriate access restrictions and a secure reverse proxy.

---

<a id="running-easymm"></a>
## Running easymm

After installation, start the application using the available easymm service or executable.

The default web interface configuration uses:

```text
Host: 127.0.0.1
Port: 8085
```

Open the application in your browser:

```text
http://127.0.0.1:8085
```

---

<a id="usage"></a>
## Usage

After accessing the web interface:

1. Authenticate using the configured application password.
2. Open the dashboard to inspect server health and statistics.
3. Navigate to the relevant administration section.
4. Manage users, teams, channels, bots, plugins, and configuration.
5. Use the Advanced Command Interface for additional `mmctl` operations.

Operations that can modify or delete Mattermost resources should be reviewed carefully before execution.

---

<a id="security"></a>
## Security

**Important: easymm provides administrative access to your Mattermost installation.**

Some operations can permanently modify or delete users, teams, channels, and other resources.

Recommended security practices:

- Run easymm only on trusted servers.
- Bind the application to `127.0.0.1` by default.
- Use a reverse proxy with HTTPS/TLS for remote access.
- Protect the application with a strong password.
- Restrict access to trusted administrators.
- Avoid exposing the Flask development server directly to the public internet.
- Apply appropriate Linux permissions to Mattermost configuration files.
- Back up Mattermost data and configuration before performing destructive operations.

Use easymm only on Mattermost installations you own or are authorized to administer.

---

<a id="troubleshooting"></a>
## Troubleshooting

### mmctl not found

Verify that `mmctl` is installed and accessible:

```bash
which mmctl
mmctl version
```

If necessary, configure its absolute path using the `MMCTL` environment variable.

### Mattermost connection problems

Verify Mattermost service status:

```bash
sudo systemctl status mattermost
```

Check the `mmctl` connection and authentication configuration.

### Permission errors

Ensure the application process has the necessary permissions to execute `mmctl` and access the required Mattermost resources.

---

<a id="building-the-debian-package"></a>
## Building the Debian Package

The project supports Debian package distribution.

Refer to the repository's packaging files and build instructions for the required dependencies and package-generation procedure.

---

<a id="project-structure"></a>
## Project Structure

The application is designed around a lightweight architecture:

- Python application.
- Flask web framework.
- Server-side HTML templates.
- `mmctl` command-line integration.
- No separate JavaScript build system.
- No dedicated application database.

The administration interface and its command execution logic are maintained in a single Python application.

---

<a id="contributing"></a>
## Contributing

Contributions, bug reports, suggestions, and improvements are welcome.

You can explore the source code, report issues, or contribute through the GitHub repository.

[GitHub – KYGnus/easymm](https://github.com/KYGnus/easymm)

---

<a id="license"></a>
## License

See the [LICENSE](LICENSE) file in the repository for licensing terms.

---

<a id="developer--brand-information"></a>
## Developer & Brand Information

**Developer:** KYGnus

KYGnus is an independent technology initiative focused on open-source software, Linux-based infrastructure, security engineering, and Circular Engineering.

KYGnus develops practical software and technology solutions with an emphasis on transparency, software freedom, and responsible engineering.

| Resource | Information |
|---|---|
| Developer | KYGnus |
| Website | [kygnus.github.io](https://kygnus.github.io/) |
| GitHub | [github.com/KYGnus](https://github.com/KYGnus) |
| Email | [kygnus.co@proton.me](mailto:kygnus.co@proton.me) |
| Project Repository | [github.com/KYGnus/easymm](https://github.com/KYGnus/easymm) |

---

<p align="center">
  <strong>KYGnus</strong><br>
  Open minds, green solutions.
</p>

<p align="center">
  <em>Mattermost Administration, Simplified.</em>
</p>