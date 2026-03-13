# setup-tds

PowerShell script to diagnose and configure WinRM HTTPS on TDS machines behind NAT, where IIS already owns port 443.

## Quick Start

Run directly from the remote TDS machine (elevated PowerShell):

```powershell
# Diagnose only (read-only, safe to run anytime)
iex "& { $(irm https://raw.githubusercontent.com/handyMay/setup-tds/main/Enable-WinRM.ps1) }"

# Diagnose + Setup WinRM HTTPS
iex "& { $(irm https://raw.githubusercontent.com/handyMay/setup-tds/main/Enable-WinRM.ps1) } -Mode Setup"

# Custom port (if not 443)
iex "& { $(irm https://raw.githubusercontent.com/handyMay/setup-tds/main/Enable-WinRM.ps1) } -Mode Setup -Port 8443"
```

## What It Does

### Diagnose Mode (default)

Runs 13 read-only checks:

| # | Check | Purpose |
|---|-------|---------|
| 1 | Machine Identity | Hostname, FQDN, domain, OS, PS version |
| 2 | Network Interfaces | All IPv4 addresses |
| 3 | WinRM Service | Running/stopped, start type |
| 4 | WinRM Config | Full service configuration |
| 5 | WinRM Listeners | HTTPS listener and port presence |
| 6 | Auth Methods | Basic, Kerberos, Negotiate, etc. |
| 7 | SSL Certificates | All certs with expiry status |
| 8 | Bound Certificate | Cert bound to HTTPS listener |
| 9 | Port State | What process owns the target port |
| 10 | IIS/HTTP.sys Conflict | 6 sub-checks for safe coexistence |
| 11 | Firewall Rules | Inbound rules for the target port |
| 12 | Azure Reminder | Manual NSG/NAT checks |
| 13 | Self-Test | `Test-WSMan` over SSL |

### Setup Mode

After diagnostics, configures:

1. **Finds a valid SSL certificate** (or creates self-signed)
2. **Checks HTTP.sys SSL binding** on port 443
3. **Sets WinRM service certificate** thumbprint
4. **Enables Compatibility HTTPS Listener** — shares port 443 with IIS via HTTP.sys URL prefix routing (`/wsman`)
5. **Enables Basic auth** — required for cross-domain connections
6. **Verifies encryption** (`AllowUnencrypted = false`)
7. **Restarts WinRM** and validates

## Connecting from Your Client

After setup, connect from your local machine:

```powershell
$cred = Get-Credential   # domain\username or local admin
Enter-PSSession -ConnectionUri https://<EXTERNAL_HOST>:<NAT_PORT>/wsman `
    -Credential $cred `
    -Authentication Basic `
    -SessionOption (New-PSSessionOption -SkipCACheck -SkipCNCheck)
```

Example with NAT mapping `40010 → 443`:

```powershell
$cred = Get-Credential
Enter-PSSession -ConnectionUri https://to1tdsprdo1.canadacentral.cloudapp.azure.com:40010/wsman `
    -Credential $cred `
    -Authentication Basic `
    -SessionOption (New-PSSessionOption -SkipCACheck -SkipCNCheck)
```

## Requirements

- **Windows Server** with PowerShell 5.1+
- **Administrator** privileges on the target machine
- Port 443 owned by **HTTP.sys** (IIS) — the script shares it, doesn't replace it

## How It Works

On TDS machines, IIS owns port 443 via HTTP.sys. A standalone WinRM HTTPS listener cannot bind to that port. Instead, this script enables the **WinRM Compatibility HTTPS Listener**, which registers the `/wsman` URL prefix in HTTP.sys, allowing WinRM to coexist with IIS on the same port.
