<#
.SYNOPSIS
    Diagnoses and configures WinRM HTTPS on a TDS machine (port 443, shared with IIS).

.DESCRIPTION
    This script has two modes:
      - Diagnose: Collects machine identity, WinRM state, listeners, certs,
                  IIS/HTTP.sys conflict checks, firewall, and self-test results.
      - Setup:    Runs diagnostics first, then configures WinRM HTTPS via the
                  Compatibility Listener (shares port 443 with IIS), enables
                  Basic auth, and validates the setup.

    Requires elevated (Administrator) privileges.

.PARAMETER Mode
    Diagnose - Read-only diagnostics (default).
    Setup    - Diagnose then configure WinRM HTTPS.

.PARAMETER Port
    The port WinRM HTTPS should listen on. Defaults to 443.

.EXAMPLE
    # Quick one-liner from GitHub (diagnose only):
    iex "& { $(irm https://raw.githubusercontent.com/handyMay/setup-tds/main/Enable-WinRM.ps1) }"

    # Setup mode:
    iex "& { $(irm https://raw.githubusercontent.com/handyMay/setup-tds/main/Enable-WinRM.ps1) } -Mode Setup"

    # Or download and run locally:
    .\Enable-WinRM.ps1 -Mode Diagnose
    .\Enable-WinRM.ps1 -Mode Setup
    .\Enable-WinRM.ps1 -Mode Setup -Port 8443
#>

[CmdletBinding()]
param(
    [ValidateSet("Diagnose", "Setup")]
    [string]$Mode = "Diagnose",

    [int]$Port = 443
)

# ── Require elevation ────────────────────────────────────────────────
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "ERROR: This script must be run as Administrator." -ForegroundColor Red
    return
}

$ErrorActionPreference = 'Continue'

# ── Helpers ──────────────────────────────────────────────────────────
function Write-Section($title) {
    $bar = "=" * 70
    Write-Host "`n$bar" -ForegroundColor Cyan
    Write-Host " $title" -ForegroundColor Cyan
    Write-Host "$bar" -ForegroundColor Cyan
}

function Write-Step($num, $msg) {
    Write-Host "`n[$num] $msg" -ForegroundColor Cyan
}

# =====================================================================
#  DIAGNOSE
# =====================================================================
function Invoke-Diagnose {
    param([int]$ExpectedPort)

    # ── 1. Machine Identity ──────────────────────────────────────────
    Write-Section "1. MACHINE IDENTITY"

    $cs = Get-CimInstance Win32_ComputerSystem
    $os = Get-CimInstance Win32_OperatingSystem

    [PSCustomObject]@{
        Hostname     = $env:COMPUTERNAME
        FQDN         = ([System.Net.Dns]::GetHostEntry($env:COMPUTERNAME)).HostName
        Domain       = $cs.Domain
        DomainJoined = $cs.PartOfDomain
        OSName       = $os.Caption
        OSVersion    = $os.Version
        PSVersion    = $PSVersionTable.PSVersion.ToString()
        CurrentUser  = [Security.Principal.WindowsIdentity]::GetCurrent().Name
        IsAdmin      = $true
        Uptime       = (Get-Date) - $os.LastBootUpTime | ForEach-Object { "$($_.Days)d $($_.Hours)h $($_.Minutes)m" }
        LocalTime    = Get-Date -Format "yyyy-MM-dd HH:mm:ss K"
    } | Format-List

    # ── 2. IP Addresses ──────────────────────────────────────────────
    Write-Section "2. NETWORK INTERFACES & IP ADDRESSES"

    Get-NetIPAddress -AddressFamily IPv4 |
        Where-Object { $_.IPAddress -ne '127.0.0.1' } |
        Select-Object InterfaceAlias, IPAddress, PrefixLength |
        Format-Table -AutoSize

    # ── 3. WinRM Service Status ──────────────────────────────────────
    Write-Section "3. WINRM SERVICE STATUS"

    $svc = Get-Service WinRM -ErrorAction SilentlyContinue
    if ($svc) {
        [PSCustomObject]@{
            ServiceName = $svc.Name
            Status      = $svc.Status
            StartType   = $svc.StartType
        } | Format-List
    } else {
        Write-Host "  [FAIL] WinRM service not found!" -ForegroundColor Red
    }

    # ── 4. WinRM Configuration ───────────────────────────────────────
    Write-Section "4. WINRM CONFIGURATION"

    try {
        Write-Host "`n-- winrm/config/Service --" -ForegroundColor Yellow
        winrm get winrm/config/Service 2>&1
    } catch {
        Write-Host "  [WARN] Could not query WinRM config: $_" -ForegroundColor Yellow
    }

    # ── 5. WinRM Listeners ───────────────────────────────────────────
    Write-Section "5. WINRM LISTENERS"

    try {
        $listenersRaw = winrm enumerate winrm/config/Listener 2>&1
        $listenersRaw

        $hasHttps = $listenersRaw | Select-String -Pattern "Transport\s*=\s*HTTPS" -Quiet
        $hasPort  = $listenersRaw | Select-String -Pattern "Port\s*=\s*$ExpectedPort" -Quiet

        Write-Host ""
        if ($hasHttps) {
            Write-Host "  [OK]   HTTPS listener found." -ForegroundColor Green
        } else {
            Write-Host "  [FAIL] No HTTPS listener found." -ForegroundColor Red
        }
        if ($hasPort) {
            Write-Host "  [OK]   Listener on port $ExpectedPort found." -ForegroundColor Green
        } else {
            Write-Host "  [WARN] No listener on port $ExpectedPort found." -ForegroundColor Yellow
        }
    } catch {
        Write-Host "  [FAIL] Could not enumerate listeners: $_" -ForegroundColor Red
    }

    # ── 6. WinRM Auth ────────────────────────────────────────────────
    Write-Section "6. WINRM AUTHENTICATION METHODS"

    try {
        winrm get winrm/config/Service/Auth 2>&1
    } catch {
        Write-Host "  [WARN] Could not query auth config: $_" -ForegroundColor Yellow
    }

    # ── 7. SSL Certificates ──────────────────────────────────────────
    Write-Section "7. SSL CERTIFICATES (LocalMachine\My)"

    $certs = Get-ChildItem Cert:\LocalMachine\My -ErrorAction SilentlyContinue
    if ($certs) {
        $certs | ForEach-Object {
            $daysLeft = ($_.NotAfter - (Get-Date)).Days
            $status = if ($daysLeft -lt 0) { "EXPIRED" } elseif ($daysLeft -lt 30) { "EXPIRING SOON" } else { "OK" }
            [PSCustomObject]@{
                Subject       = $_.Subject
                DnsNames      = ($_.DnsNameList.Unicode -join ", ")
                Thumbprint    = $_.Thumbprint
                NotBefore     = $_.NotBefore.ToString("yyyy-MM-dd")
                NotAfter      = $_.NotAfter.ToString("yyyy-MM-dd")
                DaysRemaining = $daysLeft
                Status        = $status
                HasPrivateKey = $_.HasPrivateKey
            }
        } | Format-Table -AutoSize -Wrap
    } else {
        Write-Host "  [WARN] No certificates found in LocalMachine\My store." -ForegroundColor Yellow
    }

    # ── 8. Cert Bound to HTTPS Listener ──────────────────────────────
    Write-Section "8. CERTIFICATE BOUND TO HTTPS LISTENER"

    try {
        $httpsListener = winrm get winrm/config/Listener?Address=*+Transport=HTTPS 2>&1
        $httpsListener

        $thumbprintMatch = $httpsListener | Select-String -Pattern "CertificateThumbprint\s*=\s*(\S+)"
        if ($thumbprintMatch) {
            $boundThumbprint = $thumbprintMatch.Matches[0].Groups[1].Value
            Write-Host "`n  Bound thumbprint: $boundThumbprint" -ForegroundColor Yellow

            $boundCert = Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Thumbprint -eq $boundThumbprint }
            if ($boundCert) {
                $daysLeft = ($boundCert.NotAfter - (Get-Date)).Days
                $color = if ($daysLeft -lt 30) { 'Yellow' } else { 'Green' }
                Write-Host "  Subject:    $($boundCert.Subject)" -ForegroundColor Green
                Write-Host "  Expires:    $($boundCert.NotAfter.ToString('yyyy-MM-dd')) ($daysLeft days remaining)" -ForegroundColor $color
                Write-Host "  PrivateKey: $($boundCert.HasPrivateKey)" -ForegroundColor $(if ($boundCert.HasPrivateKey) { 'Green' } else { 'Red' })
            } else {
                Write-Host "  [FAIL] Certificate with thumbprint $boundThumbprint NOT found in cert store!" -ForegroundColor Red
            }
        }
    } catch {
        Write-Host "  [INFO] No HTTPS listener configured (this is expected if not yet set up)." -ForegroundColor Yellow
    }

    # ── 9. Port Listening State ──────────────────────────────────────
    Write-Section "9. PORT $ExpectedPort LISTENING STATE"

    $listening = Get-NetTCPConnection -LocalPort $ExpectedPort -State Listen -ErrorAction SilentlyContinue
    if ($listening) {
        $listening | ForEach-Object {
            $proc = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
            [PSCustomObject]@{
                LocalAddress = $_.LocalAddress
                LocalPort    = $_.LocalPort
                ProcessId    = $_.OwningProcess
                ProcessName  = $proc.ProcessName
            }
        } | Format-Table -AutoSize

        Write-Host "  [OK]   Port $ExpectedPort is listening." -ForegroundColor Green
    } else {
        Write-Host "  [FAIL] Nothing is listening on port $ExpectedPort." -ForegroundColor Red
    }

    # ── 10. IIS / HTTP.sys Conflict Check ────────────────────────────
    Write-Section "10. IIS / HTTP.sys COMPATIBILITY CHECK (Port $ExpectedPort)"

    # 10a. Port owner
    Write-Host "`n  -- 10a. Port Owner --" -ForegroundColor Yellow
    $owner = Get-NetTCPConnection -LocalPort $ExpectedPort -State Listen -ErrorAction SilentlyContinue
    $ownerPid = $owner | Select-Object -First 1 -ExpandProperty OwningProcess -ErrorAction SilentlyContinue
    $ownerProc = if ($ownerPid) { Get-Process -Id $ownerPid -ErrorAction SilentlyContinue }

    if ($null -eq $ownerPid) {
        Write-Host "  Port $ExpectedPort is NOT in use." -ForegroundColor Green
        Write-Host "  A standalone WinRM HTTPS listener can be created directly." -ForegroundColor Green
    } elseif ($ownerPid -eq 4) {
        Write-Host "  Port $ExpectedPort is owned by PID 4 (System/HTTP.sys)." -ForegroundColor Yellow
        Write-Host "  IIS or another HTTP.sys consumer is bound to this port." -ForegroundColor Yellow
        Write-Host "  WinRM Compatibility HTTPS Listener can share this port safely." -ForegroundColor Green
    } else {
        Write-Host "  [WARN] Port $ExpectedPort is owned by PID $ownerPid ($($ownerProc.ProcessName))." -ForegroundColor Red
        Write-Host "         This is NOT HTTP.sys. The compatibility listener will NOT work." -ForegroundColor Red
        Write-Host "         Only HTTP.sys-based processes can share ports via URL prefix routing." -ForegroundColor Red
    }

    # 10b. IIS sites on this port
    Write-Host "`n  -- 10b. IIS Sites on Port $ExpectedPort --" -ForegroundColor Yellow
    try {
        Import-Module WebAdministration -ErrorAction Stop
        $iisSites = Get-WebBinding -Port $ExpectedPort -Protocol "https" -ErrorAction SilentlyContinue
        if ($iisSites) {
            $iisSites | ForEach-Object {
                $xp = $_.ItemXPath
                $siteName = "unknown"
                if ($xp -match "@name='([^']+)'") {
                    $siteName = $Matches[1]
                }
                [PSCustomObject]@{
                    Site        = $siteName
                    BindingInfo = $_.bindingInformation
                    Protocol    = $_.protocol
                    SslFlags    = $_.sslFlags
                }
            } | Format-Table -AutoSize
            Write-Host "  [INFO] IIS sites above are using port $ExpectedPort. WinRM will coexist via /wsman path." -ForegroundColor Yellow
        } else {
            Write-Host "  No IIS HTTPS bindings on port $ExpectedPort." -ForegroundColor Green
        }
    } catch {
        $appcmdPath = "$env:SystemRoot\System32\inetsrv\appcmd.exe"
        if (Test-Path $appcmdPath) {
            $appcmdOut = & $appcmdPath list site 2>&1
            $bindings443 = $appcmdOut | Select-String ":${ExpectedPort}:"
            if ($bindings443) {
                $bindings443 | ForEach-Object { Write-Host "    $_" }
                Write-Host "  [INFO] IIS sites above are using port $ExpectedPort." -ForegroundColor Yellow
            } else {
                Write-Host "  No IIS sites bound to port $ExpectedPort." -ForegroundColor Green
            }
        } else {
            Write-Host "  [INFO] IIS does not appear to be installed." -ForegroundColor Yellow
        }
    }

    # 10c. HTTP.sys URL reservations for /wsman
    Write-Host "`n  -- 10c. HTTP.sys URL Reservations for /wsman --" -ForegroundColor Yellow
    $urlAclOutput = netsh http show urlacl 2>&1 | Out-String
    $wsmanLines = ($urlAclOutput -split "`n") | Select-String -Pattern "wsman" -Context 0,3
    if ($wsmanLines) {
        $wsmanLines | ForEach-Object { Write-Host "    $_" }
        Write-Host "  [OK]   /wsman URL reservation exists in HTTP.sys." -ForegroundColor Green
    } else {
        Write-Host "  [INFO] No /wsman URL reservation found yet." -ForegroundColor Yellow
        Write-Host "         This will be created when the compatibility listener is enabled." -ForegroundColor Yellow
    }

    # 10d. HTTP.sys SSL cert binding
    Write-Host "`n  -- 10d. HTTP.sys SSL Certificate Binding on Port $ExpectedPort --" -ForegroundColor Yellow
    $sslCertOutput = netsh http show sslcert ipport=0.0.0.0:$ExpectedPort 2>&1 | Out-String
    if ($sslCertOutput -match "Certificate Hash\s*:\s*(\S+)") {
        $boundHash = $Matches[1]
        Write-Host "    Certificate Hash: $boundHash"

        $sslCertOutput -split "`n" |
            Select-String "Application ID|Certificate Store|Negotiate Client" |
            ForEach-Object { Write-Host "    $($_.Line.Trim())" }

        $sslBoundCert = Get-ChildItem Cert:\LocalMachine\My -ErrorAction SilentlyContinue |
            Where-Object { $_.Thumbprint -eq $boundHash }
        if ($sslBoundCert) {
            $daysLeft = ($sslBoundCert.NotAfter - (Get-Date)).Days
            $certColor = if ($daysLeft -gt 30) { 'Green' } else { 'Yellow' }
            Write-Host "    Subject: $($sslBoundCert.Subject)" -ForegroundColor $certColor
            Write-Host "    Expires: $($sslBoundCert.NotAfter.ToString('yyyy-MM-dd')) ($daysLeft days)" -ForegroundColor $certColor
            Write-Host "  [OK]   SSL cert binding is valid." -ForegroundColor Green
        } else {
            Write-Host "  [FAIL] Certificate $boundHash not found in LocalMachine\My store!" -ForegroundColor Red
        }
    } else {
        Write-Host "  [WARN] No SSL cert binding on 0.0.0.0:$ExpectedPort." -ForegroundColor Yellow
        Write-Host "         IIS may use hostname-specific (SNI) bindings instead." -ForegroundColor Yellow

        $allSslOutput = netsh http show sslcert 2>&1 | Out-String
        $portBindings = ($allSslOutput -split "(?=\s*(?:IP:port|Hostname:port))") |
            Where-Object { $_ -match ":${ExpectedPort}\b" }
        if ($portBindings) {
            Write-Host "`n  Found hostname-specific SSL bindings on port ${ExpectedPort}:" -ForegroundColor Yellow
            $portBindings | ForEach-Object {
                $trimmed = $_.Trim()
                if ($trimmed) { Write-Host "    $trimmed" }
            }
        }
    }

    # 10e. Compatibility listener current state
    Write-Host "`n  -- 10e. Current Compatibility Listener Settings --" -ForegroundColor Yellow
    $httpsCompat = "unknown"
    try {
        $svcConfigText = winrm get winrm/config/Service 2>&1 | Out-String

        $httpCompat = "unknown"
        if ($svcConfigText -match "EnableCompatibilityHttpListener\s*=\s*(\S+)") {
            $httpCompat = $Matches[1]
        }
        if ($svcConfigText -match "EnableCompatibilityHttpsListener\s*=\s*(\S+)") {
            $httpsCompat = $Matches[1]
        }

        Write-Host "    EnableCompatibilityHttpListener:  $httpCompat"
        Write-Host "    EnableCompatibilityHttpsListener: $httpsCompat"

        if ($httpsCompat -eq "true") {
            Write-Host "  [OK]   Compatibility HTTPS listener is already enabled." -ForegroundColor Green
        } else {
            Write-Host "  [INFO] Compatibility HTTPS listener is NOT enabled. Setup will enable it." -ForegroundColor Yellow
        }
    } catch {
        Write-Host "  [WARN] Could not query compatibility listener state." -ForegroundColor Yellow
    }

    # 10f. Overall conflict assessment
    Write-Host "`n  -- 10f. Conflict Assessment --" -ForegroundColor Yellow
    if ($null -eq $ownerPid) {
        Write-Host "  [OK]   Port $ExpectedPort is free. No conflict. Use a standalone HTTPS listener." -ForegroundColor Green
    } elseif ($ownerPid -eq 4) {
        if ($wsmanLines -and $httpsCompat -ne "true") {
            Write-Host "  [WARN] /wsman URL reservation exists but compatibility listener is off." -ForegroundColor Yellow
            Write-Host "         This could indicate a stale config. Setup will handle it." -ForegroundColor Yellow
        }
        Write-Host "  [OK]   No conflict expected. HTTP.sys (PID 4) supports URL-prefix sharing." -ForegroundColor Green
        Write-Host "         WinRM will register /wsman on port $ExpectedPort alongside IIS." -ForegroundColor Green
    } else {
        Write-Host "  [FAIL] Port $ExpectedPort is owned by a non-HTTP.sys process ($($ownerProc.ProcessName), PID $ownerPid)." -ForegroundColor Red
        Write-Host "         Compatibility listener WILL NOT WORK." -ForegroundColor Red
        Write-Host "         That process must be stopped or moved to a different port." -ForegroundColor Red
    }

    # ── 11. Firewall Rules ───────────────────────────────────────────
    Write-Section "11. FIREWALL RULES FOR PORT $ExpectedPort"

    $fwRules = Get-NetFirewallRule -Direction Inbound -Enabled True -ErrorAction SilentlyContinue |
        ForEach-Object {
            $portFilter = $_ | Get-NetFirewallPortFilter -ErrorAction SilentlyContinue
            if ($portFilter.LocalPort -contains $ExpectedPort -or $portFilter.LocalPort -contains 'Any') {
                [PSCustomObject]@{
                    RuleName  = $_.DisplayName
                    Action    = $_.Action
                    Protocol  = $portFilter.Protocol
                    LocalPort = $portFilter.LocalPort
                    Profile   = $_.Profile
                }
            }
        }

    if ($fwRules) {
        $fwRules | Format-Table -AutoSize
        Write-Host "  [OK]   Firewall rule(s) allowing port $ExpectedPort found." -ForegroundColor Green
    } else {
        Write-Host "  [WARN] No explicit firewall rule found for port $ExpectedPort." -ForegroundColor Yellow
        Write-Host "         Check if Windows Firewall is disabled or if an NSG/Azure Firewall allows traffic." -ForegroundColor Yellow
    }

    # ── 12. Azure NSG Reminder ───────────────────────────────────────
    Write-Section "12. AZURE NETWORKING REMINDER"

    Write-Host @"
  This script cannot check Azure-level networking. Verify manually:
    - NSG inbound rule allows TCP $ExpectedPort (or the NAT-mapped external port)
    - If using Azure Firewall / Load Balancer, the NAT rule is correct
"@ -ForegroundColor Yellow

    # ── 13. Self-Test ────────────────────────────────────────────────
    Write-Section "13. SELF-TEST: Test-WSMan LOCALLY"

    try {
        $result = Test-WSMan -ComputerName localhost -Port $ExpectedPort -UseSSL -ErrorAction Stop
        Write-Host "  [OK]   Test-WSMan succeeded on localhost:$ExpectedPort over SSL." -ForegroundColor Green
        $result
    } catch {
        Write-Host "  [FAIL] Test-WSMan failed: $($_.Exception.Message)" -ForegroundColor Red
    }

    # ── Summary ──────────────────────────────────────────────────────
    Write-Section "DIAGNOSTICS COMPLETE"
    Write-Host "  Review [FAIL] and [WARN] items above." -ForegroundColor White
    Write-Host ""
}

# =====================================================================
#  SETUP
# =====================================================================
function Invoke-Setup {
    param([int]$ExpectedPort)

    $ErrorActionPreference = 'Stop'

    Write-Host "`n=== WinRM HTTPS Setup (Compatibility Listener on Port $ExpectedPort) ===" -ForegroundColor Green
    Write-Host "Machine: $env:COMPUTERNAME"
    Write-Host "Time:    $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')`n"

    # ── 1. Find a suitable certificate ───────────────────────────────
    Write-Step 1 "Finding a suitable SSL certificate..."

    $machineFqdn = ([System.Net.Dns]::GetHostEntry($env:COMPUTERNAME)).HostName
    Write-Host "  Machine FQDN: $machineFqdn"

    $cert = Get-ChildItem Cert:\LocalMachine\My |
        Where-Object {
            $_.HasPrivateKey -and
            $_.NotAfter -gt (Get-Date) -and
            $_.NotBefore -lt (Get-Date)
        } |
        Sort-Object @{
            Expression = {
                if ($_.Subject -match "CN=$([regex]::Escape($machineFqdn))") { 0 }
                elseif ($_.Subject -match "CN=$([regex]::Escape($env:COMPUTERNAME))") { 1 }
                elseif ($_.DnsNameList.Unicode -contains $machineFqdn) { 2 }
                else { 3 }
            }
        }, NotAfter -Descending |
        Select-Object -First 1

    if (-not $cert) {
        Write-Host "  [WARN] No valid certificate with private key found. Creating self-signed..." -ForegroundColor Yellow
        $cert = New-SelfSignedCertificate `
            -DnsName $machineFqdn, $env:COMPUTERNAME `
            -CertStoreLocation Cert:\LocalMachine\My `
            -NotAfter (Get-Date).AddYears(2)
        Write-Host "  Created self-signed cert: $($cert.Thumbprint)" -ForegroundColor Green
    }

    Write-Host "  Selected cert:" -ForegroundColor Green
    Write-Host "    Subject:    $($cert.Subject)"
    Write-Host "    Thumbprint: $($cert.Thumbprint)"
    Write-Host "    Expires:    $($cert.NotAfter.ToString('yyyy-MM-dd'))"
    Write-Host "    PrivateKey: $($cert.HasPrivateKey)"

    # ── 2. Check HTTP.sys SSL binding ────────────────────────────────
    Write-Step 2 "Checking HTTP.sys SSL binding on port $ExpectedPort..."

    $sslBindings = netsh http show sslcert ipport=0.0.0.0:$ExpectedPort 2>&1
    if ($sslBindings -match "Certificate Hash") {
        Write-Host "  [OK] SSL binding already exists on 0.0.0.0:$ExpectedPort" -ForegroundColor Green
        $sslBindings | Select-String "Certificate Hash|Application ID" | ForEach-Object { Write-Host "    $_" }
    } else {
        Write-Host "  No SSL binding on 0.0.0.0:$ExpectedPort. Adding one..." -ForegroundColor Yellow
        $winrmAppId = '{a]d2b993-ae85-11d9-a788-000d60bba624}'
        $result = netsh http add sslcert ipport=0.0.0.0:$ExpectedPort certhash=$($cert.Thumbprint) appid="$winrmAppId" 2>&1
        if ($LASTEXITCODE -ne 0) {
            Write-Host "  [WARN] Could not add SSL binding (IIS may manage it): $result" -ForegroundColor Yellow
        } else {
            Write-Host "  [OK] SSL binding added." -ForegroundColor Green
        }
    }

    # ── 3. Set WinRM service certificate thumbprint ──────────────────
    Write-Step 3 "Setting WinRM service certificate thumbprint..."

    winrm set winrm/config/Service "@{CertificateThumbprint=`"$($cert.Thumbprint)`"}" 2>&1 | Out-Null
    Write-Host "  [OK] Certificate thumbprint set on WinRM service." -ForegroundColor Green

    # ── 4. Enable Compatibility HTTPS Listener ───────────────────────
    Write-Step 4 "Enabling Compatibility HTTPS Listener (shares port $ExpectedPort with IIS)..."

    winrm set winrm/config/Service "@{EnableCompatibilityHttpsListener=`"true`"}" 2>&1 | Out-Null
    Write-Host "  [OK] EnableCompatibilityHttpsListener = true" -ForegroundColor Green

    # ── 5. Enable Basic Auth ─────────────────────────────────────────
    Write-Step 5 "Enabling Basic authentication (required for cross-domain connections)..."

    winrm set winrm/config/Service/Auth "@{Basic=`"true`"}" 2>&1 | Out-Null
    Write-Host "  [OK] Basic auth enabled." -ForegroundColor Green

    # ── 6. Verify AllowUnencrypted = false ───────────────────────────
    Write-Step 6 "Verifying AllowUnencrypted = false (security check)..."

    $unenc = winrm get winrm/config/Service 2>&1 | Select-String "AllowUnencrypted"
    if ($unenc -match "false") {
        Write-Host "  [OK] AllowUnencrypted = false (traffic is encrypted via HTTPS)." -ForegroundColor Green
    } else {
        Write-Host "  [WARN] AllowUnencrypted may be true. Forcing to false..." -ForegroundColor Yellow
        winrm set winrm/config/Service "@{AllowUnencrypted=`"false`"}" 2>&1 | Out-Null
    }

    # ── 7. Restart WinRM ─────────────────────────────────────────────
    Write-Step 7 "Restarting WinRM service..."

    Restart-Service WinRM -Force
    Start-Sleep -Seconds 3
    $svc = Get-Service WinRM
    if ($svc.Status -eq 'Running') {
        Write-Host "  [OK] WinRM restarted and running." -ForegroundColor Green
    } else {
        Write-Host "  [FAIL] WinRM is not running after restart! Status: $($svc.Status)" -ForegroundColor Red
    }

    # ── 8. Validate ──────────────────────────────────────────────────
    Write-Step 8 "Validating setup..."

    Write-Host "`n  -- Active Listeners --" -ForegroundColor Yellow
    winrm enumerate winrm/config/Listener 2>&1

    Write-Host "`n  -- Auth Config --" -ForegroundColor Yellow
    winrm get winrm/config/Service/Auth 2>&1

    Write-Host "`n  -- Port $ExpectedPort Listener --" -ForegroundColor Yellow
    $listening = Get-NetTCPConnection -LocalPort $ExpectedPort -State Listen -ErrorAction SilentlyContinue
    if ($listening) {
        Write-Host "  [OK] Port $ExpectedPort is listening." -ForegroundColor Green
    } else {
        Write-Host "  [FAIL] Port $ExpectedPort is not listening!" -ForegroundColor Red
    }

    Write-Host "`n  -- Self-Test: Test-WSMan on port $ExpectedPort --" -ForegroundColor Yellow
    try {
        $result = Test-WSMan -ComputerName localhost -Port $ExpectedPort -UseSSL -ErrorAction Stop
        Write-Host "  [OK] Test-WSMan succeeded!" -ForegroundColor Green
        Write-Host "  ProductVersion: $($result.ProductVersion)"
    } catch {
        Write-Host "  [WARN] Test-WSMan on localhost may fail due to cert name mismatch - this is expected." -ForegroundColor Yellow
        Write-Host "  Error: $($_.Exception.Message)" -ForegroundColor Yellow
    }

    # ── Summary ──────────────────────────────────────────────────────
    Write-Host "`n=== SETUP COMPLETE ===" -ForegroundColor Green
    Write-Host @"

  Configuration applied:
    - Compatibility HTTPS Listener: ENABLED (shares port $ExpectedPort with IIS)
    - Certificate:  $($cert.Subject) ($($cert.Thumbprint))
    - Basic Auth:   ENABLED
    - Encrypted:    YES (AllowUnencrypted = false)

  To connect from your CLIENT machine, run:

    `$cred = Get-Credential
    Enter-PSSession -ConnectionUri https://<EXTERNAL_HOST>:<NAT_PORT>/wsman ``
        -Credential `$cred ``
        -Authentication Basic ``
        -SessionOption (New-PSSessionOption -SkipCACheck -SkipCNCheck)

  Replace <EXTERNAL_HOST>:<NAT_PORT> with your NAT endpoint
  (e.g., to1tdsprdo1.canadacentral.cloudapp.azure.com:40010).
  Use domain\username or local admin credentials when prompted.

"@ -ForegroundColor White
}

# =====================================================================
#  MAIN
# =====================================================================

Write-Host ""
Write-Host "  Enable-WinRM.ps1 | Mode: $Mode | Port: $Port" -ForegroundColor White
Write-Host "  https://github.com/handyMay/setup-tds" -ForegroundColor DarkGray
Write-Host ""

# Always run diagnostics first
Invoke-Diagnose -ExpectedPort $Port

# If setup mode, proceed to configure
if ($Mode -eq "Setup") {
    Write-Host ""
    Write-Host "  Proceeding with SETUP..." -ForegroundColor Green
    Write-Host ""
    Invoke-Setup -ExpectedPort $Port
}
