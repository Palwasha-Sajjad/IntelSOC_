# Common Response Agent acceptance

The Windows and Linux archives contain endpoint source, isolated launchers and
service configuration. Reuse the approved Python interpreter, hash-verified
dependencies, trust pins and existing account-bound credentials. The new
service entrypoints inspect the existing journal read-only and send
authenticated timing heartbeats with empty capabilities. They do not poll,
start peers, upgrade the journal or invoke native actions.

Run these procedures on an authorized disposable host with the pilot agent
services already stopped. Keep telemetry running. Both packages are overlays
and leave the previous release in place.

## Build and verify the archives

From the repository root, run `python deployment/response/build-heartbeat-bundles.py --managed --output <new-directory>`.
The output contains the Windows and Linux ZIPs and an outer `SHA256SUMS`
file for transfer verification. Each ZIP has an internal file manifest,
the matching launcher, journal inspection and preflight modules, pinned
dependency versions and this procedure. The Linux ZIP includes the systemd
unit. The Windows ZIP includes the SCM launcher and an empty `dependencies/`
directory for the separately verified dependencies. Provision the existing
device credential, CA, signing trust, and journal path and instance through
the platform's protected configuration before starting the service.

## Windows

Use elevated PowerShell on the disposable Windows host. Compare the archive
hash against the independently delivered SHA-256 manifest before extraction.
Stage the release at `C:\Program Files\IntelSOC-Common-Response-Agent` in an
administrator-controlled directory. Supply the existing verified Windows
`dependencies` directory inside that release using the heartbeat packaging
procedure. Keep the existing journal and vault entry.

Prepare the existing protected service environment values, including
`INTELSOC_RESPONSE_JOURNAL_PATH` and `INTELSOC_RESPONSE_JOURNAL_INSTANCE`
for the journal selected for this acceptance. The block below reads the
existing heartbeat service's MultiString. If the old service does not contain
the journal variables, prepare the complete MultiString separately in an
administrator-controlled PowerShell session as `$commonEnvironmentOverride`
using the known path and instance ID. Never put vault credentials in SCM
environment variables.

```powershell
$ErrorActionPreference = 'Stop'
$release = 'C:\Program Files\IntelSOC-Common-Response-Agent'
$python = 'C:\Program Files\Python312\python.exe'
$name = 'IntelSOC-ResponseAgent'
foreach ($pilot in @('IntelSOC-ResponseHeartbeat','IntelSOC-ResponseManagedPilot','IntelSOC-DefenderPilotObserver')) {
    $existing = Get-Service -Name $pilot -ErrorAction SilentlyContinue
    if ($existing -and $existing.Status -ne 'Stopped') { throw "Stop $pilot separately before acceptance" }
}
if ((Get-Service -Name $name -ErrorAction SilentlyContinue) -or -not (Test-Path -LiteralPath $python -PathType Leaf)) {
    throw 'Use an unused Common Response Agent service name and the verified base Python interpreter'
}
foreach ($line in Get-Content -LiteralPath (Join-Path $release 'SHA256SUMS')) {
    if ($line -notmatch '^([0-9a-f]{64})  (.+)$') { throw 'Invalid manifest entry' }
    $expected, $relative = $Matches[1], $Matches[2]
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $release $relative)).Hash -ne $expected) {
        throw "Digest mismatch for $relative"
    }
}
$source = 'HKLM:\SYSTEM\CurrentControlSet\Services\IntelSOC-ResponseHeartbeat'
$commonEnvironment = if (Test-Path Variable:commonEnvironmentOverride) {
    $commonEnvironmentOverride
} else {
    (Get-ItemProperty -LiteralPath $source -Name Environment).Environment
}
$required = @('URL','DEVICE_ID','CA_FILE','TRUSTED_KEYS_FILE','TRUSTED_KEYS_SHA256',
              'TRUSTED_KEY_FINGERPRINTS','JOURNAL_PATH','JOURNAL_INSTANCE')
$seen = @{}
foreach ($entry in $commonEnvironment) {
    if ($entry -notmatch '^INTELSOC_RESPONSE_([A-Z_]+)=(.+)$') { throw 'Invalid service environment entry' }
    if ($seen.ContainsKey($Matches[1])) { throw 'Duplicate service environment entry' }
    $seen[$Matches[1]] = $true
}
foreach ($key in $required) {
    if (-not $seen.ContainsKey($key)) { throw "Missing service setting $key" }
}
if (-not (Test-Path -LiteralPath (Join-Path $release 'dependencies') -PathType Container)) {
    throw 'Install the verified endpoint dependencies before service registration'
}
$account = "$env:COMPUTERNAME\intelsoc-response"
$serviceCredential = Get-Credential -UserName $account -Message 'Supply the existing dedicated SCM account'
if (-not $serviceCredential -or $serviceCredential.UserName -ine $account) { throw 'Unexpected service identity' }
$launcher = Join-Path $release 'launch-windows.py'
$image = '"{0}" -I -S -B "{1}" --managed-windows-service' -f $python, $launcher
New-Service -Name $name -BinaryPathName $image -Credential $serviceCredential -StartupType Manual | Out-Null
New-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$name" -Name Environment -PropertyType MultiString -Value ([string[]]$commonEnvironment) | Out-Null
sc.exe failure $name reset= 120 actions= 'restart/10000/restart/10000/none/0'
if ($LASTEXITCODE -ne 0) { throw 'SCM recovery configuration failed' }
sc.exe failureflag $name 1
if ($LASTEXITCODE -ne 0) { throw 'SCM failure flag configuration failed' }
Set-Service -Name $name -StartupType Automatic
Start-Service -Name $name
Get-CimInstance Win32_Service -Filter "Name='$name'" | Select-Object Name, StartName, StartMode, State
Stop-Service -Name $name
Get-Service -Name $name
Start-Service -Name $name
Restart-Service -Name $name
Get-Service -Name $name
```

## Linux

Use the existing dedicated account and the verified interpreter environment
under `/opt/intelsoc-response/venv`. Retain
`/etc/intelsoc-response/heartbeat.conf` with administrator-only write access.
Provision the root-owned `/etc/intelsoc-response/managed-journal.conf` with
the existing journal's `INTELSOC_RESPONSE_JOURNAL_PATH` and
`INTELSOC_RESPONSE_JOURNAL_INSTANCE`. Extract the hash-verified archive to
`$HOME/Downloads/intelsoc-response-linux-disabled` and run:

```bash
set -eu
cd "$HOME/Downloads/intelsoc-response-linux-disabled"
sha256sum --check SHA256SUMS
for pilot in intelsoc-response-heartbeat.service intelsoc-linux-scan-pilot.service intelsoc-linux-scan-observer.service; do
    if systemctl is-active --quiet "$pilot"; then
        printf 'Stop %s separately before acceptance\n' "$pilot" >&2
        exit 1
    fi
done
test ! -e /opt/intelsoc-response/common-agent
test ! -e /etc/systemd/system/intelsoc-response-agent.service
sudo test -f /etc/intelsoc-response/managed-journal.conf
sudo install -d -o root -g root -m 0755 /opt/intelsoc-response/common-agent
sudo cp -R --no-preserve=ownership app launch.py /opt/intelsoc-response/common-agent/
sudo chown -R root:root /opt/intelsoc-response/common-agent
sudo chmod -R go-w /opt/intelsoc-response/common-agent
sudo install -o root -g root -m 0644 intelsoc-response-agent.service /etc/systemd/system/
sudo systemd-analyze verify /etc/systemd/system/intelsoc-response-agent.service
sudo systemctl daemon-reload
sudo systemctl enable --now intelsoc-response-agent.service
systemctl show intelsoc-response-agent.service -p User -p UnitFileState -p ActiveState -p MainPID
sudo systemctl stop intelsoc-response-agent.service
systemctl show intelsoc-response-agent.service -p ActiveState -p MainPID
sudo systemctl start intelsoc-response-agent.service
sudo systemctl restart intelsoc-response-agent.service
systemctl show intelsoc-response-agent.service -p User -p ActiveState -p MainPID
```

On both hosts, verify the original active credential ID, two advancing
authenticated heartbeats with empty capabilities, no new execution attempts
and the same journal instance and history before and after the lifecycle
checks. Observe stop across at least two heartbeat intervals. On a separately
authorized reboot, confirm automatic startup with the same identity. Check
that the telemetry service and existing historical records remain intact.

## Protected execution gate

The scheduler and signed completion path can be composed with the existing
primary and reversal providers. Managed IP peers use Linux kernel UID checks
or Windows SID-restricted named pipes with a server-owner and a client-token
check. Keep separate actuator and observer state, separate from the enrolled
agent. The native ledger requires a private directory and private file.

Managed Windows directories must have protected DACLs with access limited to
the owning service SID and trusted local administrators. Unix state
directories must use the service UID and mode 0700, with state files at 0600.

The archives intentionally have no enabled actuator or observer service
entrypoint. Privileged acceptance still needs administrator-managed peer
provisioning, independent timing refresh for restart-safe expiry, and a
controlled packet-evidence provider. Verify on each OS that the agent's
effective service token cannot read observer keys or alter the actuator
ledger. Use the platforms' effective token checks as well as file and
directory ACL inspection. A stub readiness callback cannot establish any
of these conditions.

Version 5 journals use an explicit additive upgrade for signed primary
completion. A reported result without a signed confirmation stays unresolved.
Managed recovery only retrieves a confirmation for the exact already-committed
receipt. Keep the original Windows Defender attempt unresolved. The managed
primary path does not close legacy scan records.

## Native acceptance prerequisites

For each action, use a separately authorized disposable Windows or Linux host,
an explicitly approved fixture, the existing signed dispatch and timing gates,
and independent native evidence. Start with an intact journal and resolve
earlier uncertainty through the existing authorized procedure. Run stop or
restart between claim and result once per supported platform, and check that
confirmation recovery leaves the original execution history intact.

| Action | Required evidence and recovery on the disposable host |
| --- | --- |
| `scan_endpoint` | On Windows correlate Defender start and completion events for the non-remediating fixture scan in the observer's signed receipt. On Linux use the protected ClamAV observer and verified scanner databases. Verify the original fixture hash. Missing completion leaves the attempt unresolved. |
| `block_ip` | Use an isolated target peer. Verify both traffic directions and the exact owned firewall rules through an independent reader. Verify continued management access and expiry across actuator restart. |
| `unblock_ip` | Verify exact original rule ownership, removal of both owned rules, restored peer traffic, and unchanged unrelated rules. |
| `kill_process` | Use a held test process. Independently observe the exact PID, start time, executable and exit. Check signed confirmation recovery after a lost result response. |
| `lock_user` | Use a dedicated disposable local SID or UID. Capture the enabled baseline, prove denial of the planned login path, and record the exact owned change generation independently. Verify management accounts separately. |
| `unlock_user` | Require the same native change generation and exact committed primary receipt. Verify the original access state and protected controls. A disabled flag alone cannot authorize restoration. |
| `sinkhole_domain` | Use an owned `.test` fixture with a known resolver baseline. Independently verify that both address families resolve to loopback through the client resolver, and that unrelated lookups still work. |
| `unsinkhole_domain` | Verify the exact action marker, restore the recorded resolver baseline in both address families, and preserve unrelated mappings. |
| `isolate_host` | Require a platform-native owned isolation policy, continuously verified HTTPS and management reachability, an independently reachable recovery console, and restart-safe local restoration tested with HTTPS disconnected. Verify new and existing flows in both address families. |
| `unisolate_host` | Require an immutable baseline and exact policy ownership. Verify only the owned isolation policy is removed and that expected traffic, management, and any unrelated firewall policy survive manual reversal and crash recovery. |

Normal host isolation reservation and reversal grant issuance remain blocked
pending native acceptance. Keep privileged changes and recovery state under the
actuator identity, independent evidence under the observer identity, and
credentials and the execution journal under the enrolled agent identity.

For account and domain actions, compose `RestrictionPeerHandler` with
`ProtectedPeerRuntime` under each protected identity. Configure one disposable
SID or UID, or one owned `.test` domain. Use separate actuator and observer
directories. Pin the observation and server signing keys separately. Compose
the backend with `live_restriction(..., protected_start=True)` and use the same
`RestrictionPeerAdapter` for the managed primary and reversal runtimes. The
actuator verifies a nonce-bound start permit and independent signed baseline
before consuming a claim and arming expiry in its private ledger. The observer
checks the exact committed primary receipt and native ownership before signing
restoration evidence.

Before native acceptance, provision independent collectors for account change
generation or client resolver results, a protected source for the committed
primary evidence, and authenticated timing refresh for both peers. Exercise
expiry after an actuator restart. A recorded cleanup claim with an uncertain
native result stays blocked for review. The execution-disabled packages can
continue to serve as the deployment foundation for the disposable services.

The Linux native fixture operations require UID 0. The peer transport permits
that UID only for the pinned actuator role and continues to require separate,
non-root UIDs for the agent and observer. Give the observer a narrowly scoped
read-only source of account evidence, with no credential-store or shadow-file
access. On Windows verify the dedicated SCM identities, effective token access,
and named-pipe DACLs before starting a fixture action.

### Host isolation fixture

The protected peer supports `pilot-isolation` on a disposable host with three
separate interfaces for data, management, and recovery. Bind the two protected
destinations to those management and recovery interfaces, disable forwarding,
and make sure the recovery console works with agent HTTPS disconnected. A
separately pinned witness must establish protected-path availability and
positive IPv4 and IPv6 packet dispositions in both data directions. The local
observer also checks the effective native Windows rule stores or Linux nftables
inventory. An unavailable route, witness, or ownership observation fails closed.

The actuator durably arms recovery before adding the owned rules. It removes
only exact owned rules on path loss, expiry, shutdown, or restart. A rebooted
actuator can release the old policy using its ledger and historical public
signing pins without connecting to the server. Unknown rule changes remain
recorded for local reconciliation. Verify native behavior on both OSes,
including Windows partial rule creation, before wiring host dispatch.

`DomainCollector` reads the native hosts file and the client resolver for a
configured `.test` target and a separate control name. `WindowsAccountAuditCollector`
queries the exact local SID in Security audit records and requires the protected
pre-change cursor and signed start permit. `AccountCollector` also checks native
account state. `LinuxAccountAuditCollector` reads a bounded audit tail and
matches the shadow-utils expiry event against a protected boot and cursor.
Provision scoped read access to the audit stream and an independent read-only
account-state source. Missing or ambiguous audit generations and a boot change
require reconciliation before account restoration.
