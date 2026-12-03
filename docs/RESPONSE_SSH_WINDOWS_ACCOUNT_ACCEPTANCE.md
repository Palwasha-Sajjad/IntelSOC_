# Windows SSH account lock and reversal acceptance

Use the private isolated acceptance backend and the verified SSH worker
identity for **AYESHA-PC-290**. Keep its independent local console available.
The existing IP expiry helper remains installed. No additional database
migration is required.

## Prepare the disposable account and expiry runner

Run these commands later in elevated 64-bit Windows PowerShell 5.1 on
AYESHA-PC-290. Leave this fixture signed out and use it only for acceptance.
If the name exists, stop and review the existing account.

```powershell
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -ine 'AYESHA-PC-290' -or [Environment]::SystemDirectory -ine 'C:\Windows\System32' -or
    -not [Environment]::Is64BitProcess) { throw 'Expected AYESHA-PC-290 and 64-bit Windows PowerShell' }
$name = 'intelsoc-t-lock'
if (Get-LocalUser -Name $name -ErrorAction SilentlyContinue) { throw 'Fixture account already exists' }
$password = Read-Host 'New temporary fixture password' -AsSecureString
$user = New-LocalUser -Name $name -Password $password -Description 'IntelSOC SSH acceptance fixture'
Remove-Variable password
$users = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-545')
if (-not @(Get-LocalGroupMember -SID $users | Where-Object { $_.SID -eq $user.SID }).Count) {
    Add-LocalGroupMember -SID $users -Member $user
}
Get-LocalUser -SID $user.SID | Select-Object Name,SID,Enabled,Description
```

Record the SID. Transfer `backend/app/response/ssh_windows_account.ps1`
from Pareezyy. Use `Get-FileHash` on Pareezyy for the transferred file and
the existing `ssh_windows_ip.ps1`. Run the staging block on AYESHA-PC-290.

```powershell
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -ine 'AYESHA-PC-290' -or [Environment]::SystemDirectory -ine 'C:\Windows\System32' -or
    -not [Environment]::Is64BitProcess) { throw 'Expected AYESHA-PC-290 and 64-bit Windows PowerShell' }
$source = (Resolve-Path -LiteralPath (Read-Host 'Transferred account script path')).Path
$sha = (Read-Host 'Account script SHA-256 from Pareezyy').Trim().ToLowerInvariant()
$helper = (Read-Host 'Existing IP runner SHA-256 from Pareezyy').Trim().ToLowerInvariant()
$data = [Environment]::GetFolderPath('CommonApplicationData')
$parent = Join-Path $data 'IntelSOC-SSH-Acceptance'
$root = Join-Path $parent 'account'
$ip = Join-Path $parent 'ip\expiry.ps1'
if ($sha -cnotmatch '^[a-f0-9]{64}$' -or $helper -cnotmatch '^[a-f0-9]{64}$' -or
    (Get-FileHash -LiteralPath $source).Hash -ine $sha -or (Get-FileHash -LiteralPath $ip).Hash -ine $helper -or
    (Get-Item -LiteralPath $source -Stream Zone.Identifier -ErrorAction SilentlyContinue)) { throw 'Script trust check failed' }
foreach ($path in @($data,$parent)) {
    if ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unsafe path' }
}
$trusted = 'S-1-5-18','S-1-5-32-544'
$acl = Get-Acl -LiteralPath $parent
if (-not $acl.AreAccessRulesProtected -or $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted -or
    @($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object {
        $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $trusted
    }).Count) { throw 'Acceptance directory is not protected' }
$task = 'IntelSOC-SSH-Account-readiness'
if ((Test-Path -LiteralPath $root) -or (Get-ScheduledTask -TaskName $task -TaskPath '\' -ErrorAction SilentlyContinue)) {
    throw 'Preserve existing account runner state and review'
}
$folder = [Security.AccessControl.DirectorySecurity]::new()
$folder.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
[IO.DirectoryInfo]::new($root).Create($folder)
$expiry = Join-Path $root 'expiry.ps1'
Copy-Item -LiteralPath $source -Destination $expiry
$lock = Join-Path $root 'writer.lock'
New-Item -ItemType File -Path $lock | Out-Null
$file = [Security.AccessControl.FileSecurity]::new()
$file.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)')
foreach ($path in @($expiry,$lock)) { Set-Acl -LiteralPath $path -AclObject $file }
if ((Get-FileHash -LiteralPath $expiry).Hash -ine $sha) { throw 'Installed script hash mismatch' }
$arguments = '-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "' + $expiry +
             '" -CheckAccountExpiry -IPHelperDigest ' + $helper
$action = New-ScheduledTaskAction -Execute 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -Argument $arguments
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName $task -TaskPath '\' -Action $action -Settings $settings -User SYSTEM -RunLevel Highest | Out-Null
$saved = (Get-ScheduledTask -TaskName $task -TaskPath '\').Settings
if ($saved.DisallowStartIfOnBatteries -ne $false -or $saved.StopIfGoingOnBatteries -ne $false) { throw 'Battery settings failed' }
Start-ScheduledTask -TaskName $task -TaskPath '\'
$marker = Join-Path $root "ready-$sha"
for ($i=0; $i -lt 30; $i++) {
    if ((Test-Path -LiteralPath $marker -PathType Leaf) -and (Get-ScheduledTask -TaskName $task -TaskPath '\').State -eq 'Ready') { break }
    Start-Sleep -Seconds 1
}
if (-not (Test-Path -LiteralPath $marker -PathType Leaf) -or
    (Get-ScheduledTaskInfo -TaskName $task -TaskPath '\').LastTaskResult -ne 0 -or
    (Get-Item -LiteralPath $marker -Force).Length -ne 1 -or [IO.File]::ReadAllBytes($marker)[0] -ne 1) {
    throw 'Account SYSTEM readiness not established'
}
Unregister-ScheduledTask -TaskName $task -TaskPath '\' -Confirm:$false
'AccountExpiryRunnerReady=True'
```

## Execute one approved pair

On Pareezyy, set `INTELSOC_SSH_TEST_ACCOUNT_NAME=intelsoc-t-lock` and
`INTELSOC_SSH_TEST_ACCOUNT_SID` to the printed SID in the existing isolated
API and worker configuration. Retain `INTELSOC_SSH_DISPOSABLE_DEVICE` for
AYESHA-PC-290. Leave `INTELSOC_SSH_TEST_BLOCK_IP` and
`INTELSOC_SSH_TEST_DOMAIN` unset in these acceptance processes.

From the private dashboard, request manual `lock_user` with
`account_id` set to the exact SID and `restriction: "disabled"`. Choose
an approved duration of 120–900 seconds. Obtain separate administrator
approval and assign the queued action through
`POST /api/v1/response/ssh/actions/{action_id}/assign`. Run once from
`backend` as the verified worker account.

```powershell
$action = [guid](Read-Host 'Approved and assigned action UUID')
& .\.venv\Scripts\python.exe -B -m app.workers.response_ssh_worker `
    --process-disposable-action $action --public-keys $env:INTELSOC_SSH_WINDOWS_PUBLIC_KEYS
```

Expect `SUCCEEDED / postcondition_verified`. At the endpoint, use
`Get-LocalUser -SID $user.SID | Select-Object Name,SID,Enabled,Description`.
Verify this exact account is disabled with its IntelSOC ownership tag.
Before expiry, authorize reversal of the verified job from the private
dashboard's browser console.

```javascript
const action = prompt("Original verified lock action UUID");
const job = prompt("Original verified SSH job UUID");
const reason = prompt("Administrator reversal reason");
if (![action, job].every(id => /^[\da-f-]{36}$/i.test(id ?? "")) || !reason?.trim()) throw new Error("Missing reversal input");
const response = await fetch("/api/v1/response/ssh/actions/" + action + "/jobs/" + job + "/reverse-account", {
  method: "POST", credentials: "same-origin",
  headers: {"Content-Type": "application/json"}, body: JSON.stringify({reason})
});
console.log(response.status, await response.json());
```

Run the same one-shot command for the returned reversal action UUID. Verify
`SUCCEEDED / postcondition_verified`, `Enabled=True`, and the original
description. Test expiry separately with a fresh approved lock. The scheduler
uses the existing battery and missed-run settings. A changed name, ownership
tag, or protected membership requires review. Keep the protected records for
any UNKNOWN attempt. The existing administrator quiescence review requires a
matching recorded job, a free writer lock, and independently read original state.
