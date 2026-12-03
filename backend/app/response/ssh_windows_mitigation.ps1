$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$q = ConvertFrom-Json ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($request)))
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if ([Environment]::MachineName -ine $q.machine -or $identity.Name -ine $q.account -or
    $identity.User.Value -cne $q.sid -or
    -not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'identity'
}

function Read-HostsInventory($contents, $domain, $owner) {
    if ($contents.Contains([char]0) -or $contents.Replace("`r`n",'').Contains("`r") -or
        ($contents.Length -gt 0 -and -not $contents.EndsWith("`n"))) {
        throw 'hosts format'
    }
    $newline = if ($contents.Contains("`r`n")) { "`r`n" } else { "`n" }
    $marker = '# IntelSOC SSH:' + $owner
    $rows = @("127.0.0.1 $domain $marker$newline", "::1 $domain $marker$newline")
    $selected = [Collections.Generic.List[string]]::new()
    $unrelated = [Text.StringBuilder]::new()
    foreach ($match in [regex]::Matches($contents, '[^\n]*\n')) {
        $line = $match.Value
        $fields = $line.TrimStart([char]0xfeff).Split('#', 2)
        $tokens = [regex]::Split($fields[0].Trim(" `t`r`n`v`f"), '[ \t\r\v\f]+')
        $selectedAlias = $false
        for ($i = 1; $i -lt $tokens.Length; $i++) {
            if ($tokens[$i].TrimEnd('.') -ieq $domain) { $selectedAlias = $true }
        }
        if ($selectedAlias -or ($fields.Length -eq 2 -and ('#' + $fields[1]).Trim() -ieq $marker)) {
            $selected.Add($line)
        } else {
            [void]$unrelated.Append($line)
        }
    }
    $state = if ($selected.Count -eq 0) { 'absent' }
             elseif ($selected.Count -eq 2 -and $selected[0] -ceq $rows[0] -and $selected[1] -ceq $rows[1]) { 'owned' }
             else { 'conflict' }
    $hash = [Security.Cryptography.SHA256]::Create()
    try {
        $digest = [BitConverter]::ToString($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($unrelated.ToString())))
    } finally {
        $hash.Dispose()
    }
    @{state=$state; unrelated_sha256=$digest.Replace('-','').ToLowerInvariant()}
}

if ($null -ne $q.rules) {
    $names = @($q.rules)
    if ($names.Count -ne 2 -or $names[0] -cnotmatch '^intelsoc_response_[0-9a-f]{32}_in$' -or
        $names[1] -cne ($names[0].Substring(0, $names[0].Length - 2) + 'out')) { throw 'ownership' }
} else {
    if ($q.domain -cnotmatch '^[a-z0-9.-]{1,253}$' -or $q.owner -cnotmatch '^[0-9a-f]{32}$') { throw 'ownership' }
    $path = [Environment]::SystemDirectory
    foreach ($part in @('drivers','etc','hosts')) {
        $path = Join-Path $path $part
        $item = Get-Item -LiteralPath $path -Force
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'hosts path' }
    }
    $source = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try {
        if ($source.Length -gt 131072) { throw 'hosts size' }
        $buffer = New-Object byte[] ([int]$source.Length)
        $start = 0
        while ($start -lt $buffer.Length) {
            $read = $source.Read($buffer, $start, $buffer.Length - $start)
            if ($read -le 0) { throw 'hosts read' }
            $start += $read
        }
        $contents = [Text.UTF8Encoding]::new($false,$true).GetString($buffer)
    } finally {
        $source.Dispose()
    }
    [Console]::Out.WriteLine((ConvertTo-Json -InputObject (Read-HostsInventory $contents $q.domain $q.owner) -Compress))
    return
}
