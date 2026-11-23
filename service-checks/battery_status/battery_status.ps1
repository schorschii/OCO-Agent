#requires -Version 5.1
# Install outside service-checks. The agent executes every file in that directory.
$German = [Globalization.CultureInfo]::GetCultureInfo('de-DE')

function New-Result([int]$Status, [string]$Text) {
    [pscustomobject]@{ Status = $Status; Text = $Text }
}

function Get-Reading([decimal]$Design, [decimal]$Full, [bool]$Relative) {
    $percent = 100 * $Full / $Design
    $status = if ($percent -lt 20) { 2 } elseif ($percent -le 50) { 1 } else { 0 }
    $text = 'Akkugesundheit: ' + $percent.ToString('N2', $German) + ' %'
    if ($Relative) {
        $text += ' (relative Werte: Vollladung ' + $Full.ToString('N0', $German) +
            ', Design ' + $Design.ToString('N0', $German) + ')'
    } else {
        $text += ' | Vollladekapazität: ' + ($Full / 1000).ToString('N3', $German) +
            ' Wh (' + $Full.ToString('N0', $German) + ' mWh) | Design-Kapazität: ' +
            ($Design / 1000).ToString('N3', $German) + ' Wh (' + $Design.ToString('N0', $German) + ' mWh)'
    }
    New-Result $status $text
}

function Read-BatteryReport([string]$Path) {
    $xml = New-Object System.Xml.XmlDocument
    $xml.XmlResolver = $null
    $settings = New-Object System.Xml.XmlReaderSettings
    $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
    try {
        $reader = [System.Xml.XmlReader]::Create($Path, $settings)
        try { $xml.Load($reader) } finally { $reader.Dispose() }
    } catch {
        return New-Result 3 'Batteriebericht fehlt, ist nicht lesbar oder enthält ungültiges XML.'
    }
    $ns = New-Object System.Xml.XmlNamespaceManager($xml.NameTable)
    $ns.AddNamespace('b', 'http://schemas.microsoft.com/battery/2012')
    $list = $xml.SelectSingleNode('/b:BatteryReport/b:Batteries', $ns)
    if ($null -eq $list) { return New-Result 3 'Abschnitt für installierte Akkus fehlt.' }
    $batteries = $list.SelectNodes('b:Battery', $ns)
    if ($batteries.Count -eq 0) { return New-Result 3 'Kein Akku im Bericht vorhanden.' }

    [decimal]$totalDesign = 0
    [decimal]$totalFull = 0
    $comparable = $true
    $details = foreach ($battery in $batteries) {
        $values = @{}
        foreach ($name in 'DesignCapacity', 'FullChargeCapacity', 'RelativeCapacity') {
            $nodes = $battery.SelectNodes("b:$name", $ns)
            if ($nodes.Count -eq 1) { $values[$name] = $nodes[0].InnerText.Trim() }
        }
        # Windows uses unsigned 32-bit readings. Zero and the unknown sentinel
        # are not usable measurements. Never turn either into a critical alarm.
        [uint32]$design = 0
        [uint32]$full = 0
        if (-not [uint32]::TryParse($values.DesignCapacity, [ref]$design) -or
            -not [uint32]::TryParse($values.FullChargeCapacity, [ref]$full) -or
            $design -in 0, [uint32]::MaxValue -or $full -in 0, [uint32]::MaxValue -or
            $values.RelativeCapacity -notin '0', '1', 'false', 'true') {
            New-Result 3 'Kapazitätsdaten fehlen oder sind ungültig.'
            $comparable = $false
            continue
        }
        $relative = $values.RelativeCapacity -in '1', 'true'
        if ($relative) { $comparable = $false }
        $totalDesign += $design
        $totalFull += $full
        Get-Reading $design $full $relative
    }
    if ($batteries.Count -eq 1) { return $details }
    $parts = for ($i = 0; $i -lt $details.Count; $i++) {
        'Akku ' + ($i + 1) + ': ' + $details[$i].Text
    }
    if ($comparable) {
        $total = Get-Reading $totalDesign $totalFull $false
        return New-Result $total.Status ('Gesamt: ' + $total.Text + ' | ' + ($parts -join ' | '))
    }
    New-Result 3 ('Gesamtwert nicht bestimmbar | ' + ($parts -join ' | '))
}

function Invoke-PowerCfg([string]$Path) {
    $info = New-Object System.Diagnostics.ProcessStartInfo
    $info.FileName = Join-Path ([Environment]::SystemDirectory) 'powercfg.exe'
    $info.Arguments = '/batteryreport /xml /output "' + $Path + '"'
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $proc = [Diagnostics.Process]::Start($info)
    try {
        # Drain both pipes, without leaking native output into the OCO protocol.
        $null = $proc.StandardOutput.ReadToEndAsync()
        $null = $proc.StandardError.ReadToEndAsync()
        if (-not $proc.WaitForExit(30000)) {
            $proc.Kill()
            $null = $proc.WaitForExit(5000)
            throw 'Timeout'
        }
        if ($proc.ExitCode -ne 0) { throw 'powercfg' }
    } finally { $proc.Dispose() }
}

function Measure-Battery([string]$Directory) {
    $path = Join-Path $Directory ('report-' + [guid]::NewGuid().ToString('N') + '.xml')
    try {
        try { Invoke-PowerCfg $path } catch { return New-Result 3 'powercfg fehlgeschlagen oder Zeitlimit erreicht.' }
        Read-BatteryReport $path
    } finally {
        # File.Delete also succeeds when powercfg never created the file.
        [IO.File]::Delete($path)
    }
}

function Read-CheckCache([string]$Path, [datetime]$Now) {
    # Both versions use schema 1. Recover the status from the actual OCO line,
    # so a legacy UNKNOWN immediately gets the shorter interval.
    try {
        $c = [IO.File]::ReadAllText($Path) | ConvertFrom-Json -ErrorAction Stop
        if ($c.Schema -isnot [ValueType] -or $c.Schema -is [bool] -or $c.Schema -ne 1 -or
            ($c.Ticks -isnot [long] -and $c.Ticks -isnot [int]) -or
            $c.Ticks -le 0 -or $c.Ticks -gt $Now.Ticks -or $c.Line -isnot [string] -or
            $c.Line -cnotmatch '\A([0-3]) "Akkuzustand" - ([^"''\\\x00-\x1f]+)\z') { return }
        $status = [int]$Matches[1]
        $detail = $Matches[2]
        $stamp = [datetime]::new($c.Ticks, [DateTimeKind]::Utc).ToString('yyyy-MM-dd HH:mm', [CultureInfo]::InvariantCulture) + ' UTC'
        if ($null -ne $c.LastGood -and ($c.LastGood -isnot [string] -or
            $c.LastGood -cnotmatch '\A[^"''\\\x00-\x1f]+ \| Gemessen: (\d{4}-\d\d-\d\d \d\d:\d\d) UTC\z')) { return }
        if ($c.LastGood) {
            $measured = [datetime]::ParseExact($Matches[1], 'yyyy-MM-dd HH:mm', [CultureInfo]::InvariantCulture)
            if ($measured.Ticks -gt $c.Ticks) { return }
        }
        if ($status -eq 3) {
            $suffix = ' | Geprüft: ' + $stamp
            if ($c.LastGood) { $suffix += ' | Letzte gültige Messung: ' + $c.LastGood }
            if (-not $detail.EndsWith($suffix, [StringComparison]::Ordinal)) { return }
        } elseif ($detail -cne $c.LastGood -or -not $detail.EndsWith(' | Gemessen: ' + $stamp, [StringComparison]::Ordinal)) { return }
        if ($null -ne $c.ThresholdVersion -and $c.ThresholdVersion -ne 2) { return }
        if ($status -ne 3 -and $c.ThresholdVersion -ne 2) {
            $pattern = '\A(?:Gesamt: )?Akkugesundheit: [0-9.,]+ % \| Vollladekapazität: [0-9.,]+ Wh \(([0-9.]+) mWh\) \| Design-Kapazität: [0-9.,]+ Wh \(([0-9.]+) mWh\)'
            if ($detail -cnotmatch $pattern) {
                $relativePattern = '\AAkkugesundheit: [0-9.,]+ % \(relative Werte: Vollladung ([0-9.]+), Design ([0-9.]+)\) \| Gemessen: '
                if ($detail -cnotmatch $relativePattern) { return }
            }
            [decimal]$full = 0
            [decimal]$design = 0
            if (-not [decimal]::TryParse($Matches[1], [Globalization.NumberStyles]::Number, $German, [ref]$full) -or
                -not [decimal]::TryParse($Matches[2], [Globalization.NumberStyles]::Number, $German, [ref]$design) -or
                $full -le 0 -or $design -le 0) { return }
            # Reuse exact capacities, preserving the original measurement timestamp.
            $newStatus = (Get-Reading $design $full $false).Status
            $c.Line = '{0} "Akkuzustand" - {1}' -f $newStatus, $detail
        }
        return $c
    } catch { return }
}

function Get-ServiceLine([string]$Directory, [datetime]$Now = [datetime]::UtcNow, [switch]$Installed) {
    $unknown = '3 "Akkuzustand" - '
    $lock = $null
    try {
        # Only the installed, administrator-protected package directory is used.
        # Installed checks only open the lock created by the installer. A
        # previously launched collector cannot recreate it after uninstall.
        $mode = if ($Installed) { 'Open' } else { 'OpenOrCreate' }
        $lock = [IO.File]::Open((Join-Path $Directory 'check.lock'), $mode, 'ReadWrite', 'None')
        if ($Installed -and ![IO.File]::Exists((Join-Path $Directory 'battery_status.ps1'))) {
            return ($unknown + 'Collector wurde entfernt.')
        }
        $Now = $Now.ToUniversalTime()
        $cachePath = Join-Path $Directory 'result.json'
        $cache = Read-CheckCache $cachePath $Now
        $ticks = $Now.Ticks
        if ($null -ne $cache) {
            $days = 1
            if ($ticks - $cache.Ticks -lt [TimeSpan]::FromDays($days).Ticks) { return $cache.Line }
        }
        try { $result = Measure-Battery $Directory }
        catch { $result = New-Result 3 'Dateifehler beim Erzeugen oder Bereinigen des Batterieberichts.' }
        $stamp = $Now.ToString('yyyy-MM-dd HH:mm', [CultureInfo]::InvariantCulture) + ' UTC'
        $last = if ($result.Status -ne 3) { $result.Text + ' | Gemessen: ' + $stamp } else { $cache.LastGood }
        $detail = if ($result.Status -ne 3) { $last } else {
            $result.Text + ' | Geprüft: ' + $stamp
        }
        if ($result.Status -eq 3 -and $last) { $detail += ' | Letzte gültige Messung: ' + $last }
        $line = '{0} "Akkuzustand" - {1}' -f $result.Status, $detail
        $json = @{ Schema = 1; ThresholdVersion = 2; Ticks = $ticks; Line = $line; LastGood = $last } | ConvertTo-Json -Compress
        $temp = Join-Path $Directory ('cache-' + [guid]::NewGuid().ToString('N') + '.tmp')
        try {
            [IO.File]::WriteAllText($temp, $json)
            if ([IO.File]::Exists($cachePath)) {
                [IO.File]::Replace($temp, $cachePath, [System.Management.Automation.Language.NullString]::Value)
            } else { [IO.File]::Move($temp, $cachePath) }
        } finally { [IO.File]::Delete($temp) }
        return $line
    } catch {
        return ($unknown + 'Prüfung nicht verfügbar: Arbeitsverzeichnis gesperrt oder Dateifehler.')
    } finally {
        if ($null -ne $lock) { $lock.Dispose() }
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    [Console]::OutputEncoding = New-Object Text.UTF8Encoding($false)
    Get-ServiceLine $PSScriptRoot
}
