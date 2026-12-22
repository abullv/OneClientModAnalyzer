# OneClient Mod Analyzer
# Read-only inventory for Polyfrost OneClient clusters. No files are changed.
# Hotwire history is reported only when retained state or explicit log entries exist.
# Package indicators from P1AE and Yarp are review clues, not proof of cheating.

[Console]::OutputEncoding = [Text.Encoding]::UTF8
$ErrorActionPreference = 'Continue'
Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue

function Get-JarInfo([IO.FileInfo]$File) {
    $r = [PSCustomObject]@{ File=$File.Name; Name=[IO.Path]::GetFileNameWithoutExtension($File.Name); Id=''; Version=''; Sha1=$null; Evidence=@() }
    try { $r.Sha1=(Get-FileHash -LiteralPath $File.FullName -Algorithm SHA1 -ErrorAction Stop).Hash.ToLowerInvariant() } catch {}
    $zip=$null
    try {
        $zip=[IO.Compression.ZipFile]::OpenRead($File.FullName)
        $names=@($zip.Entries | ForEach-Object { $_.FullName })
        $meta=$zip.Entries | Where-Object { $_.FullName -eq 'fabric.mod.json' } | Select-Object -First 1
        if ($meta) { $reader=[IO.StreamReader]::new($meta.Open()); try { $j=$reader.ReadToEnd() | ConvertFrom-Json; $r.Id=[string]$j.id; $r.Name=[string]$j.name; $r.Version=[string]$j.version } finally { $reader.Dispose() } }
        $sigs=@(@('(^|/)hack/echo/client/','Echo client package'),@('(^|/)dev/maveninjector/','MavenInjector package'),@('(^|/)com/larp/(obf|protection|crack|updater)/','LarpClient package'),@('(^|/)com/astralclient/','Astral Client package'),@('(^|/)dev/kc/KcClient','Kryzel Client package'),@('(^|/)com/tuffclient/','Tuff Client package'),@('(^|/)net/clientnetworkingcore/','ClientNetworkingCore package'),@('(^|/)com/ishland/vmp/mixin/EndKrystalItemMixin','VMP disguise clue'))
        foreach ($sig in $sigs) { $hit=$names | Where-Object { $_ -match $sig[0] } | Select-Object -First 1; if ($hit) { $r.Evidence += ($sig[1] + ': ' + $hit) } }
        foreach ($word in @('KillAura','TriggerBot','SilentAim','AutoCrystal','PacketFly','TokenGrabber','ReverseShell')) { $hit=$names | Where-Object { $_ -match [regex]::Escape($word) } | Select-Object -First 1; if ($hit) { $r.Evidence += ('Review clue path: ' + $hit); break } }
    } catch { $r.Evidence += ('Could not read JAR: ' + $_.Exception.Message) } finally { if ($zip) { $zip.Dispose() } }
    if (-not $r.Id) { $r.Id='(no Fabric ID)' }; if (-not $r.Version) { $r.Version='(unknown)' }; return $r
}
function Get-LoadedList([string]$Cluster) {
    $logs=@(Get-ChildItem -LiteralPath $Cluster -File -Filter '*.log' -ErrorAction SilentlyContinue)
    $logs += @(Get-ChildItem -LiteralPath (Join-Path $Cluster 'logs') -File -Filter '*.log' -ErrorAction SilentlyContinue)
    foreach ($f in @($logs | Sort-Object LastWriteTime -Descending)) {
        try { $lines=[IO.File]::ReadAllLines($f.FullName); for ($i=$lines.Length-1; $i -ge 0; $i--) { if ($lines[$i] -match 'Loading\s+\d+\s+mods?:') { $mods=@(); for ($k=$i+1; $k -lt $lines.Length; $k++) { if ($lines[$k] -match '^\s+-\s+([\w.-]+)\s+(.+?)\s*$') { $mods += $matches[1] } elseif ($mods.Count) { break } }; if ($mods.Count) { return [PSCustomObject]@{ Found=$true; Mods=$mods; Path=$f.FullName; Time=$f.LastWriteTime } }; break } } } catch {}
    }
    return [PSCustomObject]@{ Found=$false; Mods=@(); Path=$null; Time=$null }
}
function Get-RunningMatch([string]$ClusterName) {
    try { $ps=@(Get-CimInstance Win32_Process -Filter "Name='javaw.exe' OR Name='java.exe'" -ErrorAction Stop) } catch { return $null }
    foreach ($p in $ps) { $cmd=[string]$p.CommandLine; if (-not $cmd) { continue }; if ($cmd -match '(?i)-Dfabric\.modsFolder=(?:"([^"]+)"|([^\s]+))') { $path=if($matches[1]){$matches[1]}else{$matches[2]}; if ((Split-Path -Leaf $path) -like ($ClusterName+'*')) { return [PSCustomObject]@{ PID=$p.ProcessId; ModsPath=$path } } }; if ($cmd.IndexOf($ClusterName,[StringComparison]::OrdinalIgnoreCase) -ge 0) { return [PSCustomObject]@{ PID=$p.ProcessId; ModsPath=$null } } }
    return $null
}
function Show-Cluster([IO.DirectoryInfo]$C) {
    Write-Host ''; Write-Host ('  === ' + $C.Name + ' ===') -ForegroundColor Cyan
    $modsDir=Join-Path $C.FullName 'mods'; $run=Get-RunningMatch $C.Name
    if ($run -and $run.ModsPath -and (Test-Path -LiteralPath $run.ModsPath -PathType Container)) { $direct=@(Get-ChildItem -LiteralPath $run.ModsPath -Filter '*.jar' -File -ErrorAction SilentlyContinue); $child=Join-Path $run.ModsPath 'mods'; if ($direct.Count) { $modsDir=$run.ModsPath } elseif (Test-Path -LiteralPath $child) { $modsDir=$child } }
    if (-not (Test-Path -LiteralPath $modsDir)) { Write-Host '  No mods folder found.' -ForegroundColor Yellow; return }
    $jars=@(Get-ChildItem -LiteralPath $modsDir -Filter '*.jar' -File -ErrorAction SilentlyContinue | Sort-Object Name | ForEach-Object { Get-JarInfo $_ })
    $loaded=Get-LoadedList $C.FullName
    Write-Host ('  JARs present: ' + $jars.Count)
    if ($run) { Write-Host ('  Running Java PID: ' + $run.PID) -ForegroundColor Green; if ($run.ModsPath) { Write-Host ('  -Dfabric.modsFolder: ' + $run.ModsPath + ' (normal Fabric setting)' -ForegroundColor Gray) } } else { Write-Host '  No running Java process matched this cluster.' -ForegroundColor Yellow }
    if ($loaded.Found) { Write-Host ('  Loader log: ' + $loaded.Path + ' (' + $loaded.Mods.Count + ' mods; written ' + $loaded.Time + ')') } else { Write-Host '  No Fabric loaded-mod list found; disk inventory is not proof of active mods.' -ForegroundColor Yellow }
    Write-Host ''; Write-Host '  HOTWIRE' -ForegroundColor Magenta
    $hot=@($jars | Where-Object { $_.Id -eq 'hotwire' -or $_.File -match '(?i)hotwire' }).Count -gt 0
    Write-Host ('  Installed: ' + $hot + '; loaded in log: ' + $(if($loaded.Found){@($loaded.Mods -contains 'hotwire')}else{'unknown'}))
    $statePath=Join-Path $C.FullName 'hotwire\updates.json'; $events=@()
    if (Test-Path -LiteralPath $statePath) { try { $state=Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json; foreach($key in @('entries','replaced','applied','reverts','offs','removals','ranNew')) { foreach($v in @($state.$key)) { if($null -ne $v) { $events += ('['+$key+'] '+($v|ConvertTo-Json -Compress -Depth 4)) } } }; Write-Host ('  State file last written: ' + (Get-Item -LiteralPath $statePath).LastWriteTime) } catch { Write-Host '  Hotwire state file could not be parsed.' -ForegroundColor Yellow } }
    if ($events.Count) { Write-Host ('  Retained Hotwire entries: '+$events.Count); foreach($e in @($events|Select-Object -Last 20)){Write-Host ('    '+$e) -ForegroundColor Gray} } else { Write-Host '  No add/remove history retained in updates.json.' -ForegroundColor DarkYellow }
    $actions=@(); foreach($f in @((Join-Path $C.FullName 'cluster-output.log'),(Join-Path $C.FullName 'logs\latest.log'))) { if(Test-Path -LiteralPath $f){$actions+=@(Select-String -LiteralPath $f -Pattern '\[Hotwire\].*(added|removed|turned off|turned on|updated|replaced|disabled|enabled)' -CaseSensitive:$false -ErrorAction SilentlyContinue | ForEach-Object{$_.Line.Trim()})} }
    if($actions.Count){Write-Host ('  Last explicit action: '+$actions[-1]) -ForegroundColor Magenta}else{Write-Host '  No explicit Hotwire action found in available logs.' -ForegroundColor DarkYellow}
    Write-Host ''; Write-Host '  MOD INVENTORY' -ForegroundColor Cyan
    foreach($m in $jars){$active=if($loaded.Found){if($loaded.Mods -contains $m.Id){'loaded'}else{'not in loader list'}}else{'disk only'};Write-Host ('  ['+$active+'] '+$m.Name+' v'+$m.Version+' | id='+$m.Id);foreach($e in $m.Evidence){Write-Host ('      REVIEW: '+$e) -ForegroundColor Yellow}}
}
Write-Host ''; Write-Host '  ONECLIENT MOD ANALYZER' -ForegroundColor Blue; Write-Host '  Hotwire evidence and installed or loaded mod inventory' -ForegroundColor Gray
$root=Join-Path $env:APPDATA 'Polyfrost\OneClient\clusters'
if(-not(Test-Path -LiteralPath $root)){Write-Host ('OneClient clusters folder not found: '+$root) -ForegroundColor Red;exit 1}
$clusters=@(Get-ChildItem -LiteralPath $root -Directory -Force -ErrorAction SilentlyContinue | Sort-Object Name)
if(-not $clusters.Count){Write-Host 'No OneClient clusters found.' -ForegroundColor Yellow;exit 0}
for($i=0;$i -lt $clusters.Count;$i++){Write-Host (('['+($i+1)+'] ')+$clusters[$i].Name)}
Write-Host '[A] Scan all clusters'; $choice=Read-Host 'Select cluster number or A'
if($choice -match '^(?i)a$'){$selected=$clusters}elseif($choice -match '^\d+$' -and [int]$choice -ge 1 -and [int]$choice -le $clusters.Count){$selected=@($clusters[[int]$choice-1])}else{Write-Host 'Invalid selection.' -ForegroundColor Red;exit 1}
foreach($c in $selected){Show-Cluster $c}
Write-Host ''; Write-Host 'Report complete. Signature matches are review clues and can be false positives.' -ForegroundColor DarkGray; $null=Read-Host 'Press Enter to close'
