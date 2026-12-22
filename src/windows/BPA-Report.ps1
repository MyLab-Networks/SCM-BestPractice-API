<#
.SYNOPSIS
  BPA Report Tool - Windows (Windows PowerShell 5.1+, no dependencies).

.DESCRIPTION
  Runs a PAN-OS firewall or Panorama configuration export (.xml) through the
  Strata Cloud Manager posture checks API and writes JSON, CSV, HTML and PDF reports.
  Run without parameters for the graphical form, or use -NoGui for automation.

.EXAMPLE
  .\BPA-Report.ps1
.EXAMPLE
  .\BPA-Report.ps1 -NoGui -EnvFile .\creds.env -ConfigFile .\panorama.xml -OutputDir C:\Reports -Customer "Contoso"
#>
[CmdletBinding()]
param(
    [string[]]$ConfigFile,
    [string]$OutputDir,
    [string]$Customer,
    [string]$TsgId,
    [string]$ClientId,
    [string]$ClientSecret,
    [string]$EnvFile,
    [switch]$NoGui
)

$ErrorActionPreference = 'Stop'
$ToolVersion = '1.0.0'
$AuthUrl = 'https://auth.apps.paloaltonetworks.com/oauth2/access_token'
$ApiBase = 'https://api.strata.paloaltonetworks.com/posture/checks/v1'
$PollSeconds = 5
$PollTimeoutSeconds = 900
$Title = 'BPA Report Tool'
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path

# ------------------------------------------------------------------ setup
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
try { [System.Net.WebRequest]::DefaultWebProxy.Credentials = [System.Net.CredentialCache]::DefaultNetworkCredentials } catch { }
Add-Type -AssemblyName System.Net.Http
Add-Type -AssemblyName System.Web.Extensions

$Handler = New-Object System.Net.Http.HttpClientHandler
$Http = New-Object System.Net.Http.HttpClient($Handler)
$Http.Timeout = [TimeSpan]::FromMinutes(30)
$Http.DefaultRequestHeaders.UserAgent.ParseAdd("BPA-Report-Tool/$ToolVersion")

function Write-Step([string]$msg, [string]$color = 'Gray') { Write-Host $msg -ForegroundColor $color }

function New-Serializer {
    $s = New-Object System.Web.Script.Serialization.JavaScriptSerializer
    $s.MaxJsonLength = [int]::MaxValue
    $s.RecursionLimit = 1000
    return $s
}
function ConvertFrom-JsonText([string]$text) { return , (New-Serializer).DeserializeObject($text) }
function ConvertTo-JsonText($obj) {
    $sb = New-Object System.Text.StringBuilder
    Write-JsonValue $sb $obj (New-Serializer)
    return $sb.ToString()
}

# Writes JSON into a StringBuilder. Every value is unwrapped to its .NET base object first, because
# PowerShell may wrap values in PSObject, and .NET serializers then try to serialize the wrapper itself.
# Nothing is returned through the pipeline, so nothing gets re-wrapped.
function Write-JsonValue([System.Text.StringBuilder]$sb, $o, $ser) {
    if ($null -eq $o) { [void]$sb.Append('null'); return }
    $b = $o.PSObject.BaseObject
    if ($null -eq $b) { [void]$sb.Append('null'); return }
    if ($b -is [string] -or $b -is [char] -or $b -is [guid] -or $b -is [datetime]) { [void]$sb.Append($ser.Serialize([string]$b)); return }
    if ($b -is [bool]) { [void]$sb.Append($(if ($b) { 'true' } else { 'false' })); return }
    if ($b -is [int] -or $b -is [long] -or $b -is [double] -or $b -is [decimal] -or $b -is [single] -or $b -is [int16] -or $b -is [byte] -or $b -is [uint32] -or $b -is [uint64]) {
        [void]$sb.Append(([System.IConvertible]$b).ToString([System.Globalization.CultureInfo]::InvariantCulture)); return
    }
    if ($b -is [System.Collections.IDictionary]) {
        [void]$sb.Append('{'); $firstItem = $true
        foreach ($k in @($b.Keys)) {
            if (-not $firstItem) { [void]$sb.Append(',') }; $firstItem = $false
            [void]$sb.Append($ser.Serialize([string]$k)).Append(':')
            Write-JsonValue $sb $b[$k] $ser
        }
        [void]$sb.Append('}'); return
    }
    if ($b -is [System.Collections.IEnumerable]) {
        [void]$sb.Append('['); $firstItem = $true
        foreach ($item in $b) {
            if (-not $firstItem) { [void]$sb.Append(',') }; $firstItem = $false
            Write-JsonValue $sb $item $ser
        }
        [void]$sb.Append(']'); return
    }
    [void]$sb.Append($ser.Serialize([string]$b))
}

# Safe dictionary lookup (JavaScriptSerializer returns Dictionary[string,object] and object[])
function Get-V($d, [string]$k) {
    if ($null -ne $d -and $d -is [System.Collections.IDictionary] -and $d.ContainsKey($k)) { return , $d[$k] }
    return $null
}

# ------------------------------------------------------------------ HTTP
function Invoke-Http {
    param([string]$Method, [string]$Url, [string]$Bearer, $Content, [hashtable]$BasicAuth, [string]$OutFile)
    $req = New-Object System.Net.Http.HttpRequestMessage((New-Object System.Net.Http.HttpMethod($Method)), $Url)
    if ($Bearer) { [void]$req.Headers.TryAddWithoutValidation('Authorization', "Bearer $Bearer") }
    if ($BasicAuth) {
        $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("$($BasicAuth.User):$($BasicAuth.Password)"))
        $req.Headers.Authorization = New-Object System.Net.Http.Headers.AuthenticationHeaderValue('Basic', $b64)
    }
    if ($null -ne $Content) { $req.Content = $Content }
    try {
        $resp = $Http.SendAsync($req).GetAwaiter().GetResult()
    } catch {
        $e = $_.Exception
        while ($e.InnerException) { $e = $e.InnerException }
        throw "Network error contacting $(([Uri]$Url).Host): $($e.Message). If you use a proxy or SSL inspection, make sure this host is allowed."
    }
    $result = @{ Code = [int]$resp.StatusCode; Text = '' }
    if ($OutFile -and $resp.IsSuccessStatusCode) {
        $bytes = $resp.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()
        [IO.File]::WriteAllBytes($OutFile, $bytes)
    } else {
        $result.Text = $resp.Content.ReadAsStringAsync().GetAwaiter().GetResult()
    }
    $resp.Dispose(); $req.Dispose()
    return $result
}

function Get-ApiError([string]$step, $r) {
    $detail = ''
    try {
        $j = ConvertFrom-JsonText $r.Text
        $err = Get-V $j 'error'; $errs = Get-V $j '_errors'
        if ($err -is [System.Collections.IDictionary]) { $detail = "$(Get-V $err 'code') $(Get-V $err 'message')" }
        elseif ($errs) { $detail = ($errs | ForEach-Object { "$(Get-V $_ 'code') $(Get-V $_ 'message') $((Get-V $_ 'details') -join '; ')" }) -join ' | ' }
        elseif (Get-V $j 'error_description') { $detail = Get-V $j 'error_description' }
        elseif ($err) { $detail = [string]$err }
        else { $detail = $r.Text }
    } catch { $detail = $r.Text }
    # Never echo tokens or secrets back to the user
    $detail = [regex]::Replace([string]$detail, '"(access_token|refresh_token|id_token|client_secret)"\s*:\s*"[^"]*"', '"$1":"[redacted]"')
    if ($detail.Length -gt 300) { $detail = $detail.Substring(0, 300) }
    $hint = ''
    switch ($r.Code) {
        401 { $hint = "`r`n`r`nThe credentials or access token were rejected. Check the TSG ID, Client ID and Client Secret." }
        403 { $hint = "`r`n`r`nThe service account is not allowed to do this. Assign it a role that includes posture_management.checks.config_upload and posture_management.checks.read (for example the custom role in the README, or Network Administrator). Role changes can take about 2 minutes to take effect." }
        429 { $hint = "`r`n`r`nThe tenant already has 5 assessments in progress. Wait a few minutes and try again." }
    }
    return "$step failed (HTTP $($r.Code)): $($detail.Trim())$hint"
}

function Get-Token($creds) {
    $formBody = "grant_type=client_credentials&scope=" + [Uri]::EscapeDataString("tsg_id:$($creds.TsgId)")
    $content = New-Object System.Net.Http.StringContent($formBody, [Text.Encoding]::ASCII, "application/x-www-form-urlencoded")
    $r = Invoke-Http -Method POST -Url $AuthUrl -Content $content -BasicAuth @{ User = $creds.ClientId; Password = $creds.ClientSecret }
    $tok = $null
    if ($r.Code -eq 200) { try { $tok = Get-V (ConvertFrom-JsonText $r.Text) 'access_token' } catch { } }
    if (-not $tok) {
        if ($r.Code -eq 200) { throw "Sign-in returned an unexpected response (no access token). Please report this to the tool maintainer." }
        $m = Get-ApiError 'Sign-in' $r
        if ($r.Code -eq 400) { $m += "`r`n`r`nCheck the TSG ID, Client ID and Client Secret." }
        throw $m
    }
    return $tok
}

function Invoke-Assessment($creds, [string]$cfgPath, [string]$tmp) {
    Write-Step '  Signing in to Strata Cloud Manager...'
    $tok = Get-Token $creds

    Write-Step '  Requesting an upload slot...'
    $body = New-Object System.Net.Http.StringContent('{"delete_after_processing":true}', [Text.Encoding]::UTF8, 'application/json')
    $r = Invoke-Http -Method POST -Url "$ApiBase/reports/config-file-upload" -Bearer $tok -Content $body
    $j = $null; try { $j = ConvertFrom-JsonText $r.Text } catch { }
    $taskId = [string](Get-V $j "task_id"); $uploadUrl = [string](Get-V $j "upload_url")
    if (($r.Code -ne 201 -and $r.Code -ne 200) -or -not $taskId -or -not $uploadUrl) { throw (Get-ApiError 'Starting the assessment' $r) }

    Write-Step "  Compressing and uploading the configuration (task $taskId)..."
    $gzPath = Join-Path $tmp 'config.xml.gz'
    $in = [IO.File]::OpenRead($cfgPath)
    $out = [IO.File]::Create($gzPath)
    $gz = New-Object IO.Compression.GZipStream($out, [IO.Compression.CompressionMode]::Compress)
    try { $in.CopyTo($gz) } finally { $gz.Dispose(); $out.Dispose(); $in.Dispose() }
    $fs = [IO.File]::OpenRead($gzPath)
    try {
        $content = New-Object System.Net.Http.StreamContent($fs)
        $content.Headers.ContentType = New-Object System.Net.Http.Headers.MediaTypeHeaderValue('text/plain')
        $content.Headers.ContentEncoding.Add('gzip')
        $u = Invoke-Http -Method PUT -Url $uploadUrl -Content $content
    } finally { $fs.Dispose() }
    if ($u.Code -lt 200 -or $u.Code -ge 300) { throw (Get-ApiError 'Uploading the configuration' $u) }

    Write-Step '  Waiting for the assessment to complete...'
    $start = Get-Date; $last = ''; $st = $null
    while ($true) {
        $r = Invoke-Http -Method GET -Url "$ApiBase/reports/$taskId/bpa-result" -Bearer $tok
        $st = $null; try { $st = ConvertFrom-JsonText $r.Text } catch { }
        if ($r.Code -ne 200 -or -not $st) { throw (Get-ApiError 'Checking assessment status' $r) }
        $status = [string](Get-V $st 'status'); $msg = [string](Get-V $st 'message')
        if ($status -ne $last) { Write-Step ("    $status" + $(if ($msg) { " - $msg" } else { '' })); $last = $status }
        if ($status -eq 'COMPLETED') { break }
        if ($status -eq 'FAILED') { throw "The assessment failed: $(if ($msg) { $msg } else { 'no details returned' })`r`nCheck that the file is a complete PAN-OS or Panorama configuration export (XML)." }
        if (((Get-Date) - $start).TotalSeconds -gt $PollTimeoutSeconds) { throw "Timed out after $($PollTimeoutSeconds / 60) minutes waiting for the assessment (task $taskId)." }
        Start-Sleep -Seconds $PollSeconds
    }
    $res = Get-V $st 'result'
    $url = [string](Get-V $res 'report_url')
    if (-not $url) { $url = [string](Get-V $res 'custom_check_url') }
    if (-not $url) { throw "The assessment completed but no result link was returned (task $taskId)." }

    Write-Step '  Downloading results...'
    $resultPath = Join-Path $tmp 'result.json'
    $d = Invoke-Http -Method GET -Url $url -OutFile $resultPath
    if ($d.Code -ne 200) { throw (Get-ApiError 'Downloading results' $d) }
    $text = [IO.File]::ReadAllText($resultPath, [Text.Encoding]::UTF8)
    try { $report = ConvertFrom-JsonText $text } catch { throw "The downloaded result was not valid JSON (task $taskId)." }
    return @{ TaskId = $taskId; Report = $report; RawText = $text }
}

# ------------------------------------------------------------------ config file inspection
function Get-ConfigInfo([string]$path) {
    $info = @{ Hostname = ''; Version = ''; PanoramaManaged = $false }
    # Panorama-pushed template values carry a ptpl="..." attribute; it appears near the top of a managed firewall's export.
    $sr = New-Object IO.StreamReader($path)
    try { $buf = New-Object char[] 65536; $n = $sr.Read($buf, 0, $buf.Length); $info.PanoramaManaged = ([string]::new($buf, 0, $n)).Contains(' ptpl="') } finally { $sr.Dispose() }
    $xs = New-Object System.Xml.XmlReaderSettings
    $xs.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
    $xs.IgnoreComments = $true; $xs.IgnoreWhitespace = $true
    $reader = [System.Xml.XmlReader]::Create($path, $xs)
    $stack = New-Object System.Collections.Generic.List[string]
    $target = 'config/devices/entry/deviceconfig/system/hostname'
    $first = $true
    try {
        $advance = $true
        while ($true) {
            if ($advance -and -not $reader.Read()) { break }
            $advance = $true
            if ($reader.NodeType -ne [System.Xml.XmlNodeType]::Element) { continue }
            if ($first) {
                if ($reader.LocalName -ne 'config') { throw 'notconfig' }
                $v = $reader.GetAttribute('detail-version'); if (-not $v) { $v = $reader.GetAttribute('version') }
                $info.Version = [string]$v
                $first = $false
            }
            $depth = $reader.Depth
            while ($stack.Count -gt $depth) { $stack.RemoveAt($stack.Count - 1) }
            $stack.Add($reader.LocalName)
            if ($depth -eq 5 -and ($stack -join '/') -eq $target) {
                $info.Hostname = $reader.ReadElementContentAsString().Trim()
                break
            }
            # Skip subtrees that cannot contain the device hostname (keeps large Panorama files fast).
            # After Skip() the reader is already on the next node, so do not Read() again.
            if (-not $reader.IsEmptyElement -and (($depth -eq 1 -and $reader.LocalName -ne 'devices') -or ($depth -eq 3 -and $reader.LocalName -ne 'deviceconfig') -or ($depth -eq 4 -and $reader.LocalName -ne 'system'))) {
                $reader.Skip(); $stack.RemoveAt($stack.Count - 1); $advance = $false
            }
        }
    } catch {
        if ("$_" -eq 'notconfig') { throw "$(Split-Path -Leaf $path) does not look like a PAN-OS configuration export (no <config> root element)." }
        if ($first) { throw "$(Split-Path -Leaf $path) is not a valid XML file: $($_.Exception.Message)" }
    } finally { $reader.Dispose() }
    return $info
}

# ------------------------------------------------------------------ result processing
function ConvertTo-Pretty([string]$t) {
    $words = $t -split '_' | ForEach-Object { if ($_.Length) { $_.Substring(0, 1).ToUpper() + $_.Substring(1) } else { $_ } }
    $s = $words -join ' '
    $s = $s -creplace '\bIp\b', 'IP' -creplace '\bUrl\b', 'URL' -creplace '\bIke\b', 'IKE' -creplace '\bIpsec\b', 'IPsec' -creplace '\bSsl Tls\b', 'SSL/TLS' -creplace '\bLdap\b', 'LDAP' -creplace '\bId\b', 'ID'
    return $s
}

function Get-Scope($c, [string]$platform) {
    $loc = [string](Get-V $c 'location'); $lt = [string](Get-V $c 'location_type')
    $tt = [string](Get-V $c 'template_type'); $tn = [string](Get-V $c 'template_name')
    if ($loc -eq 'predefined') { return @('Predefined', 'Predefined') }
    if ($platform -eq 'panorama') {
        if ($lt -eq 'device_group') { if ($loc -eq 'shared') { return @('Shared', 'Shared') } else { return @('Device Group', $loc) } }
        if ($tt) {
            if ($tn) { if ($tt -eq 'template-stack') { return @('Template Stack', $tn) } else { return @('Template', $tn) } }
            return @('Panorama', 'Panorama (local settings)')
        }
        if ($loc -eq 'shared') { return @('Shared', 'Shared') }
        if ($loc) { return @('Panorama', $loc) } else { return @('Panorama', 'Panorama (local settings)') }
    }
    if ($loc -eq 'shared') { return @('Firewall', 'Shared') }
    if ($loc) { return @('Firewall', $loc) } else { return @('Firewall', 'Device settings') }
}

function Get-FieldsText($f) {
    if ($null -eq $f) { return '' }
    if ($f -is [System.Collections.IDictionary]) { return (@($f.Keys) -join '; ') }
    if ($f -is [System.Array]) { return (@($f | ForEach-Object { [string]$_ }) -join '; ') }
    return [string]$f
}
function Get-RemText($x) {
    if ($null -eq $x -or "$x" -eq '') { return '' }
    if ($x -is [System.Collections.IDictionary] -or $x -is [System.Array]) { return (ConvertTo-JsonText $x) }
    return [string]$x
}

function ConvertTo-Flat($report) {
    $info = Get-V $report 'information'
    $platform = [string](Get-V $info 'platform')
    $bp = Get-V $report 'best_practices'
    $checks = @{}
    $rows = New-Object System.Collections.Generic.List[object]
    if ($bp -is [System.Collections.IDictionary]) {
        foreach ($cat in @($bp.Keys)) {
            $objs = $bp[$cat]
            if (-not ($objs -is [System.Collections.IDictionary])) { continue }
            foreach ($ot in @($objs.Keys)) {
                $arr = $objs[$ot]
                if (-not ($arr -is [System.Array])) { continue }
                foreach ($item in $arr) {
                    $c = Get-V $item 'configuration'
                    if (-not ($c -is [System.Collections.IDictionary])) { continue }
                    $sc = Get-Scope $c $platform
                    $name = [string](Get-V $c 'name'); if (-not $name) { $name = [string](Get-V $c 'rule_name') }; if (-not $name) { $name = ConvertTo-Pretty $ot }
                    $rb = [string](Get-V $c 'rulebase_type')
                    $disRaw = Get-V $c 'disabled'; $dis = ($disRaw -eq 'yes' -or $disRaw -eq $true)
                    foreach ($k in @($item.Keys)) {
                        if ($k -eq 'configuration') { continue }
                        $list = $item[$k]
                        if (-not ($list -is [System.Array])) { continue }
                        foreach ($w in $list) {
                            if (-not ($w -is [System.Collections.IDictionary]) -or $null -eq (Get-V $w 'check_id')) { continue }
                            $id = [string](Get-V $w 'check_id')
                            $sev = [string](Get-V $w 'check_type'); if (-not $sev) { $sev = [string](Get-V $w 'severity') }; if (-not $sev) { $sev = 'Informational' }
                            if (-not $checks.ContainsKey($id)) {
                                $checks[$id] = @{ name = [string](Get-V $w 'check_name'); severity = $sev; description = [string](Get-V $w 'check_message'); definedBy = [string](Get-V $w 'defined_by') }
                            }
                            if ((Get-V $w 'check_passed') -eq $true) { $res = 'P' } else { $res = 'F' }
                            $na = ((Get-V $w 'check_excluded') -eq $true)
                            $ff = ''; if ($res -eq 'F') { $ff = Get-FieldsText (Get-V $w 'failed_fields') }
                            $rows.Add([pscustomobject]@{
                                scopeType = $sc[0]; scope = $sc[1]; category = [string]$cat; objectType = [string]$ot; objectName = $name
                                rulebase = $rb; disabled = $dis; checkId = $id; result = $res; na = $na; failedFields = $ff; remediation = (Get-RemText (Get-V $w 'remediation'))
                            })
                        }
                    }
                }
            }
        }
    }
    return @{ Platform = $platform; Info = $info; Checks = $checks; Rows = $rows }
}

function ConvertTo-CsvCell($v) { if ($null -eq $v) { $v = '' }; return '"' + ([string]$v).Replace('"', '""') + '"' }

function New-CsvText($flat, [string]$sourceFile) {
    $sevRank = @{ Critical = 0; High = 1; Warning = 2; Informational = 3 }
    $resRank = @{ F = 0; P = 1 }
    $resLabel = @{ P = 'Pass'; F = 'Fail' }
    $checks = $flat.Checks
    $sorted = $flat.Rows | Sort-Object -Property @(
        @{ Expression = { if ($_.na) { 1 } else { 0 } } },
        @{ Expression = { $resRank[$_.result] } },
        @{ Expression = { if ($_.scopeType -eq "Predefined") { 1 } else { 0 } } },
        @{ Expression = { $r = $sevRank[$checks[$_.checkId].severity]; if ($null -eq $r) { 9 } else { $r } } },
        @{ Expression = { $_.scopeType } }, @{ Expression = { $_.scope } }, @{ Expression = { $_.objectName } })
    $sb = New-Object System.Text.StringBuilder
    $header = @('Source File', 'Scope Type', 'Scope', 'Category', 'Object Type', 'Object Name', 'Rule Position', 'Rule Disabled',
                'Check ID', 'Check Name', 'Severity', 'Result', 'Not Applicable', 'Failed Fields', 'Description', 'Remediation', 'Defined By')
    [void]$sb.Append((($header | ForEach-Object { ConvertTo-CsvCell $_ }) -join ',')).Append("`r`n")
    foreach ($r in $sorted) {
        $c = $checks[$r.checkId]
        $cells = @($sourceFile, $r.scopeType, $r.scope, $r.category, (ConvertTo-Pretty $r.objectType), $r.objectName, $r.rulebase,
                   $(if ($r.disabled) { 'Yes' } else { '' }), $r.checkId, $c.name, $c.severity, $resLabel[$r.result], $(if ($r.na) { 'Yes' } else { 'No' }), $r.failedFields,
                   $c.description, $r.remediation, $c.definedBy)
        [void]$sb.Append((($cells | ForEach-Object { ConvertTo-CsvCell $_ }) -join ',')).Append("`r`n")
    }
    return $sb.ToString()
}

function New-HtmlText([string]$template, $flat, [hashtable]$meta) {
    $info = $flat.Info
    $hier = @{}
    foreach ($hk in @("device_group", "children_only", "template", "template_descendants", "device_only")) {
        if ($info -is [System.Collections.IDictionary] -and $info.ContainsKey($hk)) { $hier[$hk] = $info[$hk] } else { $hier[$hk] = $null }
    }
    $ser = New-Serializer
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('{"meta":');      Write-JsonValue $sb $meta $ser
    [void]$sb.Append(',"checks":');    Write-JsonValue $sb $flat.Checks $ser
    [void]$sb.Append(',"hierarchy":'); Write-JsonValue $sb $hier $ser
    [void]$sb.Append(',"rows":[')
    # Rows are written directly (all strings plus one 0/1 flag) - fast for very large configurations
    $firstRow = $true
    foreach ($r in $flat.Rows) {
        if (-not $firstRow) { [void]$sb.Append(',') }; $firstRow = $false
        [void]$sb.Append('[').Append($ser.Serialize([string]$r.scopeType)).Append(',').Append($ser.Serialize([string]$r.scope)).Append(',').Append($ser.Serialize([string]$r.category)).Append(',')
        [void]$sb.Append($ser.Serialize([string]$r.objectType)).Append(',').Append($ser.Serialize([string]$r.objectName)).Append(',').Append($ser.Serialize([string]$r.rulebase)).Append(',')
        [void]$sb.Append($(if ($r.disabled) { '1' } else { '0' })).Append(',').Append($ser.Serialize([string]$r.checkId)).Append(',').Append($ser.Serialize([string]$r.result)).Append(',').Append($ser.Serialize([string]$r.failedFields)).Append(',').Append($(if ($r.na) { '1' } else { '0' })).Append(']')
    }
    [void]$sb.Append(']}')
    $bs = [string][char]92   # backslash; escapes keep the JSON safe inside a <script> element
    $json = $sb.ToString().Replace('<', $bs + 'u003c').Replace([string][char]0x2028, $bs + 'u2028').Replace([string][char]0x2029, $bs + 'u2029')
    return $template.Replace('__BPA_DATA_JSON__', $json)
}

function Find-Browser {
    $c = @(
        "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe",
        "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe",
        "$env:LOCALAPPDATA\Microsoft\Edge\Application\msedge.exe",
        "$env:ProgramFiles\Google\Chrome\Application\chrome.exe",
        "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe",
        "$env:LOCALAPPDATA\Google\Chrome\Application\chrome.exe")
    foreach ($p in $c) { if ($p -and (Test-Path -LiteralPath $p)) { return $p } }
    return $null
}

function Convert-HtmlToPdf([string]$htmlPath, [string]$pdfPath, [string]$tmp) {
    $b = Find-Browser
    if (-not $b) { return $false }
    $prof = Join-Path $tmp 'browser-profile'
    $url = ([Uri]$htmlPath).AbsoluteUri
    $argList = @('--headless', '--disable-gpu', '--no-first-run', '--no-default-browser-check', '--disable-extensions',
                 "--user-data-dir=`"$prof`"", '--no-pdf-header-footer', '--virtual-time-budget=15000', "--print-to-pdf=`"$pdfPath`"", "`"$url`"")
    $p = Start-Process -FilePath $b -ArgumentList $argList -PassThru -WindowStyle Hidden
    if (-not $p.WaitForExit(180000)) { try { $p.Kill() } catch { } }
    Start-Sleep -Milliseconds 500
    return (Test-Path -LiteralPath $pdfPath)
}

# ------------------------------------------------------------------ inputs
$SettingsDir = Join-Path $env:APPDATA 'BPA-Report'
$SettingsFile = Join-Path $SettingsDir 'settings.json'
function Get-Settings { try { return (Get-Content -LiteralPath $SettingsFile -Raw | ConvertFrom-Json) } catch { return $null } }
function Save-Settings($s) { try { New-Item -ItemType Directory -Force -Path $SettingsDir | Out-Null; ($s | ConvertTo-Json) | Set-Content -LiteralPath $SettingsFile -Encoding UTF8 } catch { } }
function Read-EnvFile([string]$p) {
    $o = @{}
    foreach ($l in (Get-Content -LiteralPath $p)) { if ($l -match '^\s*([A-Z_]+)\s*=\s*(.*?)\s*$') { $o[$Matches[1]] = $Matches[2].Trim('"', "'") } }
    return $o
}

function Show-InputForm($settings) {
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    [System.Windows.Forms.Application]::EnableVisualStyles()

    $f = New-Object System.Windows.Forms.Form
    $f.Text = "$Title $ToolVersion"; $f.StartPosition = 'CenterScreen'; $f.FormBorderStyle = 'FixedDialog'
    $f.MaximizeBox = $false; $f.MinimizeBox = $false; $f.AutoScaleMode = 'Font'
    $f.Font = New-Object System.Drawing.Font('Segoe UI', 9)
    $f.ClientSize = New-Object System.Drawing.Size(600, 560)

    $y = 12
    $intro = New-Object System.Windows.Forms.Label
    $intro.Text = "Runs a Best Practice Assessment on PAN-OS firewall or Panorama configuration exports (.xml). Each file is uploaded to your Strata Cloud Manager tenant for analysis; JSON, CSV and PDF reports are saved locally. Use the BPA service account (see SETUP-GUIDE.txt)."
    $intro.SetBounds(14, $y, 572, 64); $f.Controls.Add($intro); $y += 70

    function Add-Field([string]$label, [string]$value, [bool]$secret) {
        $l = New-Object System.Windows.Forms.Label; $l.Text = $label; $l.SetBounds(14, $script:y + 3, 150, 20); $f.Controls.Add($l)
        $t = New-Object System.Windows.Forms.TextBox; $t.SetBounds(170, $script:y, 416, 24); $t.Text = $value
        if ($secret) { $t.UseSystemPasswordChar = $true }
        $f.Controls.Add($t); $script:y += 32
        return $t
    }
    $script:y = $y
    $tCid = Add-Field 'Client ID:' $(if ($settings) { [string]$settings.clientId } else { '' }) $false
    $tTsg = Add-Field 'TSG ID (auto):' $(if ($settings) { [string]$settings.tsgId } else { '' }) $false
    # The TSG ID is part of every service account Client ID (name@<TSG>.iam.panserviceaccount.com); fill it in automatically
    $tCid.Add_TextChanged({ $m = [regex]::Match($tCid.Text.Trim(), '@(\d+)\.iam\.panserviceaccount\.com$', 'IgnoreCase'); if ($m.Success) { $tTsg.Text = $m.Groups[1].Value } })
    $tSec = Add-Field 'Client Secret:' '' $true
    $tCus = Add-Field 'Prepared for (optional):' $(if ($settings) { [string]$settings.customer } else { '' }) $false
    $y = $script:y + 6

    $lf = New-Object System.Windows.Forms.Label; $lf.Text = 'Configuration files:'; $lf.SetBounds(14, $y, 200, 20); $f.Controls.Add($lf); $y += 22
    $lst = New-Object System.Windows.Forms.ListBox; $lst.SetBounds(14, $y, 470, 150); $lst.HorizontalScrollbar = $true; $lst.SelectionMode = 'MultiExtended'; $f.Controls.Add($lst)
    $bAdd = New-Object System.Windows.Forms.Button; $bAdd.Text = 'Add...'; $bAdd.SetBounds(494, $y, 92, 28); $f.Controls.Add($bAdd)
    $bRem = New-Object System.Windows.Forms.Button; $bRem.Text = 'Remove'; $bRem.SetBounds(494, $y + 34, 92, 28); $f.Controls.Add($bRem)
    $y += 160
    $bAdd.Add_Click({
        $d = New-Object System.Windows.Forms.OpenFileDialog
        $d.Title = 'Select configuration export files'; $d.Filter = 'XML configuration (*.xml)|*.xml|All files (*.*)|*.*'; $d.Multiselect = $true
        if ($d.ShowDialog($f) -eq 'OK') { foreach ($n in $d.FileNames) { if (-not $lst.Items.Contains($n)) { [void]$lst.Items.Add($n) } } }
    })
    $bRem.Add_Click({ foreach ($i in @($lst.SelectedItems)) { $lst.Items.Remove($i) } })

    $lo = New-Object System.Windows.Forms.Label; $lo.Text = 'Save reports to:'; $lo.SetBounds(14, $y + 3, 150, 20); $f.Controls.Add($lo)
    $tOut = New-Object System.Windows.Forms.TextBox; $tOut.SetBounds(170, $y, 314, 24)
    $tOut.Text = $(if ($settings -and $settings.outDir) { [string]$settings.outDir } else { Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'BPA Reports' })
    $f.Controls.Add($tOut)
    $bOut = New-Object System.Windows.Forms.Button; $bOut.Text = 'Browse...'; $bOut.SetBounds(494, $y - 2, 92, 28); $f.Controls.Add($bOut)
    $bOut.Add_Click({ $d = New-Object System.Windows.Forms.FolderBrowserDialog; $d.SelectedPath = $tOut.Text; if ($d.ShowDialog($f) -eq 'OK') { $tOut.Text = $d.SelectedPath } })
    $y += 44

    $note = New-Object System.Windows.Forms.Label; $note.ForeColor = [System.Drawing.Color]::DimGray
    $note.Text = 'The Client Secret is not saved. Progress is shown in the console window.'
    $note.SetBounds(14, $y, 572, 20); $f.Controls.Add($note)

    $bRun = New-Object System.Windows.Forms.Button; $bRun.Text = 'Run Assessment'; $bRun.SetBounds(370, 516, 120, 32); $f.Controls.Add($bRun)
    $bCan = New-Object System.Windows.Forms.Button; $bCan.Text = 'Cancel'; $bCan.SetBounds(496, 516, 90, 32); $bCan.DialogResult = 'Cancel'; $f.Controls.Add($bCan)
    $f.AcceptButton = $bRun; $f.CancelButton = $bCan
    $bRun.Add_Click({
        $missing = @()
        if (-not $tTsg.Text.Trim()) { $missing += 'TSG ID' }
        if (-not $tCid.Text.Trim()) { $missing += 'Client ID' }
        if (-not $tSec.Text) { $missing += 'Client Secret' }
        if ($lst.Items.Count -eq 0) { $missing += 'at least one configuration file' }
        if (-not $tOut.Text.Trim()) { $missing += 'output folder' }
        if ($missing.Count) { [void][System.Windows.Forms.MessageBox]::Show($f, "Please provide: $($missing -join ', ').", $Title, 'OK', 'Warning'); return }
        $f.DialogResult = 'OK'; $f.Close()
    })

    $f.Topmost = $true; $f.Add_Shown({ $f.Topmost = $false; $f.Activate() })
    if ($f.ShowDialog() -ne 'OK') { return $null }
    return @{
        Creds    = @{ TsgId = $tTsg.Text.Trim(); ClientId = $tCid.Text.Trim(); ClientSecret = $tSec.Text }
        Customer = $tCus.Text.Trim(); Configs = @($lst.Items | ForEach-Object { [string]$_ }); Out = $tOut.Text.Trim()
    }
}

# ------------------------------------------------------------------ main
function Invoke-FileReport($creds, [string]$cfgPath, [string]$outDir, [string]$customer, [string]$template, [string]$tmp) {
    if (-not (Test-Path -LiteralPath $cfgPath)) { throw "File not found: $cfgPath" }
    $cfgPath = (Resolve-Path -LiteralPath $cfgPath).ProviderPath
    $leaf = Split-Path -Leaf $cfgPath
    $ci = Get-ConfigInfo $cfgPath

    $res = Invoke-Assessment $creds $cfgPath $tmp
    $flat = ConvertTo-Flat $res.Report
    $now = Get-Date
    $notes = @()
    if ($flat.Platform -ne 'panorama' -and $ci.PanoramaManaged) {
        $notes += "This firewall is managed by Panorama. A firewall's own configuration export contains its local settings and the template values pushed to it, but not the policies and objects pushed from Panorama device groups. Assess the Panorama configuration export as well for complete coverage."
    }
    if ($flat.Rows.Count -eq 0) { $notes += 'The assessment returned no best-practice results for this file.' }
    $ver = [string](Get-V $flat.Info 'PanOS_version'); if (-not $ver) { $ver = $ci.Version }
    $meta = @{
        customer = $customer; hostname = $ci.Hostname; platform = $flat.Platform; panosVersion = $ver; sourceFile = $leaf
        generated = $now.ToString('yyyy-MM-dd HH:mm') + ' UTC' + $now.ToString('zzz'); taskId = [string]$res.TaskId; toolVersion = $ToolVersion; notes = $notes
    }
    $label = if ($ci.Hostname) { $ci.Hostname } else { [IO.Path]::GetFileNameWithoutExtension($leaf) }
    $label = ($label -replace '[^A-Za-z0-9._-]+', '_').Trim('_'); if (-not $label) { $label = 'config' }
    $base = Join-Path $outDir ("{0}_BPA_{1}" -f $label, $now.ToString('yyyy-MM-dd_HHmm'))

    $utf8 = New-Object System.Text.UTF8Encoding($false)
    $utf8Bom = New-Object System.Text.UTF8Encoding($true)
    [IO.File]::WriteAllText("$base.json", $res.RawText, $utf8)
    [IO.File]::WriteAllText("$base.csv", (New-CsvText $flat $leaf), $utf8Bom)
    [IO.File]::WriteAllText("$base.html", (New-HtmlText $template $flat $meta), $utf8)
    Write-Step '  Rendering PDF...'
    $pdf = Convert-HtmlToPdf "$base.html" "$base.pdf" $tmp

    $fails = @($flat.Rows | Where-Object { $_.result -eq 'F' -and -not $_.na -and $_.scopeType -ne 'Predefined' }).Count
    $scored = @($flat.Rows | Where-Object { -not $_.na -and $_.scopeType -ne 'Predefined' }).Count
    $rate = if ($scored) { [math]::Round(100 * ($scored - $fails) / $scored) } else { $null }
    return @{ Base = $base; Pdf = $pdf; Checks = $flat.Rows.Count; Fails = $fails; PassRate = $rate }
}

function Main {
    Write-Host "$Title $ToolVersion" -ForegroundColor Cyan
    $tplPath = Join-Path $ScriptDir 'report-template.html'
    if (-not (Test-Path -LiteralPath $tplPath)) { throw "report-template.html was not found next to the script ($ScriptDir). Keep all files from the download together." }
    $template = [IO.File]::ReadAllText($tplPath, [Text.Encoding]::UTF8)

    $gui = -not $NoGui
    if ($gui) {
        $g = Show-InputForm (Get-Settings)
        if (-not $g) { Write-Step 'Cancelled.'; return 0 }
        $creds = $g.Creds; $cust = $g.Customer; $configs = $g.Configs; $out = $g.Out
    } else {
        $envv = @{}; if ($EnvFile) { $envv = Read-EnvFile $EnvFile }
        $creds = @{
            TsgId        = $(if ($TsgId) { $TsgId } elseif ($envv['BPA_TSG_ID']) { $envv['BPA_TSG_ID'] } else { $env:BPA_TSG_ID })
            ClientId     = $(if ($ClientId) { $ClientId } elseif ($envv['BPA_CLIENT_ID']) { $envv['BPA_CLIENT_ID'] } else { $env:BPA_CLIENT_ID })
            ClientSecret = $(if ($ClientSecret) { $ClientSecret } elseif ($envv['BPA_CLIENT_SECRET']) { $envv['BPA_CLIENT_SECRET'] } else { $env:BPA_CLIENT_SECRET })
        }
        if (-not $creds.TsgId -and $creds.ClientId -match '@(\d+)\.iam\.panserviceaccount\.com$') { $creds.TsgId = $Matches[1] }
        if (-not $creds.TsgId -or -not $creds.ClientId -or -not $creds.ClientSecret) { throw 'Missing credentials: use -TsgId/-ClientId/-ClientSecret, -EnvFile, or BPA_TSG_ID / BPA_CLIENT_ID / BPA_CLIENT_SECRET environment variables.' }
        if (-not $ConfigFile) { throw 'No configuration files given (-ConfigFile).' }
        # "powershell -File" passes "a.xml,b.xml" as one string; split it unless it is a real file name
        $configs = @($ConfigFile | ForEach-Object { if ((Test-Path -LiteralPath $_) -or $_ -notmatch ',') { $_ } else { $_ -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ } } })
        $cust = $Customer
        $out = $(if ($OutputDir) { $OutputDir } else { Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'BPA Reports' })
    }
    New-Item -ItemType Directory -Force -Path $out | Out-Null
    $out = (Resolve-Path -LiteralPath $out).ProviderPath
    if ($gui) { Save-Settings @{ tsgId = $creds.TsgId; clientId = $creds.ClientId; customer = $cust; outDir = $out } }

    $tmp = Join-Path ([IO.Path]::GetTempPath()) ('bpa-report-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Force -Path $tmp | Out-Null
    $results = @()
    try {
        $i = 0
        foreach ($cfg in $configs) {
            $i++
            Write-Host ("[{0}/{1}] {2}" -f $i, $configs.Count, (Split-Path -Leaf $cfg)) -ForegroundColor White
            try {
                $r = Invoke-FileReport $creds $cfg $out $cust $template $tmp
                Write-Step ("  Done: {0} checks, {1} failed, pass rate {2}" -f $r.Checks, $r.Fails, $(if ($null -eq $r.PassRate) { 'n/a' } else { "$($r.PassRate)%" })) 'Green'
                Write-Step ("  {0}.{{json,csv,html{1}}}" -f $r.Base, $(if ($r.Pdf) { ',pdf' } else { '' }))
                $results += @{ File = (Split-Path -Leaf $cfg); Ok = $true; R = $r }
            } catch {
                $msg = if ($_.Exception -and $_.Exception.Message) { $_.Exception.Message } else { "$_" }
                Write-Step "  ERROR: $msg" 'Red'
                $results += @{ File = (Split-Path -Leaf $cfg); Ok = $false; Err = $msg }
            }
        }
    } finally { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }

    $okCount = @($results | Where-Object { $_.Ok }).Count
    $noPdf = @($results | Where-Object { $_.Ok -and -not $_.R.Pdf }).Count -gt 0
    if ($gui) {
        $lines = $results | ForEach-Object {
            if ($_.Ok) { "[OK] $($_.File): pass rate $(if ($null -eq $_.R.PassRate) { 'n/a' } else { "$($_.R.PassRate)%" }), $($_.R.Fails) failed checks" }
            else { "[FAILED] $($_.File): $($_.Err)" }
        }
        $text = ($lines -join "`r`n`r`n")
        if ($noPdf) { $text += "`r`n`r`nMicrosoft Edge or Google Chrome was not found, so PDFs were not created. Open the .html report in a browser and print it to PDF." }
        if ($okCount -gt 0) {
            $ans = [System.Windows.Forms.MessageBox]::Show("Assessment complete.`r`n`r`n$text`r`n`r`nOpen the reports folder?", $Title, 'YesNo', 'Information')
            if ($ans -eq 'Yes') { Start-Process explorer.exe -ArgumentList "`"$out`"" }
        } else {
            [void][System.Windows.Forms.MessageBox]::Show("The assessment could not be completed.`r`n`r`n$text", $Title, 'OK', 'Error')
        }
    }
    if ($okCount -eq 0) { return 2 }
    if ($okCount -lt $results.Count) { return 1 }
    return 0
}

try {
    $code = Main
    exit ([int](@($code)[-1]))
} catch {
    $msg = if ($_.Exception -and $_.Exception.Message) { $_.Exception.Message } else { "$_" }
    Write-Host "ERROR: $msg" -ForegroundColor Red
    if (-not $NoGui) {
        try { Add-Type -AssemblyName System.Windows.Forms; [void][System.Windows.Forms.MessageBox]::Show($msg, $Title, 'OK', 'Error') } catch { }
    }
    exit 2
}
