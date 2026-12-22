<#
.SYNOPSIS
  BPA Report Tool - one-time service account setup (Windows PowerShell 5.1+, no dependencies).

.DESCRIPTION
  Turns a Strata Cloud Manager service account that has the IAM Administrator (or Superuser) role into a
  least-privilege account for the BPA Report Tool ("convert"), or creates a separate BPA-only account ("new").

.EXAMPLE
  .\Setup-BPA-Account.ps1
.EXAMPLE
  .\Setup-BPA-Account.ps1 -NoGui -EnvFile .\admin.env -Mode convert -Yes
#>
[CmdletBinding()]
param(
    [string]$ClientId,
    [string]$ClientSecret,
    [string]$TsgId,
    [string]$EnvFile,
    [ValidateSet('', 'convert', 'new')][string]$Mode = '',
    [string]$Email,
    [string]$Name = 'bpa-report-tool',
    [string]$OutFile,
    [switch]$Yes,
    [switch]$NoGui
)

$ErrorActionPreference = 'Stop'
$Title = 'BPA Report Tool - Account Setup'
$AuthUrl = 'https://auth.apps.paloaltonetworks.com/oauth2/access_token'
$Iam = 'https://api.sase.paloaltonetworks.com/iam/v1'
$Posture = 'https://api.strata.paloaltonetworks.com/posture/checks/v1'
$RoleName = 'bpa_report_runner'
$RolePerms = @('posture_management.checks.config_upload', 'posture_management.checks.read')
$AdminRoles = @('iam_admin', 'msp_iam_admin', 'superuser', 'msp_superuser')

[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
try { [System.Net.WebRequest]::DefaultWebProxy.Credentials = [System.Net.CredentialCache]::DefaultNetworkCredentials } catch { }
Add-Type -AssemblyName System.Net.Http
Add-Type -AssemblyName System.Web.Extensions
$Http = New-Object System.Net.Http.HttpClient((New-Object System.Net.Http.HttpClientHandler))
$Http.Timeout = [TimeSpan]::FromMinutes(2)

function Write-Step([string]$m, [string]$c = 'Gray') { Write-Host $m -ForegroundColor $c }
function New-Serializer { $s = New-Object System.Web.Script.Serialization.JavaScriptSerializer; $s.MaxJsonLength = [int]::MaxValue; $s.RecursionLimit = 1000; return $s }
function ConvertFrom-JsonText([string]$t) { return , (New-Serializer).DeserializeObject($t) }
function Get-V($d, [string]$k) { if ($null -ne $d -and $d -is [System.Collections.IDictionary] -and $d.ContainsKey($k)) { return , $d[$k] }; return $null }

# JSON writer that unwraps PowerShell PSObject wrappers (see BPA-Report.ps1)
function ConvertTo-JsonText($obj) { $sb = New-Object System.Text.StringBuilder; Write-JsonValue $sb $obj (New-Serializer); return $sb.ToString() }
function Write-JsonValue([System.Text.StringBuilder]$sb, $o, $ser) {
    if ($null -eq $o) { [void]$sb.Append('null'); return }
    $b = $o.PSObject.BaseObject
    if ($b -is [string]) { [void]$sb.Append($ser.Serialize([string]$b)); return }
    if ($b -is [bool]) { [void]$sb.Append($(if ($b) { 'true' } else { 'false' })); return }
    if ($b -is [int] -or $b -is [long] -or $b -is [double]) { [void]$sb.Append(([System.IConvertible]$b).ToString([System.Globalization.CultureInfo]::InvariantCulture)); return }
    if ($b -is [System.Collections.IDictionary]) {
        [void]$sb.Append('{'); $first = $true
        foreach ($k in @($b.Keys)) { if (-not $first) { [void]$sb.Append(',') }; $first = $false; [void]$sb.Append($ser.Serialize([string]$k)).Append(':'); Write-JsonValue $sb $b[$k] $ser }
        [void]$sb.Append('}'); return
    }
    if ($b -is [System.Collections.IEnumerable]) {
        [void]$sb.Append('['); $first = $true
        foreach ($i in $b) { if (-not $first) { [void]$sb.Append(',') }; $first = $false; Write-JsonValue $sb $i $ser }
        [void]$sb.Append(']'); return
    }
    [void]$sb.Append($ser.Serialize([string]$b))
}

function Get-TsgFromClientId([string]$id) { if ($id -match '@(\d+)\.iam\.panserviceaccount\.com$') { return $Matches[1] }; return '' }
function Hide-Secrets([string]$s) { return [regex]::Replace([string]$s, '"(access_token|refresh_token|id_token|client_secret)"\s*:\s*"[^"]*"', '"$1":"[redacted]"') }

function Invoke-Http([string]$Method, [string]$Url, [string]$Bearer, $Body, [hashtable]$Basic, [string]$Form) {
    $req = New-Object System.Net.Http.HttpRequestMessage((New-Object System.Net.Http.HttpMethod($Method)), $Url)
    if ($Bearer) { [void]$req.Headers.TryAddWithoutValidation('Authorization', "Bearer $Bearer") }
    if ($Basic) { $req.Headers.Authorization = New-Object System.Net.Http.Headers.AuthenticationHeaderValue('Basic', [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("$($Basic.User):$($Basic.Password)"))) }
    if ($Form) { $req.Content = New-Object System.Net.Http.StringContent($Form, [Text.Encoding]::ASCII, 'application/x-www-form-urlencoded') }
    elseif ($null -ne $Body) { $req.Content = New-Object System.Net.Http.StringContent((ConvertTo-JsonText $Body), [Text.Encoding]::UTF8, 'application/json') }
    try { $resp = $Http.SendAsync($req).GetAwaiter().GetResult() }
    catch { $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }; throw "Network error contacting $(([Uri]$Url).Host): $($e.Message)" }
    $r = @{ Code = [int]$resp.StatusCode; Text = $resp.Content.ReadAsStringAsync().GetAwaiter().GetResult() }
    $resp.Dispose(); $req.Dispose()
    return $r
}
function Get-Json($r) { try { return , (ConvertFrom-JsonText $r.Text) } catch { return $null } }
function Get-ErrText($r) {
    $j = Get-Json $r; $d = $r.Text
    if ($j -is [System.Collections.IDictionary]) {
        $err = Get-V $j 'error'
        if ($err -is [System.Collections.IDictionary]) { $d = "$(Get-V $err 'code') $(Get-V $err 'message')" }
        elseif (Get-V $j 'message') { $d = [string](Get-V $j 'message') }
        elseif (Get-V $j 'error_description') { $d = [string](Get-V $j 'error_description') }
    }
    $d = Hide-Secrets $d
    if ($d.Length -gt 300) { $d = $d.Substring(0, 300) }
    return $d.Trim()
}

function Get-Token($c) {
    $form = 'grant_type=client_credentials&scope=' + [Uri]::EscapeDataString("tsg_id:$($c.TsgId)")
    $r = Invoke-Http -Method POST -Url $AuthUrl -Basic @{ User = $c.ClientId; Password = $c.ClientSecret } -Form $form
    $tok = $null; if ($r.Code -eq 200) { $tok = [string](Get-V (Get-Json $r) 'access_token') }
    if (-not $tok) {
        if ($r.Code -eq 200) { throw 'Sign-in returned an unexpected response (no access token).' }
        throw "Sign-in failed (HTTP $($r.Code)): $(Get-ErrText $r)`r`n`r`nCheck the Client ID and Client Secret (and that the account belongs to TSG $($c.TsgId))."
    }
    return $tok
}
function Get-RoleClaims([string]$tok) {
    try {
        $p = $tok.Split('.')[1].Replace('-', '+').Replace('_', '/'); while ($p.Length % 4) { $p += '=' }
        $claims = ConvertFrom-JsonText ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($p)))
        $acc = Get-V $claims 'access'; $roles = @()
        if ($acc -is [System.Collections.IDictionary]) { foreach ($k in @($acc.Keys)) { $roles += @($acc[$k] | ForEach-Object { [string]$_ }) } }
        return $roles
    } catch { return @() }
}

function Get-MyPolicies([string]$tok, [string]$principal) {
    $r = Invoke-Http -Method GET -Url "$Iam/access_policies" -Bearer $tok
    if ($r.Code -eq 403) { throw "This service account is not allowed to manage roles (HTTP 403).`r`n`r`nIn Strata Cloud Manager, give it the IAM Administrator role (or Superuser), wait about 2 minutes, then run setup again." }
    if ($r.Code -ne 200) { throw "Could not list role assignments (HTTP $($r.Code)): $(Get-ErrText $r)" }
    $items = Get-V (Get-Json $r) 'items'
    $out = @()
    foreach ($p in @($items)) {
        if ($p -is [System.Collections.IDictionary] -and ([string](Get-V $p 'principal')) -ieq $principal) {
            $out += , @{ Id = [string](Get-V $p 'id'); Role = [string](Get-V $p 'role'); Resource = [string](Get-V $p 'resource') }
        }
    }
    return , $out
}
function Get-RoleLabels([string]$tok) {
    $map = @{}
    $r = Invoke-Http -Method GET -Url "$Iam/roles" -Bearer $tok
    $items = $null; if ($r.Code -eq 200) { $items = Get-V (Get-Json $r) 'items' }
    if ($items) { foreach ($x in @($items)) { $n = [string](Get-V $x 'name'); $l = [string](Get-V $x 'label'); if ($n) { $map[$n] = $(if ($l) { $l } else { $n }) } } }
    return $map
}
function Get-Label($labels, [string]$role) { if ($labels.ContainsKey($role)) { return $labels[$role] }; return $role }

function Set-BpaRole([string]$tok) {
    $desc = 'BPA Report Tool: upload configurations and read posture check results only'
    $r = Invoke-Http -Method GET -Url "$Iam/custom_roles/$RoleName" -Bearer $tok
    if ($r.Code -eq 200) {
        $permsRaw = Get-V (Get-Json $r) 'permissions'
        $have = @($permsRaw | ForEach-Object { [string]$_ })
        $missing = @($RolePerms | Where-Object { $have -notcontains $_ })
        if ($missing.Count -eq 0) { Write-Step "  Role '$RoleName' already exists with the right permissions."; return }
        $u = Invoke-Http -Method PUT -Url "$Iam/custom_roles/$RoleName" -Bearer $tok -Body @{ name = $RoleName; description = $desc; permissions = [object[]]($have + $missing) }
        if ($u.Code -ne 200) { throw "Could not update role '$RoleName' (HTTP $($u.Code)): $(Get-ErrText $u)" }
        Write-Step "  Role '$RoleName' updated with the required permissions."; return
    }
    $c = Invoke-Http -Method POST -Url "$Iam/custom_roles" -Bearer $tok -Body @{ name = $RoleName; description = $desc; permissions = [object[]]$RolePerms }
    if ($c.Code -ne 200 -and $c.Code -ne 201) {
        $hint = if ($c.Code -eq 409) { "`r`n`r`nA role with this name already exists elsewhere in your tenant hierarchy (a parent or child tenant). Run setup against that tenant, or delete the other role." } else { '' }
        throw "Could not create role '$RoleName' (HTTP $($c.Code)): $(Get-ErrText $c)$hint"
    }
    Write-Step "  Created role '$RoleName'."
}
function Set-BpaAssignment([string]$tok, [string]$tsg, [string]$principal) {
    $roleId = "$RoleName`:$tsg"; $resource = "prn:$tsg`::::"
    $mine = Get-MyPolicies $tok $principal
    if (@($mine | Where-Object { $_.Role -eq $roleId -and $_.Resource -eq $resource }).Count -gt 0) { Write-Step "  Role already assigned to $principal."; return }
    $r = Invoke-Http -Method POST -Url "$Iam/access_policies" -Bearer $tok -Body @{ principal = $principal; role = $roleId; resource = $resource }
    if ($r.Code -ne 200 -and $r.Code -ne 201) { throw "Could not assign role to $principal (HTTP $($r.Code)): $(Get-ErrText $r)" }
    Write-Step "  Assigned role '$RoleName' to $principal."
}
function Wait-BpaRole($creds) {
    Write-Step '  Waiting for the role to take effect (usually 1-2 minutes)...'
    $start = Get-Date
    while (((Get-Date) - $start).TotalSeconds -lt 300) {
        $tok = Get-Token $creds
        if (@(Get-RoleClaims $tok | Where-Object { $_ -like "$RoleName*" }).Count -gt 0) {
            # Test the permission that matters (starting an assessment). This reserves an empty upload slot that is never used.
            $r = Invoke-Http -Method POST -Url "$Posture/reports/config-file-upload" -Bearer $tok -Body @{ delete_after_processing = $true }
            if ($r.Code -eq 201 -or $r.Code -eq 200 -or $r.Code -eq 429) { Write-Step '  Verified: the account can use the BPA posture checks API.' 'Green'; return $true }
        }
        Start-Sleep -Seconds 15
    }
    return $false
}
function Save-ReportToolSettings([string]$tsg, [string]$clientId) {
    try {
        $dir = Join-Path $env:APPDATA 'BPA-Report'; $file = Join-Path $dir 'settings.json'
        $s = @{}
        if (Test-Path -LiteralPath $file) { $old = Get-Content -LiteralPath $file -Raw | ConvertFrom-Json; foreach ($p in $old.PSObject.Properties) { $s[$p.Name] = $p.Value } }
        $s['tsgId'] = $tsg; $s['clientId'] = $clientId
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        ($s | ConvertTo-Json) | Set-Content -LiteralPath $file -Encoding UTF8
    } catch { }
}

# ------------------------------------------------------------------ GUI pieces
function Show-SetupForm {
    Add-Type -AssemblyName System.Windows.Forms; Add-Type -AssemblyName System.Drawing
    [System.Windows.Forms.Application]::EnableVisualStyles()
    $f = New-Object System.Windows.Forms.Form
    $f.Text = $Title; $f.StartPosition = 'CenterScreen'; $f.FormBorderStyle = 'FixedDialog'; $f.MaximizeBox = $false; $f.MinimizeBox = $false
    $f.AutoScaleMode = 'Font'; $f.Font = New-Object System.Drawing.Font('Segoe UI', 9); $f.ClientSize = New-Object System.Drawing.Size(600, 470)

    $intro = New-Object System.Windows.Forms.Label
    $intro.Text = "Sets up the Strata Cloud Manager service account used by the BPA Report Tool.`r`n`r`nFirst create a service account in Strata Cloud Manager and give it the IAM Administrator role (see SETUP-GUIDE.txt), then enter its credentials below."
    $intro.SetBounds(14, 12, 572, 70); $f.Controls.Add($intro)

    $l1 = New-Object System.Windows.Forms.Label; $l1.Text = 'Client ID:'; $l1.SetBounds(14, 95, 120, 20); $f.Controls.Add($l1)
    $tCid = New-Object System.Windows.Forms.TextBox; $tCid.SetBounds(140, 92, 446, 24); $f.Controls.Add($tCid)
    $l2 = New-Object System.Windows.Forms.Label; $l2.Text = 'TSG ID (auto):'; $l2.SetBounds(14, 127, 120, 20); $f.Controls.Add($l2)
    $tTsg = New-Object System.Windows.Forms.TextBox; $tTsg.SetBounds(140, 124, 200, 24); $f.Controls.Add($tTsg)
    $l3 = New-Object System.Windows.Forms.Label; $l3.Text = 'Client Secret:'; $l3.SetBounds(14, 159, 120, 20); $f.Controls.Add($l3)
    $tSec = New-Object System.Windows.Forms.TextBox; $tSec.SetBounds(140, 156, 446, 24); $tSec.UseSystemPasswordChar = $true; $f.Controls.Add($tSec)
    $tCid.Add_TextChanged({ $m = [regex]::Match($tCid.Text.Trim(), '@(\d+)\.iam\.panserviceaccount\.com$', 'IgnoreCase'); if ($m.Success) { $tTsg.Text = $m.Groups[1].Value } })

    $g = New-Object System.Windows.Forms.GroupBox; $g.Text = 'What should setup do?'; $g.SetBounds(14, 196, 572, 190); $f.Controls.Add($g)
    $rConv = New-Object System.Windows.Forms.RadioButton; $rConv.Checked = $true; $rConv.SetBounds(14, 24, 540, 22)
    $rConv.Text = 'Convert this account into a BPA-only account (recommended)'; $g.Controls.Add($rConv)
    $d1 = New-Object System.Windows.Forms.Label; $d1.ForeColor = [System.Drawing.Color]::DimGray; $d1.SetBounds(32, 46, 524, 34)
    $d1.Text = 'Adds the BPA-only role, then removes the IAM Administrator role. Keep using the same Client ID and Secret in the BPA Report Tool.'; $g.Controls.Add($d1)
    $rNew = New-Object System.Windows.Forms.RadioButton; $rNew.SetBounds(14, 86, 540, 22)
    $rNew.Text = 'Create a separate BPA-only account (leave this account unchanged)'; $g.Controls.Add($rNew)
    $d2 = New-Object System.Windows.Forms.Label; $d2.ForeColor = [System.Drawing.Color]::DimGray; $d2.SetBounds(32, 108, 524, 34)
    $d2.Text = 'Creates a new service account with new credentials. Use this if the account above is an existing admin account you want to keep.'; $g.Controls.Add($d2)
    $l4 = New-Object System.Windows.Forms.Label; $l4.Text = 'Contact email:'; $l4.SetBounds(32, 151, 100, 20); $g.Controls.Add($l4)
    $tMail = New-Object System.Windows.Forms.TextBox; $tMail.SetBounds(136, 148, 300, 24); $tMail.Enabled = $false; $g.Controls.Add($tMail)
    $rNew.Add_CheckedChanged({ $tMail.Enabled = $rNew.Checked })

    $bRun = New-Object System.Windows.Forms.Button; $bRun.Text = 'Run Setup'; $bRun.SetBounds(390, 426, 100, 32); $f.Controls.Add($bRun)
    $bCan = New-Object System.Windows.Forms.Button; $bCan.Text = 'Cancel'; $bCan.SetBounds(496, 426, 90, 32); $bCan.DialogResult = 'Cancel'; $f.Controls.Add($bCan)
    $f.AcceptButton = $bRun; $f.CancelButton = $bCan
    $bRun.Add_Click({
        $miss = @()
        if (-not $tCid.Text.Trim()) { $miss += 'Client ID' }
        if (-not $tTsg.Text.Trim()) { $miss += 'TSG ID' }
        if (-not $tSec.Text) { $miss += 'Client Secret' }
        if ($rNew.Checked -and -not $tMail.Text.Trim()) { $miss += 'contact email' }
        if ($miss.Count) { [void][System.Windows.Forms.MessageBox]::Show($f, "Please provide: $($miss -join ', ').", $Title, 'OK', 'Warning'); return }
        $f.DialogResult = 'OK'; $f.Close()
    })
    $f.Topmost = $true; $f.Add_Shown({ $f.Topmost = $false; $f.Activate() })
    if ($f.ShowDialog() -ne 'OK') { return $null }
    return @{ ClientId = $tCid.Text.Trim(); TsgId = $tTsg.Text.Trim(); ClientSecret = $tSec.Text; Mode = $(if ($rNew.Checked) { 'new' } else { 'convert' }); Email = $tMail.Text.Trim() }
}

function Show-Credentials([string]$text, [string]$savePath) {
    $f = New-Object System.Windows.Forms.Form
    $f.Text = "$Title - new credentials"; $f.StartPosition = 'CenterScreen'; $f.FormBorderStyle = 'FixedDialog'; $f.MaximizeBox = $false; $f.MinimizeBox = $false
    $f.Font = New-Object System.Drawing.Font('Segoe UI', 9); $f.ClientSize = New-Object System.Drawing.Size(640, 300)
    $l = New-Object System.Windows.Forms.Label; $l.Text = 'The Client Secret is shown only once. Copy it into a password manager, or save it to a file.'; $l.SetBounds(14, 12, 612, 20); $f.Controls.Add($l)
    $t = New-Object System.Windows.Forms.TextBox; $t.Multiline = $true; $t.ReadOnly = $true; $t.ScrollBars = 'Vertical'; $t.Font = New-Object System.Drawing.Font('Consolas', 9)
    $t.SetBounds(14, 38, 612, 200); $t.Text = $text; $f.Controls.Add($t)
    $bSave = New-Object System.Windows.Forms.Button; $bSave.Text = 'Save to Desktop'; $bSave.SetBounds(400, 252, 130, 32); $f.Controls.Add($bSave)
    $bClose = New-Object System.Windows.Forms.Button; $bClose.Text = 'Close'; $bClose.SetBounds(536, 252, 90, 32); $bClose.DialogResult = 'OK'; $f.Controls.Add($bClose)
    $bSave.Add_Click({ [IO.File]::WriteAllText($savePath, $text); [void][System.Windows.Forms.MessageBox]::Show($f, "Saved to:`r`n$savePath`r`n`r`nStore the secret somewhere safe, then delete the file.", $Title, 'OK', 'Information') })
    [void]$f.ShowDialog()
}

function Confirm-Step([string]$msg) {
    if ($NoGui) { return $true }
    return ([System.Windows.Forms.MessageBox]::Show($msg, $Title, 'YesNo', 'Question') -eq 'Yes')
}

# ------------------------------------------------------------------ main
function Main {
    Write-Host $Title -ForegroundColor Cyan
    if ($NoGui) {
        $envv = @{}
        if ($EnvFile) { foreach ($l in (Get-Content -LiteralPath $EnvFile)) { if ($l -match '^\s*([A-Z_]+)\s*=\s*(.*?)\s*$') { $envv[$Matches[1]] = $Matches[2].Trim('"', "'") } } }
        $cid = $(if ($ClientId) { $ClientId } else { $envv['BPA_CLIENT_ID'] })
        $creds = @{ ClientId = $cid; ClientSecret = $(if ($ClientSecret) { $ClientSecret } else { $envv['BPA_CLIENT_SECRET'] }); TsgId = $(if ($TsgId) { $TsgId } elseif ($envv['BPA_TSG_ID']) { $envv['BPA_TSG_ID'] } else { Get-TsgFromClientId $cid }) }
        if (-not $creds.ClientId -or -not $creds.ClientSecret -or -not $creds.TsgId) { throw 'Missing credentials: use -ClientId/-ClientSecret or -EnvFile.' }
        if (-not $Mode) { throw "-Mode must be 'convert' or 'new'." }
        $mode = $Mode; $mail = $Email
        if ($mode -eq 'new' -and -not $mail) { throw '-Email is required with -Mode new.' }
    } else {
        $in = Show-SetupForm
        if (-not $in) { Write-Step 'Cancelled.'; return 0 }
        $creds = @{ ClientId = $in.ClientId; ClientSecret = $in.ClientSecret; TsgId = $in.TsgId }; $mode = $in.Mode; $mail = $in.Email
    }

    Write-Step "Signing in as $($creds.ClientId) (TSG $($creds.TsgId))..."
    $tok = Get-Token $creds
    $labels = Get-RoleLabels $tok
    $mine = Get-MyPolicies $tok $creds.ClientId
    Write-Step ("  Current roles: " + $(if ($mine.Count) { ($mine | ForEach-Object { Get-Label $labels $_.Role }) -join ', ' } else { '(none)' }))

    Write-Step 'Creating the BPA role...'
    Set-BpaRole $tok
    $bpaRoleId = "$RoleName`:$($creds.TsgId)"

    if ($mode -eq 'convert') {
        Write-Step "Assigning the BPA role to $($creds.ClientId)..."
        Set-BpaAssignment $tok $creds.TsgId $creds.ClientId
        if (-not (Wait-BpaRole $creds)) { throw 'The role was assigned but has not taken effect after 5 minutes. Wait a few minutes and run setup again; nothing has been removed.' }
        $allPolicies = Get-MyPolicies $tok $creds.ClientId
        $others = @($allPolicies | Where-Object { $_.Role -ne $bpaRoleId })
        if ($others.Count) {
            $names = ($others | ForEach-Object { Get-Label $labels $_.Role }) -join "`r`n"
            if ($Yes -or (Confirm-Step "BPA access is working.`r`n`r`nRemove the account's other roles so it can ONLY run BPA reports?`r`n`r`n$names`r`n`r`n(Recommended. You can re-add roles later in Strata Cloud Manager.)")) {
                # Remove admin roles last so this token keeps the right to make the other changes
                $ordered = @($others | Sort-Object -Property @{ Expression = { if ($AdminRoles -contains $_.Role) { 1 } else { 0 } } })
                foreach ($p in $ordered) {
                    $r = Invoke-Http -Method DELETE -Url "$Iam/access_policies/$($p.Id)" -Bearer $tok
                    if ($r.Code -ne 200 -and $r.Code -ne 204) { Write-Step "  WARNING: could not remove $(Get-Label $labels $p.Role) (HTTP $($r.Code)): $(Get-ErrText $r)" 'Yellow' }
                    else { Write-Step "  Removed role: $(Get-Label $labels $p.Role)" }
                }
            } else { Write-Step "  Kept the account's other roles." }
        }
        Save-ReportToolSettings $creds.TsgId $creds.ClientId
        $msg = "Setup complete.`r`n`r`nUse this account in the BPA Report Tool:`r`n`r`nClient ID: $($creds.ClientId)`r`nTSG ID: $($creds.TsgId)`r`nClient Secret: the same secret you entered here.`r`n`r`nRole changes can take a couple of minutes to finish applying."
        Write-Step $msg 'Green'
        if (-not $NoGui) { [void][System.Windows.Forms.MessageBox]::Show($msg, $Title, 'OK', 'Information') }
    } else {
        Write-Step "Creating service account '$Name'..."
        $r = Invoke-Http -Method POST -Url "$Iam/service_accounts" -Bearer $tok -Body @{ name = $Name; contact_email = $mail }
        $j = Get-Json $r
        $newId = [string](Get-V $j 'client_id'); $newSecret = [string](Get-V $j 'client_secret')
        if (($r.Code -ne 200 -and $r.Code -ne 201) -or -not $newSecret) {
            $hint = if ($r.Code -eq 409 -or $r.Text -match 'exist') { "`r`n`r`nA service account with this name already exists. Delete it in Strata Cloud Manager, or use -Name to pick another." } else { '' }
            throw "Could not create the service account (HTTP $($r.Code)): $(Get-ErrText $r)$hint"
        }
        Write-Step "  Created $newId"
        Set-BpaAssignment $tok $creds.TsgId $newId
        $ok = Wait-BpaRole @{ ClientId = $newId; ClientSecret = $newSecret; TsgId = $creds.TsgId }
        Save-ReportToolSettings $creds.TsgId $newId
        $text = "BPA Report Tool service account (created $((Get-Date).ToString('yyyy-MM-dd')))`r`n`r`nBPA_TSG_ID=$($creds.TsgId)`r`nBPA_CLIENT_ID=$newId`r`nBPA_CLIENT_SECRET=$newSecret`r`n`r`nStore the secret in a password manager, then delete this file. The secret cannot be retrieved again.`r`n"
        $path = $(if ($OutFile) { $OutFile } else { Join-Path ([Environment]::GetFolderPath('Desktop')) 'BPA-Service-Account.txt' })
        if ($NoGui) { [IO.File]::WriteAllText($path, $text); Write-Step "  Credentials saved to $path" 'Green' }
        else {
            Show-Credentials $text $path
            [void][System.Windows.Forms.MessageBox]::Show("New BPA-only account created$(if ($ok) { ' and verified' } else { ' (still propagating)' }).`r`n`r`nThe admin account you used for setup is unchanged; you can remove its IAM Administrator role or delete it in Strata Cloud Manager.", $Title, 'OK', 'Information')
        }
    }
    return 0
}

try { $code = Main; exit ([int](@($code)[-1])) }
catch {
    $msg = if ($_.Exception -and $_.Exception.Message) { $_.Exception.Message } else { "$_" }
    Write-Host "ERROR: $msg" -ForegroundColor Red
    if (-not $NoGui) { try { Add-Type -AssemblyName System.Windows.Forms; [void][System.Windows.Forms.MessageBox]::Show($msg, $Title, 'OK', 'Error') } catch { } }
    exit 2
}
