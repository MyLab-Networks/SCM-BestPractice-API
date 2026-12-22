BPA REPORT TOOL  (version 1.0.0)
================================

Generates an on-demand Best Practice Assessment (BPA) for a PAN-OS firewall or
Panorama configuration export, using the Strata Cloud Manager (SCM) posture
checks API. Produces four files per configuration:

  <device>_BPA_<date>.json   Raw assessment result returned by the API
  <device>_BPA_<date>.csv    One row per check result (opens in Excel)
  <device>_BPA_<date>.pdf    Executive summary, scores and findings
  <device>_BPA_<date>.html   Interactive report: the PDF content plus a Check
                             explorer to filter, sort, drill into objects and
                             export the current view to CSV (works offline)

Nothing needs to be installed. Windows uses the built-in Windows PowerShell and
Microsoft Edge; macOS uses built-in scripting and Google Chrome or Microsoft Edge
for the PDF (if neither is installed, the HTML report opens in Safari, where you
can use File > Export as PDF).


WHAT HAPPENS TO THE CONFIGURATION FILE
--------------------------------------
Each file is compressed and uploaded over HTTPS to your own Strata Cloud Manager
tenant for analysis. The tool asks the service to delete the uploaded file as
soon as processing completes. The Client Secret is never saved to disk.


PREREQUISITES (one-time setup)
------------------------------
A Strata Cloud Manager tenant (Essentials/Free or Pro) and a service account
that is allowed to run BPA assessments.

  >> Follow SETUP-GUIDE.txt. It walks through creating the service account in
     the Strata Cloud Manager web console, then running Setup-BPA-Account to
     give it a least-privilege, BPA-only role. No commands or API tokens
     needed.

For reference, the BPA-only role is a custom role named "bpa_report_runner"
with exactly two permissions:
    posture_management.checks.config_upload
    posture_management.checks.read
The built-in "Network Administrator" role also works, but grants far more
access. Role changes take about 2 minutes to take effect.


EXPORTING THE CONFIGURATION
---------------------------
Panorama:  Panorama > Setup > Operations > "Export named Panorama
           configuration snapshot" > running-config.xml
Firewall:  Device > Setup > Operations > "Export named configuration
           snapshot" > running-config.xml

For Panorama-managed firewalls, assess the PANORAMA export. A managed
firewall's own export contains only its local settings and pushed template
values - not the policies and objects pushed from device groups. The Panorama
report rolls results up to each device group and template stack and shows the
inherited posture of every managed firewall. You can assess the firewall's own
export as well to cover its local settings.


RUNNING ON WINDOWS
------------------
1. Before extracting the zip: right-click it > Properties > tick "Unblock" > OK.
2. Extract the folder and double-click  Run-BPA-Report.cmd
3. Fill in the Client ID (the TSG ID fills in automatically), Client Secret
   and (optionally) the customer name, add one or more .xml files, choose an output folder, and click
   Run Assessment. Progress is shown in the console window.

Requires Windows 10/11 or Windows Server 2016+ (Windows PowerShell 5.1).
Microsoft Edge (included with Windows) is used to create the PDF.


RUNNING ON macOS
----------------
1. Extract the zip and double-click  Run-BPA-Report.command
   If macOS says it cannot be opened, right-click it > Open > Open
   (or run:  xattr -dr com.apple.quarantine <folder>  in Terminal).
2. Answer the prompts and select one or more .xml files.
3. When finished, click "Open Reports Folder".


AUTOMATION / COMMAND LINE
-------------------------
Credentials can come from parameters, a file containing
    BPA_TSG_ID=...
    BPA_CLIENT_ID=...
    BPA_CLIENT_SECRET=...
or environment variables of the same names.

  Windows:
    powershell -ExecutionPolicy Bypass -File BPA-Report.ps1 -NoGui -EnvFile creds.env `
        -ConfigFile panorama.xml,fw1.xml -OutputDir C:\Reports -Customer "Contoso"

  macOS:
    osascript -l JavaScript BPA-Report.js --no-gui --env creds.env \
        --config panorama.xml --config fw1.xml --out ~/Reports --customer "Contoso"

Exit code: 0 = all files succeeded, 1 = some failed, 2 = all failed.


READING THE RESULTS
-------------------
Result        Pass or Fail: whether the object meets the best practice.
Pass rate     passed / (passed + failed), counting applicable checks only.
Not           Yes when the assessment service flagged the check as excluded
Applicable    for that object (its "check_excluded" flag). The Result still
              shows whether it would pass or fail. Typical causes: the check
              only applies to Allow rules but the rule is Deny; the built-in
              intrazone/interzone default rules; or the check is not part of
              the currently active check set (for example checks for optional
              Advanced subscriptions). Not scored. Filter on this column in
              the CSV, or use the Not applicable filter in the HTML report.
Predefined    Read-only default profiles supplied by Palo Alto Networks;
              shown for reference, not scored.
Scope         Panorama: the Device Group, Template Stack, Shared, or Panorama's
              own settings where the object is defined.
              Firewall: vsys, Shared, or device settings.


TROUBLESHOOTING
---------------
Sign-in failed (HTTP 400/401)  Check the TSG ID, Client ID and Client Secret.
HTTP 403 / Access denied       The service account lacks the permissions above,
                               or the role was assigned under 2 minutes ago.
HTTP 429                       Five assessments are already running in the
                               tenant; wait a few minutes.
Network error                  Allow HTTPS to auth.apps.paloaltonetworks.com,
                               api.strata.paloaltonetworks.com and
                               storage.googleapis.com (proxy / SSL inspection).
No PDF                         Edge/Chrome not found; open the .html report and
                               print it to PDF.
Windows: script will not run   Some locked-down systems (AppLocker / Constrained
                               Language Mode) block PowerShell scripts; run it
                               from an unrestricted workstation.
