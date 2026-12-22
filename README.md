# SCM Best Practice Assessment Report Tool

Generate an on-demand **Best Practice Assessment (BPA)** report for a PAN-OS next-generation firewall or Panorama configuration export, using the [Strata Cloud Manager posture checks API](https://pan.dev/scm/api/config/posture-management/checks/posture-check-apis-introduction/).

- **No installs.** Windows uses built-in Windows PowerShell 5.1 and Microsoft Edge. macOS uses built-in JavaScript for Automation and Chrome or Edge for the PDF.
- **Point and click.** A simple form (Windows) or dialogs (macOS) ask for credentials and the `.xml` configuration files.
- **Four outputs per configuration:**
  - **PDF:** executive summary, scores by device group and template stack, and findings
  - **HTML:** the same report plus an interactive *Check explorer* to filter, sort, drill into objects and export the current view to CSV
  - **CSV:** one row per check result
  - **JSON:** the raw API result
- **Panorama-aware.** Results roll up to each **device group** (including Shared and the inheritance chain) and **template stack**, plus the inherited posture of every managed firewall.

> This is a community tool. It is not an official Palo Alto Networks product and is not supported by Palo Alto Networks.

## Download

Get the latest package for your platform from [`dist/`](dist/):

| Platform | Package | Start with |
|---|---|---|
| Windows 10/11, Server 2016+ | `BPA-Report-Windows-<version>.zip` | `Run-BPA-Report.cmd` |
| macOS | `BPA-Report-macOS-<version>.zip` | `Run-BPA-Report.command` |

On Windows, right-click the zip, choose **Properties**, tick **Unblock**, then extract. On macOS, if a `.command` file is blocked, right-click it and choose **Open**.

## Quick start

1. **One-time setup:** follow [`src/SETUP-GUIDE.txt`](src/SETUP-GUIDE.txt).
   - Create a service account in the Strata Cloud Manager web console with the IAM Administrator role.
   - Run `Setup-BPA-Account` and enter that account's Client ID and Secret.
   - The script converts the account to a least-privilege, BPA-only role. No API commands or tokens are needed.
2. **Export your configuration:**
   - Panorama: *Panorama > Setup > Operations > Export named Panorama configuration snapshot*
   - Firewall: *Device > Setup > Operations > Export named configuration snapshot*
3. **Run the tool.** Enter the Client ID and Secret (the TSG ID is detected from the Client ID), add one or more `.xml` files, and click **Run Assessment**.

Full usage, automation flags and troubleshooting are in [`src/README.txt`](src/README.txt).

## How it works

```
config.xml --gzip--> PUT signed URL <-- POST /posture/checks/v1/reports/config-file-upload
                                         GET  /posture/checks/v1/reports/{task_id}/bpa-result   (poll)
                                         GET  result JSON  -->  CSV + HTML (+ PDF via headless Edge/Chrome)
```

- Authentication uses the standard SASE OAuth2 `client_credentials` flow, scoped to `tsg_id:<TSG>`.
- These APIs don't allow calls from a web page (no CORS), so a small native script makes the API calls, and an HTML template renders the report.
- The configuration is uploaded with `delete_after_processing: true`. The Client Secret is never written to disk.

**Least privilege:** the tool needs only a custom role (`bpa_report_runner`) with two permissions:
- `posture_management.checks.config_upload`
- `posture_management.checks.read`

These permissions aren't part of any permission set, so the setup script creates the role through the IAM API.

### Behaviour that differs from the API docs
- `result.report_url` is returned empty. The result JSON is at `result.custom_check_url`.
- An extra status, `UPLOAD_COMPLETE`, appears between `QUEUED` and `COMPLETED`.
- The result's `check_excluded` flag is reported as **Not Applicable**, separate from Pass/Fail, and isn't scored.

## Repository layout

```
src/
  report-template.html        Shared report (summary, rollups, check explorer, print layout)
  README.txt                  End-user documentation (shipped in the zips)
  SETUP-GUIDE.txt             Click-by-click service account setup (shipped in the zips)
  windows/                    BPA-Report.ps1, Setup-BPA-Account.ps1 + .cmd launchers
  macos/                      BPA-Report.js, Setup-BPA-Account.js (JXA) + .command launchers
build.sh                      Packages dist/*.zip (checks sources are plain ASCII, sets CRLF for Windows)
dist/                         Release zips
```

## Building

```bash
./build.sh
```

`build.sh` requires macOS or Linux with `zip`. It fails if any source contains non-ASCII characters, because Windows PowerShell 5.1 reads BOM-less scripts as ANSI.

## Security notes

- Never commit configuration exports, assessment output or credentials. The `.gitignore` excludes `*.xml`, `*_BPA_*` outputs, `.secrets*` and `*.env`.
- Error messages redact access tokens and secrets.
- Remove the setup account's IAM Administrator role after setup (the script offers to do this), or use the "create a separate account" option.

## License

[MIT](LICENSE)
