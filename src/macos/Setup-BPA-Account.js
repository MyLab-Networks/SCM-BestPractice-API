// BPA Report Tool - service account setup (macOS, JavaScript for Automation; no dependencies)
//
// Turns a Strata Cloud Manager service account that has the IAM Administrator (or Superuser) role into a
// least-privilege account for the BPA Report Tool, or creates a separate BPA-only account.
//
// Interactive:      osascript -l JavaScript Setup-BPA-Account.js
// Non-interactive:  osascript -l JavaScript Setup-BPA-Account.js --no-gui --env admin.env --mode convert|new [--email x@y] [--name n] [--out file.env] [--yes]

ObjC.import("Foundation");
ObjC.import("stdlib");

var TOOL_VERSION = "1.0.0";
var TITLE = "BPA Report Tool - Account Setup";
var AUTH_URL = "https://auth.apps.paloaltonetworks.com/oauth2/access_token";
var IAM = "https://api.sase.paloaltonetworks.com/iam/v1";
var POSTURE = "https://api.strata.paloaltonetworks.com/posture/checks/v1";
var ROLE_NAME = "bpa_report_runner";
var ROLE_PERMS = ["posture_management.checks.config_upload", "posture_management.checks.read"];
var ADMIN_ROLES = ["iam_admin", "msp_iam_admin", "superuser", "msp_superuser"];

var GUI = true;   // set to false by --no-gui; suppresses dialogs (including error alerts)
var app = Application.currentApplication();
app.includeStandardAdditions = true;

// ---------------------------------------------------------------- helpers
function log(m) { console.log(m); }
function q(s) { return "'" + String(s).replace(/'/g, "'\\''") + "'"; }
function sh(cmd) { return app.doShellScript(cmd, { alteringLineEndings: false }); }
function getenv(n) { var v = $.NSProcessInfo.processInfo.environment.objectForKey(n); return (v && !v.isNil()) ? ObjC.unwrap(v) : ""; }
function fileExists(p) { return $.NSFileManager.defaultManager.fileExistsAtPath(p); }
function readText(p) { var s = $.NSString.stringWithContentsOfFileEncodingError(p, $.NSUTF8StringEncoding, null); if (!s || s.isNil()) throw new Error("Could not read file: " + p); return s.js; }
function writeText(p, t) { if (!$(t).writeToFileAtomicallyEncodingError(p, true, $.NSUTF8StringEncoding, null)) throw new Error("Could not write file: " + p); }
function tsgFromClientId(id) { var m = String(id).match(/@(\d+)\.iam\.panserviceaccount\.com$/i); return m ? m[1] : ""; }
function redact(s) { return String(s || "").replace(/"(access_token|refresh_token|id_token|client_secret)"\s*:\s*"[^"]*"/g, '"$1":"[redacted]"'); }

var TMP = null;
function cfgVal(v) { return '"' + String(v).replace(/\\/g, "\\\\").replace(/"/g, '\\"') + '"'; }
function curl(o) {
  var cfg = TMP + "/curl.cfg", body = TMP + "/curl.body";
  var lines = ["silent", "show-error", "url = " + cfgVal(o.url), "request = " + cfgVal(o.method || "GET"), "max-time = 120",
               "output = " + cfgVal(body), "write-out = \"%{http_code}\""];
  (o.headers || []).forEach(function (h) { lines.push("header = " + cfgVal(h)); });
  if (o.user) lines.push("user = " + cfgVal(o.user));
  (o.form || []).forEach(function (f) { lines.push("data-urlencode = " + cfgVal(f)); });
  if (o.json != null) { lines.push("header = \"Content-Type: application/json\""); lines.push("data = " + cfgVal(JSON.stringify(o.json))); }
  writeText(cfg, lines.join("\n") + "\n"); sh("chmod 600 " + q(cfg));
  var code;
  try { code = parseInt(sh("rm -f " + q(body) + "; /usr/bin/curl -K " + q(cfg)).trim(), 10); }
  catch (e) { throw new Error("Network error contacting " + o.url.split("?")[0] + ": " + e.message); }
  finally { sh("rm -f " + q(cfg)); }
  var text = fileExists(body) ? readText(body) : "";
  return { code: code, text: text, json: function () { try { return JSON.parse(text); } catch (e) { return null; } } };
}
function errText(r) {
  var j = r.json(), d = "";
  if (j) d = (j.error && (j.error.message || j.error.code)) ? ((j.error.code || "") + " " + (j.error.message || "")) : (j.message || j.error_description || (j._errors ? JSON.stringify(j._errors) : r.text));
  else d = r.text;
  return redact(String(d)).slice(0, 300).trim();
}

function token(c) {
  var r = curl({ url: AUTH_URL, method: "POST", user: c.clientId + ":" + c.clientSecret, headers: ["Content-Type: application/x-www-form-urlencoded"],
                 form: ["grant_type=client_credentials", "scope=tsg_id:" + c.tsgId] });
  var j = r.json();
  if (r.code !== 200 || !j || !j.access_token) {
    if (r.code === 200) throw new Error("Sign-in returned an unexpected response (no access token).");
    throw new Error("Sign-in failed (HTTP " + r.code + "): " + errText(r) + "\n\nCheck the Client ID and Client Secret (and that the account belongs to TSG " + c.tsgId + ").");
  }
  return j.access_token;
}
function roleClaims(tok) {
  try {
    var p = tok.split(".")[1].replace(/-/g, "+").replace(/_/g, "/"); while (p.length % 4) p += "=";
    var decoded = ObjC.unwrap($.NSString.alloc.initWithDataEncoding($.NSData.alloc.initWithBase64EncodedStringOptions(p, 0), $.NSUTF8StringEncoding));
    var acc = JSON.parse(decoded).access || {}, roles = [];
    Object.keys(acc).forEach(function (k) { roles = roles.concat(acc[k]); });
    return roles;
  } catch (e) { return []; }
}
function api(tok, method, url, json) { return curl({ url: url, method: method, headers: ["Authorization: Bearer " + tok], json: json }); }

// ---------------------------------------------------------------- IAM steps
function listPolicies(tok, principal) {
  var r = api(tok, "GET", IAM + "/access_policies");
  if (r.code === 403) throw new Error("This service account is not allowed to manage roles (HTTP 403).\n\nIn Strata Cloud Manager, give it the IAM Administrator role (or Superuser), wait about 2 minutes, then run setup again.");
  if (r.code !== 200) throw new Error("Could not list role assignments (HTTP " + r.code + "): " + errText(r));
  var items = (r.json() || {}).items || [];
  return items.filter(function (p) { return String(p.principal).toLowerCase() === String(principal).toLowerCase(); });
}
function roleLabels(tok) {
  var map = {}, r = api(tok, "GET", IAM + "/roles");
  if (r.code === 200) ((r.json() || {}).items || []).forEach(function (x) { map[x.name] = x.label || x.name; });
  return map;
}
function ensureRole(tok, tsg) {
  var desc = "BPA Report Tool: upload configurations and read posture check results only";
  var r = api(tok, "GET", IAM + "/custom_roles/" + ROLE_NAME);
  if (r.code === 200) {
    var have = (r.json() || {}).permissions || [];
    var missing = ROLE_PERMS.filter(function (p) { return have.indexOf(p) < 0; });
    if (!missing.length) { log("  Role '" + ROLE_NAME + "' already exists with the right permissions."); return; }
    var u = api(tok, "PUT", IAM + "/custom_roles/" + ROLE_NAME, { name: ROLE_NAME, description: desc, permissions: have.concat(missing) });
    if (u.code !== 200) throw new Error("Could not update role '" + ROLE_NAME + "' (HTTP " + u.code + "): " + errText(u));
    log("  Role '" + ROLE_NAME + "' updated with the required permissions.");
    return;
  }
  var c = api(tok, "POST", IAM + "/custom_roles", { name: ROLE_NAME, description: desc, permissions: ROLE_PERMS });
  if (c.code !== 200 && c.code !== 201) {
    var hint = c.code === 409 ? "\n\nA role with this name already exists elsewhere in your tenant hierarchy (a parent or child tenant). Run setup against that tenant, or delete the other role." : "";
    throw new Error("Could not create role '" + ROLE_NAME + "' (HTTP " + c.code + "): " + errText(c) + hint);
  }
  log("  Created role '" + ROLE_NAME + "'.");
}
function ensureAssignment(tok, tsg, principal) {
  var roleId = ROLE_NAME + ":" + tsg, resource = "prn:" + tsg + "::::";
  var mine = listPolicies(tok, principal);
  if (mine.some(function (p) { return p.role === roleId && p.resource === resource; })) { log("  Role already assigned to " + principal + "."); return; }
  var r = api(tok, "POST", IAM + "/access_policies", { principal: principal, role: roleId, resource: resource });
  if (r.code !== 200 && r.code !== 201) throw new Error("Could not assign role to " + principal + " (HTTP " + r.code + "): " + errText(r));
  log("  Assigned role '" + ROLE_NAME + "' to " + principal + ".");
}
function waitForRole(creds) {
  log("  Waiting for the role to take effect (usually 1-2 minutes)...");
  var start = Date.now();
  while ((Date.now() - start) / 1000 < 300) {
    var tok = token(creds);
    if (roleClaims(tok).some(function (x) { return x.indexOf(ROLE_NAME) === 0; })) {
      // Test the permission that matters (starting an assessment). This reserves an empty upload slot that is never used.
      var r = api(tok, "POST", POSTURE + "/reports/config-file-upload", { delete_after_processing: true });
      if (r.code === 201 || r.code === 200 || r.code === 429) { log("  Verified: the account can use the BPA posture checks API."); return true; }
    }
    delay(15);
  }
  return false;
}

// ---------------------------------------------------------------- settings shared with the report tool
var SETTINGS_DIR = getenv("HOME") + "/Library/Application Support/BPA-Report";
function rememberForReportTool(tsg, clientId) {
  try {
    var f = SETTINGS_DIR + "/settings.json", s = {};
    try { s = JSON.parse(readText(f)); } catch (e) { }
    s.tsgId = tsg; s.clientId = clientId;
    sh("mkdir -p " + q(SETTINGS_DIR)); writeText(f, JSON.stringify(s, null, 2));
  } catch (e) { }
}

// ---------------------------------------------------------------- UI
function parseArgs(argv) {
  var a = { gui: true, yes: false };
  for (var i = 0; i < argv.length; i++) {
    var k = argv[i];
    if (k === "--no-gui") a.gui = false; else if (k === "--yes") a.yes = true;
    else if (k === "--env") a.env = argv[++i]; else if (k === "--mode") a.mode = argv[++i];
    else if (k === "--email") a.email = argv[++i]; else if (k === "--name") a.name = argv[++i]; else if (k === "--out") a.out = argv[++i];
  }
  return a;
}
function readEnv(p) { var o = {}; readText(p).split(/\r?\n/).forEach(function (l) { var m = l.match(/^\s*([A-Z_]+)\s*=\s*(.*?)\s*$/); if (m) o[m[1]] = m[2].replace(/^["']|["']$/g, ""); }); return o; }
function ask(prompt, def, hidden) {
  while (true) {
    var r = app.displayDialog(prompt, { defaultAnswer: def || "", hiddenAnswer: !!hidden, buttons: ["Cancel", "Next"], defaultButton: "Next", cancelButton: "Cancel", withTitle: TITLE });
    var v = String(r.textReturned || "").trim(); if (v) return v;
    app.displayAlert("A value is required.", { as: "warning" });
  }
}
function choose(prompt, buttons, def) { return app.displayDialog(prompt, { buttons: buttons, defaultButton: def, cancelButton: buttons[0], withTitle: TITLE }).buttonReturned; }

function main(argv) {
  var a = parseArgs(argv || []);
  GUI = a.gui;
  var creds = {}, mode = a.mode, email = a.email, newName = a.name || "bpa-report-tool";
  if (a.gui) {
    app.activate();
    choose("This sets up the Strata Cloud Manager service account used by the BPA Report Tool.\n\n" +
      "Before you start, create a service account in Strata Cloud Manager (Settings > Identity & Access > Add) and give it the IAM Administrator role. " +
      "See SETUP-GUIDE.txt for step-by-step instructions.\n\nYou will need that account's Client ID and Client Secret.",
      ["Cancel", "Continue"], "Continue");
    creds.clientId = ask("Client ID of the service account:\n(looks like name@1234567890.iam.panserviceaccount.com)", "");
    creds.tsgId = tsgFromClientId(creds.clientId) || ask("Tenant Service Group (TSG) ID:", "");
    creds.clientSecret = ask("Client Secret:\n(used only for this setup; not saved)", "", true);
  } else {
    var env = a.env ? readEnv(a.env) : {};
    creds = { clientId: env.BPA_CLIENT_ID || getenv("BPA_CLIENT_ID"), clientSecret: env.BPA_CLIENT_SECRET || getenv("BPA_CLIENT_SECRET") };
    creds.tsgId = env.BPA_TSG_ID || getenv("BPA_TSG_ID") || tsgFromClientId(creds.clientId);
    if (!creds.clientId || !creds.clientSecret || !creds.tsgId) throw new Error("Missing credentials (--env file with BPA_CLIENT_ID / BPA_CLIENT_SECRET [/ BPA_TSG_ID]).");
    if (mode !== "convert" && mode !== "new") throw new Error("--mode must be 'convert' or 'new'.");
  }

  TMP = sh("/usr/bin/mktemp -d -t bpa-setup").trim();
  try {
    log("Signing in as " + creds.clientId + " (TSG " + creds.tsgId + ")...");
    var tok = token(creds);
    var labels = roleLabels(tok);
    var mine = listPolicies(tok, creds.clientId);   // also checks IAM permission
    var current = mine.map(function (p) { return labels[p.role] || p.role; });
    log("  Current roles: " + (current.join(", ") || "(none)"));

    if (a.gui) {
      var pick = choose("Signed in. This account currently has: " + (current.join(", ") || "no roles") + ".\n\nHow do you want to set up BPA access?\n\n" +
        "- Convert this account (recommended): give it the BPA-only role, then remove its other roles. Keep using the same Client ID and Secret in the BPA Report Tool.\n\n" +
        "- Create a new account: leave this account unchanged and create a separate BPA-only account with new credentials.",
        ["Cancel", "Create a New Account", "Convert This Account"], "Convert This Account");
      mode = pick === "Convert This Account" ? "convert" : "new";
      if (mode === "new") email = ask("Contact email for the new service account (for your records; no email is sent):", "");
    } else if (mode === "new" && !email) throw new Error("--email is required with --mode new.");

    log("Creating the BPA role...");
    ensureRole(tok, creds.tsgId);

    if (mode === "convert") {
      log("Assigning the BPA role to " + creds.clientId + "...");
      ensureAssignment(tok, creds.tsgId, creds.clientId);
      if (!waitForRole(creds)) throw new Error("The role was assigned but has not taken effect after 5 minutes. Wait a few minutes and run setup again; nothing has been removed.");
      var others = listPolicies(tok, creds.clientId).filter(function (p) { return p.role !== ROLE_NAME + ":" + creds.tsgId; });
      if (others.length) {
        var names = others.map(function (p) { return (labels[p.role] || p.role) + (p.resource && p.resource !== "prn:" + creds.tsgId + "::::" ? " (" + p.resource + ")" : ""); });
        var go = a.yes || !a.gui ? true : choose("BPA access is working.\n\nRemove the account's other roles so it can ONLY run BPA reports?\n\n" + names.join("\n") +
          "\n\n(Recommended. You can re-add roles later in Strata Cloud Manager.)", ["Keep Them", "Remove"], "Remove") === "Remove";
        if (go) {
          // Remove admin roles last so this token keeps the right to make the other changes
          others.sort(function (x, y) { return (ADMIN_ROLES.indexOf(x.role) >= 0) - (ADMIN_ROLES.indexOf(y.role) >= 0); });
          others.forEach(function (p) {
            var r = api(tok, "DELETE", IAM + "/access_policies/" + p.id);
            if (r.code !== 200 && r.code !== 204) log("  WARNING: could not remove " + (labels[p.role] || p.role) + " (HTTP " + r.code + "): " + errText(r));
            else log("  Removed role: " + (labels[p.role] || p.role));
          });
        } else log("  Kept the account's other roles.");
      }
      rememberForReportTool(creds.tsgId, creds.clientId);
      var msg = "Setup complete.\n\nUse this account in the BPA Report Tool:\n\nClient ID: " + creds.clientId + "\nTSG ID: " + creds.tsgId +
        "\nClient Secret: the same secret you entered here.\n\nRole changes can take a couple of minutes to finish applying.";
      log(msg);
      if (a.gui) app.displayDialog(msg, { buttons: ["Done"], defaultButton: "Done", withTitle: TITLE, withIcon: "note" });
    } else {
      log("Creating service account '" + newName + "'...");
      var r = api(tok, "POST", IAM + "/service_accounts", { name: newName, contact_email: email });
      var j = r.json();
      if ((r.code !== 200 && r.code !== 201) || !j || !j.client_secret) {
        var hint = (r.code === 409 || /exist/i.test(r.text)) ? "\n\nA service account with this name already exists. Delete it in Strata Cloud Manager, or choose another name (--name)." : "";
        throw new Error("Could not create the service account (HTTP " + r.code + "): " + errText(r) + hint);
      }
      var nc = { clientId: j.client_id, clientSecret: j.client_secret, tsgId: creds.tsgId };
      log("  Created " + nc.clientId);
      ensureAssignment(tok, creds.tsgId, nc.clientId);
      var ok = waitForRole(nc);
      rememberForReportTool(nc.tsgId, nc.clientId);
      var outFile = a.out || (getenv("HOME") + "/Desktop/BPA-Service-Account.txt");
      var text = "BPA Report Tool service account (created " + new Date().toISOString().slice(0, 10) + ")\n\nBPA_TSG_ID=" + nc.tsgId + "\nBPA_CLIENT_ID=" + nc.clientId + "\nBPA_CLIENT_SECRET=" + nc.clientSecret +
        "\n\nStore the secret in a password manager, then delete this file. The secret cannot be retrieved again.\n";
      var save = !a.gui || choose("New BPA-only service account created" + (ok ? " and verified" : " (still propagating)") + ".\n\nClient ID: " + nc.clientId +
        "\n\nThe Client Secret is shown only once. Save the credentials to a text file on your Desktop?", ["Show Secret Instead", "Save to Desktop"], "Save to Desktop") === "Save to Desktop";
      if (save) {
        writeText(outFile, text); sh("chmod 600 " + q(outFile));
        log("  Credentials saved to " + outFile);
        if (a.gui) app.displayDialog("Credentials saved to:\n" + outFile + "\n\nStore the secret somewhere safe, then delete the file.\n\nThe temporary admin account you used for setup is unchanged; you can remove its IAM Administrator role or delete it in Strata Cloud Manager.", { buttons: ["Done"], defaultButton: "Done", withTitle: TITLE, withIcon: "note" });
      } else {
        app.displayDialog("Copy the Client Secret now; it will not be shown again:", { defaultAnswer: nc.clientSecret, buttons: ["Done"], defaultButton: "Done", withTitle: TITLE });
      }
    }
  } finally { sh("rm -rf " + q(TMP)); }
  return "";
}

function run(argv) {
  try { return main(argv); }
  catch (e) {
    if (e.errorNumber === -128 || /User canceled/i.test(String(e.message))) { log("Cancelled."); return ""; }
    log("ERROR: " + e.message);
    if (GUI) { try { app.displayAlert(TITLE, { message: e.message, as: "critical" }); } catch (x) { } }
    $.exit(2);
  }
}
