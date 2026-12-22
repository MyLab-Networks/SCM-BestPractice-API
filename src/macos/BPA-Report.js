// BPA Report Tool - macOS (JavaScript for Automation; no dependencies)
// Runs a PAN-OS / Panorama configuration export through the Strata Cloud Manager
// posture checks API and writes JSON, CSV, HTML and PDF reports.
//
// Interactive:      osascript -l JavaScript BPA-Report.js
// Non-interactive:  osascript -l JavaScript BPA-Report.js --no-gui --env creds.env --config file.xml [--config ...] [--out DIR] [--customer NAME]
//   creds.env holds BPA_TSG_ID=, BPA_CLIENT_ID=, BPA_CLIENT_SECRET= (or set them as environment variables).

ObjC.import("Foundation");
ObjC.import("stdlib");

var TOOL_VERSION = "1.0.0";
var AUTH_URL = "https://auth.apps.paloaltonetworks.com/oauth2/access_token";
var API_BASE = "https://api.strata.paloaltonetworks.com/posture/checks/v1";
var POLL_SECONDS = 5, POLL_TIMEOUT_SECONDS = 900;
var TITLE = "BPA Report Tool";

var GUI = true;   // set to false by --no-gui; suppresses dialogs (including error alerts)
var app = Application.currentApplication();
app.includeStandardAdditions = true;

// ---------------------------------------------------------------- helpers
function log(msg) { console.log(msg); }
function q(s) { return "'" + String(s).replace(/'/g, "'\\''") + "'"; }
function sh(cmd) { return app.doShellScript(cmd, { alteringLineEndings: false }); }
function getenv(name) { var v = $.NSProcessInfo.processInfo.environment.objectForKey(name); return (v && !v.isNil()) ? ObjC.unwrap(v) : ""; }
function fileExists(p) { return $.NSFileManager.defaultManager.fileExistsAtPath(p); }
function readText(p) {
  var s = $.NSString.stringWithContentsOfFileEncodingError(p, $.NSUTF8StringEncoding, null);
  if (!s || s.isNil()) throw new Error("Could not read file: " + p);
  return s.js;
}
function writeText(p, text) {
  var ok = $(text).writeToFileAtomicallyEncodingError(p, true, $.NSUTF8StringEncoding, null);
  if (!ok) throw new Error("Could not write file: " + p);
}
function pad2(n) { return (n < 10 ? "0" : "") + n; }
function stamp(d) { return d.getFullYear() + "-" + pad2(d.getMonth() + 1) + "-" + pad2(d.getDate()) + "_" + pad2(d.getHours()) + pad2(d.getMinutes()); }
function humanDate(d) {
  var off = -d.getTimezoneOffset(), sign = off >= 0 ? "+" : "-"; off = Math.abs(off);
  return d.getFullYear() + "-" + pad2(d.getMonth() + 1) + "-" + pad2(d.getDate()) + " " + pad2(d.getHours()) + ":" + pad2(d.getMinutes()) + " UTC" + sign + pad2(Math.floor(off / 60)) + ":" + pad2(off % 60);
}
function safeName(s) { return String(s || "config").replace(/[^A-Za-z0-9._-]+/g, "_").replace(/^_+|_+$/g, "").slice(0, 80) || "config"; }
function basename(p) { return String(p).split("/").pop(); }
function tsgFromClientId(id) { var m = String(id || "").match(/@(\d+)\.iam\.panserviceaccount\.com$/i); return m ? m[1] : ""; }
function scriptDir() {
  var home = getenv("BPA_HOME");
  if (home) return home;
  var args = ObjC.deepUnwrap($.NSProcessInfo.processInfo.arguments) || [];
  for (var i = 0; i < args.length; i++) if (/\.js$/i.test(args[i])) return sh("cd " + q(args[i].replace(/\/[^\/]*$/, "") || ".") + " && pwd").trim();
  return sh("pwd").trim();
}

// curl with a private config file so secrets/tokens never appear on the command line
var TMP = null;
function curlCfgValue(v) { return '"' + String(v).replace(/\\/g, "\\\\").replace(/"/g, '\\"') + '"'; }
function curl(o) {
  var cfg = TMP + "/curl.cfg", body = TMP + "/curl.body";
  var lines = ["silent", "show-error", "url = " + curlCfgValue(o.url), "request = " + curlCfgValue(o.method || "GET"),
               "max-time = " + (o.maxTime || 120), "output = " + curlCfgValue(o.outFile || body), "write-out = \"%{http_code}\""];
  (o.headers || []).forEach(function (h) { lines.push("header = " + curlCfgValue(h)); });
  if (o.user) lines.push("user = " + curlCfgValue(o.user));
  (o.form || []).forEach(function (f) { lines.push("data-urlencode = " + curlCfgValue(f)); });
  if (o.data != null) lines.push("data = " + curlCfgValue(o.data));
  if (o.uploadFile) lines.push("data-binary = " + curlCfgValue("@" + o.uploadFile));
  writeText(cfg, lines.join("\n") + "\n");
  sh("chmod 600 " + q(cfg));
  var code;
  try { code = parseInt(sh("/usr/bin/curl -K " + q(cfg)).trim(), 10); }
  catch (e) { throw new Error("Network error contacting " + o.url.split("?")[0] + ": " + e.message); }
  finally { sh("rm -f " + q(cfg)); }
  var text = (!o.outFile && fileExists(body)) ? readText(body) : "";
  return { code: code, text: text, json: function () { try { return JSON.parse(text); } catch (e) { return null; } } };
}

function apiError(step, r) {
  var detail = "";
  var j = r.json();
  if (j) {
    if (j.error && (j.error.message || j.error.code)) detail = (j.error.code || "") + " " + (j.error.message || "");
    else if (j._errors && j._errors.length) detail = j._errors.map(function (e) { return (e.code || "") + " " + (e.message || "") + " " + (e.details || []).join("; "); }).join(" | ");
    else if (j.error_description || j.error) detail = j.error_description || j.error;
    else detail = r.text.slice(0, 300);
  } else detail = (r.text || "").slice(0, 300);
  detail = String(detail).replace(/"(access_token|refresh_token|id_token|client_secret)"\s*:\s*"[^"]*"/g, '"$1":"[redacted]"');
  var hint = "";
  if (r.code === 401) hint = "\n\nThe access token was rejected. Check the TSG ID, Client ID and Client Secret.";
  if (r.code === 403) hint = "\n\nThe service account is not allowed to do this. Assign it a role that includes the permissions " +
    "posture_management.checks.config_upload and posture_management.checks.read (for example the custom role in the README, or Network Administrator). " +
    "Role changes can take about 2 minutes to take effect.";
  if (r.code === 429) hint = "\n\nThe tenant already has 5 assessments in progress. Wait a few minutes and try again.";
  return new Error(step + " failed (HTTP " + r.code + "): " + String(detail).trim() + hint);
}

// ---------------------------------------------------------------- API flow
function getToken(c) {
  var r = curl({ url: AUTH_URL, method: "POST", user: c.clientId + ":" + c.clientSecret,
                 headers: ["Content-Type: application/x-www-form-urlencoded"],
                 form: ["grant_type=client_credentials", "scope=tsg_id:" + c.tsgId] });
  var j = r.json();
  if (r.code !== 200 || !j || !j.access_token) {
    if (r.code === 200) throw new Error("Sign-in returned an unexpected response (no access token). Please report this to the tool maintainer.");
    var e = apiError("Sign-in", r);
    e.message += (r.code === 400) ? "\n\nCheck the TSG ID, Client ID and Client Secret." : "";
    throw e;
  }
  return j.access_token;
}

function runAssessment(c, cfgPath) {
  log("  Signing in to Strata Cloud Manager...");
  var tok = getToken(c), auth = "Authorization: Bearer " + tok;

  log("  Requesting an upload slot...");
  var r = curl({ url: API_BASE + "/reports/config-file-upload", method: "POST", headers: [auth, "Content-Type: application/json"], data: JSON.stringify({ delete_after_processing: true }) });
  var j = r.json();
  if (r.code !== 201 && r.code !== 200 || !j || !j.task_id || !j.upload_url) throw apiError("Starting the assessment", r);
  var taskId = j.task_id;

  log("  Compressing and uploading the configuration (task " + taskId + ")...");
  var gz = TMP + "/config.xml.gz";
  sh("/usr/bin/gzip -c " + q(cfgPath) + " > " + q(gz));
  var u = curl({ url: j.upload_url, method: "PUT", headers: ["Content-Type: text/plain", "Content-Encoding: gzip"], uploadFile: gz, maxTime: 1800 });
  if (u.code < 200 || u.code >= 300) throw apiError("Uploading the configuration", u);

  log("  Waiting for the assessment to complete...");
  var started = Date.now(), last = "", st = null;
  while (true) {
    r = curl({ url: API_BASE + "/reports/" + taskId + "/bpa-result", headers: [auth] });
    st = r.json();
    if (r.code !== 200 || !st) throw apiError("Checking assessment status", r);
    if (st.status !== last) { log("    " + st.status + (st.message ? " - " + st.message : "")); last = st.status; }
    if (st.status === "COMPLETED") break;
    if (st.status === "FAILED") throw new Error("The assessment failed: " + (st.message || "no details returned") + "\nCheck that the file is a complete PAN-OS or Panorama configuration export (XML).");
    if ((Date.now() - started) / 1000 > POLL_TIMEOUT_SECONDS) throw new Error("Timed out after " + POLL_TIMEOUT_SECONDS / 60 + " minutes waiting for the assessment (task " + taskId + ").");
    delay(POLL_SECONDS);
  }
  var res = st.result || {};
  var url = res.report_url || res.custom_check_url || "";
  if (!url) throw new Error("The assessment completed but no result link was returned (task " + taskId + ").");

  log("  Downloading results...");
  var out = TMP + "/result.json";
  var d = curl({ url: url, outFile: out, maxTime: 600 });
  if (d.code !== 200) throw apiError("Downloading results", d);
  var report, rawText = readText(out);
  try { report = JSON.parse(rawText); } catch (e) { throw new Error("The downloaded result was not valid JSON (task " + taskId + ")."); }
  return { taskId: taskId, report: report, rawText: rawText };
}

// ---------------------------------------------------------------- result processing
function pretty(t) {
  return String(t || "").split("_").map(function (w) { return w ? w.charAt(0).toUpperCase() + w.slice(1) : w; }).join(" ")
    .replace(/\bIp\b/g, "IP").replace(/\bUrl\b/g, "URL").replace(/\bIke\b/g, "IKE").replace(/\bIpsec\b/g, "IPsec").replace(/\bSsl Tls\b/g, "SSL/TLS").replace(/\bLdap\b/g, "LDAP").replace(/\bId\b/g, "ID");
}
function scopeOf(c, platform) {
  var loc = c.location || "", lt = c.location_type || "", tt = c.template_type || "", tn = c.template_name || "";
  if (loc === "predefined") return ["Predefined", "Predefined"];
  if (platform === "panorama") {
    if (lt === "device_group") return loc === "shared" ? ["Shared", "Shared"] : ["Device Group", loc];
    if (tt) return tn ? [tt === "template-stack" ? "Template Stack" : "Template", tn] : ["Panorama", "Panorama (local settings)"];
    if (loc === "shared") return ["Shared", "Shared"];
    return ["Panorama", loc || "Panorama (local settings)"];
  }
  return ["Firewall", loc === "shared" ? "Shared" : (loc || "Device settings")];
}
function fieldsText(f) {
  if (f == null) return "";
  if (Array.isArray(f)) return f.map(String).join("; ");
  if (typeof f === "object") return Object.keys(f).join("; ");
  return String(f);
}
function remText(x) { if (x == null || x === "") return ""; return typeof x === "object" ? JSON.stringify(x) : String(x); }

function flatten(report) {
  var info = report.information || {}, platform = info.platform || "";
  var bp = report.best_practices || {}, checks = {}, rows = [];
  Object.keys(bp).forEach(function (cat) {
    var objs = bp[cat] || {};
    Object.keys(objs).forEach(function (ot) {
      var arr = objs[ot];
      if (!Array.isArray(arr)) return;
      arr.forEach(function (item) {
        if (!item || typeof item.configuration !== "object" || item.configuration === null) return;
        var c = item.configuration, sc = scopeOf(c, platform);
        var name = c.name || c.rule_name || pretty(ot);
        var rb = c.rulebase_type || "", dis = c.disabled === "yes" || c.disabled === true;
        Object.keys(item).forEach(function (k) {
          if (k === "configuration" || !Array.isArray(item[k])) return;
          item[k].forEach(function (w) {
            if (!w || w.check_id == null) return;
            var id = String(w.check_id), sev = w.check_type || w.severity || "Informational";
            if (!checks[id]) checks[id] = { name: w.check_name || "", severity: sev, description: w.check_message || "", definedBy: w.defined_by || "" };
            var res = w.check_passed ? "P" : "F", na = !!w.check_excluded;
            rows.push({ scopeType: sc[0], scope: sc[1], category: cat, objectType: ot, objectName: name, rulebase: rb, disabled: dis,
                        checkId: id, result: res, na: na, failedFields: res === "F" ? fieldsText(w.failed_fields) : "", remediation: remText(w.remediation) });
          });
        });
      });
    });
  });
  return { platform: platform, info: info, checks: checks, rows: rows };
}

var CSV_HEADER = ["Source File", "Scope Type", "Scope", "Category", "Object Type", "Object Name", "Rule Position", "Rule Disabled",
                  "Check ID", "Check Name", "Severity", "Result", "Not Applicable", "Failed Fields", "Description", "Remediation", "Defined By"];
var RESULT_LABEL = { P: "Pass", F: "Fail" };
var SEV_RANK = { Critical: 0, High: 1, Warning: 2, Informational: 3 };
function csvCell(v) { v = v == null ? "" : String(v); return '"' + v.replace(/"/g, '""') + '"'; }
function buildCsv(flat, sourceFile) {
  var order = { F: 0, P: 1 };
  var rows = flat.rows.slice().sort(function (a, b) {
    var ca = flat.checks[a.checkId], cb = flat.checks[b.checkId];
    var ra = SEV_RANK.hasOwnProperty(ca.severity) ? SEV_RANK[ca.severity] : 9, rb = SEV_RANK.hasOwnProperty(cb.severity) ? SEV_RANK[cb.severity] : 9;
    return ((a.na ? 1 : 0) - (b.na ? 1 : 0)) || (order[a.result] - order[b.result]) || ((a.scopeType === "Predefined") - (b.scopeType === "Predefined")) || (ra - rb) ||
      a.scopeType.localeCompare(b.scopeType) || a.scope.localeCompare(b.scope) || a.objectName.localeCompare(b.objectName);
  });
  var out = [CSV_HEADER.map(csvCell).join(",")];
  rows.forEach(function (r) {
    var c = flat.checks[r.checkId];
    out.push([sourceFile, r.scopeType, r.scope, r.category, pretty(r.objectType), r.objectName, r.rulebase, r.disabled ? "Yes" : "",
              r.checkId, c.name, c.severity, RESULT_LABEL[r.result], r.na ? "Yes" : "No", r.failedFields, c.description, r.remediation, c.definedBy].map(csvCell).join(","));
  });
  return "\uFEFF" + out.join("\r\n") + "\r\n";
}

function buildHtml(template, flat, meta) {
  var info = flat.info || {};
  var data = {
    meta: meta,
    checks: flat.checks,
    hierarchy: { device_group: info.device_group || null, children_only: info.children_only || null, template: info.template || null,
                 template_descendants: info.template_descendants || null, device_only: info.device_only || null },
    rows: flat.rows.map(function (r) { return [r.scopeType, r.scope, r.category, r.objectType, r.objectName, r.rulebase, r.disabled ? 1 : 0, r.checkId, r.result, r.failedFields, r.na ? 1 : 0]; })
  };
  var json = JSON.stringify(data).replace(/</g, "\\u003c").replace(/\u2028/g, "\\u2028").replace(/\u2029/g, "\\u2029");
  return template.split("__BPA_DATA_JSON__").join(json);
}

function findBrowser() {
  var home = getenv("HOME");
  var c = ["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
           "/Applications/Chromium.app/Contents/MacOS/Chromium", "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
           home + "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", home + "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"];
  for (var i = 0; i < c.length; i++) if (fileExists(c[i])) return c[i];
  return null;
}
function htmlToPdf(htmlPath, pdfPath) {
  var b = findBrowser();
  if (!b) return false;
  var prof = TMP + "/browser-profile";
  var url = $.NSURL.fileURLWithPath(htmlPath).absoluteString.js;
  try {
    sh(q(b) + " --headless --disable-gpu --no-first-run --no-default-browser-check --disable-extensions --user-data-dir=" + q(prof) +
       " --no-pdf-header-footer --virtual-time-budget=15000 --print-to-pdf=" + q(pdfPath) + " " + q(url) + " >/dev/null 2>&1");
  } catch (e) { /* some browsers exit non-zero even on success; check the file below */ }
  return fileExists(pdfPath);
}

// ---------------------------------------------------------------- inputs
var SETTINGS_DIR = getenv("HOME") + "/Library/Application Support/BPA-Report";
var SETTINGS_FILE = SETTINGS_DIR + "/settings.json";
function loadSettings() { try { return JSON.parse(readText(SETTINGS_FILE)); } catch (e) { return {}; } }
function saveSettings(s) { try { sh("mkdir -p " + q(SETTINGS_DIR)); writeText(SETTINGS_FILE, JSON.stringify(s, null, 2)); } catch (e) { } }
function readEnvFile(p) {
  var o = {};
  readText(p).split(/\r?\n/).forEach(function (l) { var m = l.match(/^\s*([A-Z_]+)\s*=\s*(.*?)\s*$/); if (m) o[m[1]] = m[2].replace(/^["']|["']$/g, ""); });
  return o;
}
function parseArgs(argv) {
  var a = { configs: [], gui: true };
  for (var i = 0; i < argv.length; i++) {
    var k = argv[i];
    if (k === "--no-gui") a.gui = false;
    else if (k === "--config") a.configs.push(argv[++i]);
    else if (k === "--env") a.env = argv[++i];
    else if (k === "--out") a.out = argv[++i];
    else if (k === "--customer") a.customer = argv[++i];
    else if (k === "--home") a.home = argv[++i];
  }
  return a;
}
function ask(prompt, def, hidden) {
  var r = app.displayDialog(prompt, { defaultAnswer: def || "", hiddenAnswer: !!hidden, buttons: ["Cancel", "Next"], defaultButton: "Next", cancelButton: "Cancel", withTitle: TITLE });
  return String(r.textReturned || "").trim();
}
function askRequired(prompt, def, hidden) {
  while (true) {
    var v = ask(prompt, def, hidden);
    if (v) return v;
    app.displayAlert("A value is required.", { as: "warning" });
  }
}
function guiInputs(settings) {
  app.activate();
  app.displayDialog("This tool runs a Best Practice Assessment on PAN-OS firewall or Panorama configuration exports (.xml).\n\n" +
    "Each file is uploaded to your Strata Cloud Manager tenant for analysis, then JSON, CSV and PDF reports are saved to your Mac.\n\n" +
    "You will need the Client ID and Client Secret of the BPA service account (see SETUP-GUIDE.txt).",
    { buttons: ["Cancel", "Continue"], defaultButton: "Continue", cancelButton: "Cancel", withTitle: TITLE });
  var c = {};
  c.clientId = askRequired("Service account Client ID\n(looks like name@1234567890.iam.panserviceaccount.com):", settings.clientId);
  c.tsgId = tsgFromClientId(c.clientId) || askRequired("Tenant Service Group (TSG) ID:", settings.tsgId);
  c.clientSecret = askRequired("Service account Client Secret:\n(not saved)", "", true);
  var customer = ask("Prepared for (customer or organization name, optional):", settings.customer);
  var files = app.chooseFile({ withPrompt: "Select one or more configuration export files (.xml):", ofType: ["public.xml", "xml"], multipleSelectionsAllowed: true });
  files = (Array.isArray(files) ? files : [files]).map(function (f) { return f.toString(); });
  var out = settings.outDir || (getenv("HOME") + "/Documents/BPA Reports");
  var r = app.displayDialog("Reports will be saved to:\n\n" + out, { buttons: ["Cancel", "Change...", "Run Assessment"], defaultButton: "Run Assessment", cancelButton: "Cancel", withTitle: TITLE });
  if (r.buttonReturned === "Change...") out = app.chooseFolder({ withPrompt: "Choose where to save the reports:" }).toString().replace(/\/$/, "");
  return { creds: c, customer: customer, configs: files, out: out };
}

// ---------------------------------------------------------------- main
function processFile(creds, cfgPath, outDir, customer, template) {
  if (!fileExists(cfgPath)) throw new Error("File not found: " + cfgPath);
  var head = sh("/usr/bin/head -c 4096 " + q(cfgPath));
  if (!/<config[\s>]/.test(head)) throw new Error(basename(cfgPath) + " does not look like a PAN-OS configuration export (no <config> root element).");
  var detail = (head.match(/detail-version="([^"]+)"/) || head.match(/<config[^>]*\sversion="([^"]+)"/) || [])[1] || "";
  var host = "";
  try { host = sh("/usr/bin/xmllint --xpath 'string(/config/devices/entry/deviceconfig/system/hostname)' " + q(cfgPath) + " 2>/dev/null").trim(); } catch (e) { }
  var ptpl = sh("/usr/bin/grep -c -m1 ' ptpl=\"' " + q(cfgPath) + " || true").trim() !== "0";

  var res = runAssessment(creds, cfgPath);
  var flat = flatten(res.report);
  var now = new Date();
  var notes = [];
  if (flat.platform !== "panorama" && ptpl)
    notes.push("This firewall is managed by Panorama. A firewall's own configuration export contains its local settings and the template values pushed to it, but not the policies and objects pushed from Panorama device groups. Assess the Panorama configuration export as well for complete coverage.");
  if (!flat.rows.length) notes.push("The assessment returned no best-practice results for this file.");
  var meta = { customer: customer || "", hostname: host, platform: flat.platform, panosVersion: flat.info.PanOS_version || detail,
               sourceFile: basename(cfgPath), generated: humanDate(now), taskId: res.taskId, toolVersion: TOOL_VERSION, notes: notes };

  var base = outDir + "/" + safeName(host || basename(cfgPath).replace(/\.xml$/i, "")) + "_BPA_" + stamp(now);
  writeText(base + ".json", res.rawText);
  writeText(base + ".csv", buildCsv(flat, basename(cfgPath)));
  writeText(base + ".html", buildHtml(template, flat, meta));
  log("  Rendering PDF...");
  var pdf = htmlToPdf(base + ".html", base + ".pdf");
  var fails = flat.rows.filter(function (r) { return r.result === "F" && !r.na && r.scopeType !== "Predefined"; }).length;
  var scored = flat.rows.filter(function (r) { return !r.na && r.scopeType !== "Predefined"; }).length;
  return { base: base, pdf: pdf, checks: flat.rows.length, fails: fails, passRate: scored ? Math.round(100 * (scored - fails) / scored) : null };
}

function main(argv) {
  var a = parseArgs(argv || []);
  GUI = a.gui;
  if (a.home) $.setenv("BPA_HOME", a.home, 1);
  var dir = scriptDir();
  var tplPath = dir + "/report-template.html";
  if (!fileExists(tplPath)) throw new Error("report-template.html was not found next to the script (" + dir + "). Keep all files from the download together.");
  var template = readText(tplPath);
  var settings = loadSettings();

  var creds, customer, configs, out;
  if (a.gui) {
    var g = guiInputs(settings);
    creds = g.creds; customer = g.customer; configs = g.configs; out = g.out;
  } else {
    var env = a.env ? readEnvFile(a.env) : {};
    creds = { tsgId: env.BPA_TSG_ID || getenv("BPA_TSG_ID"), clientId: env.BPA_CLIENT_ID || getenv("BPA_CLIENT_ID"), clientSecret: env.BPA_CLIENT_SECRET || getenv("BPA_CLIENT_SECRET") };
    if (!creds.tsgId) creds.tsgId = tsgFromClientId(creds.clientId);
    customer = a.customer || ""; configs = a.configs; out = a.out || (getenv("HOME") + "/Documents/BPA Reports");
    if (!creds.tsgId || !creds.clientId || !creds.clientSecret) throw new Error("Missing credentials: provide --env FILE or BPA_TSG_ID / BPA_CLIENT_ID / BPA_CLIENT_SECRET.");
    if (!configs.length) throw new Error("No configuration files given (--config FILE).");
  }
  sh("mkdir -p " + q(out));
  if (a.gui) saveSettings({ tsgId: creds.tsgId, clientId: creds.clientId, customer: customer, outDir: out });

  TMP = sh("/usr/bin/mktemp -d -t bpa-report").trim();
  var results = [];
  try {
    configs.forEach(function (f, i) {
      log("[" + (i + 1) + "/" + configs.length + "] " + basename(f));
      try {
        var r = processFile(creds, f, out, customer, template);
        log("  Done: " + r.checks + " checks, " + r.fails + " failed, pass rate " + (r.passRate == null ? "n/a" : r.passRate + "%"));
        log("  " + r.base + ".{json,csv,html" + (r.pdf ? ",pdf" : "") + "}");
        results.push({ file: basename(f), ok: true, r: r });
      } catch (e) {
        log("  ERROR: " + e.message);
        results.push({ file: basename(f), ok: false, err: e.message });
      }
    });
  } finally { sh("rm -rf " + q(TMP)); }

  var noPdf = results.some(function (x) { return x.ok && !x.r.pdf; });
  var summary = results.map(function (x) {
    return x.ok ? "\u2713 " + x.file + ": pass rate " + (x.r.passRate == null ? "n/a" : x.r.passRate + "%") + ", " + x.r.fails + " failed checks" : "\u2717 " + x.file + ": " + x.err;
  }).join("\n\n");
  if (noPdf) summary += "\n\nNo Chrome or Edge browser was found, so PDFs were not created. Open the .html report in Safari and use File > Export as PDF.";
  if (a.gui) {
    var allFailed = results.every(function (x) { return !x.ok; });
    var r = app.displayDialog((allFailed ? "The assessment could not be completed.\n\n" : "Assessment complete.\n\n") + summary,
      { buttons: allFailed ? ["Close"] : ["Close", "Open Reports Folder"], defaultButton: allFailed ? "Close" : "Open Reports Folder", withTitle: TITLE, withIcon: allFailed ? "stop" : "note" });
    if (r.buttonReturned === "Open Reports Folder") {
      sh("open " + q(out));
      if (noPdf) results.forEach(function (x) { if (x.ok && !x.r.pdf) sh("open -a Safari " + q(x.r.base + ".html")); });
    }
  }
  if (results.some(function (x) { return !x.ok; })) $.exit(results.every(function (x) { return !x.ok; }) ? 2 : 1);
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
