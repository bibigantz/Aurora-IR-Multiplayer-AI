/**
 * Aurora IR — Offline-First Local LLM Proxy & Forensic Payload Auto-Extractor
 *
 * Supports any OpenAI-compatible local or private endpoint:
 *   - Ollama (`http://localhost:11434/v1` or `http://localhost:11434`)
 *   - LM Studio (`http://localhost:1234/v1`)
 *   - Open WebUI (`http://localhost:3000/api`)
 *   - vLLM / LocalAI (`http://localhost:8000/v1`)
 *
 * Also provides a deterministic Air-Gap Heuristic DFIR Parser fallback for instant
 * offline parsing of Windows EVTX/Sysmon XML, PowerShell scripts, SIEM/EDR trees,
 * email headers, firewall logs, and raw IOC dumps when no LLM server is reachable.
 *
 * Compatible with Electron 4 (Node 10) and Node 24+.
 */

'use strict';

var fs = require('fs');
var path = require('path');
var http = require('http');
var https = require('https');
var urlModule = require('url');

var DEFAULT_AI_CONFIG = {
    providerPreset: 'ollama',
    endpoint: 'http://localhost:11434/v1',
    apiKey: '',
    model: 'llama3.1:8b',
    temperature: 0.1,
    timeoutMs: 45000
};

var DFIR_EXTRACTION_SYSTEM_PROMPT = [
    'You are a Senior DFIR (Digital Forensics & Incident Response) Artifact Extraction Engine integrated into Aurora Incident Response.',
    'Analyze the raw forensic payload provided by the analyst (Windows Event XML/EVTX, Sysmon logs, PowerShell scripts, SIEM alerts, EDR process trees, email headers, firewall logs, or IOC dumps).',
    'Extract all concrete forensic entities and return ONLY a single valid JSON object matching this exact schema (no markdown prose outside JSON):',
    '{',
    '  "timeline_events": [',
    '    {',
    '      "timestamp_utc": "YYYY-MM-DD HH:mm:ss",',
    '      "event_type": "EventLog | File | Human | Engagement | Lateral Movement | Exfil | Malware | eMail | Misc | C2",',
    '      "host": "HOSTNAME",',
    '      "remote_host": "REMOTE_HOST_OR_IP_OR_EMPTY",',
    '      "direction": "-> | <- | empty",',
    '      "user": "DOMAIN\\\\Username or Username",',
    '      "process_command_line": "Process and full command line if present",',
    '      "summary": "Concise forensic summary of the activity",',
    '      "mitre_attack": "Txxxx.xxx Technique ID & Name (e.g. T1059.001 PowerShell)",',
    '      "killchain": "Recon | Weaponization | Delivery | Exploitation | Installation | C2 | Actions on Obj."',
    '    }',
    '  ],',
    '  "systems": [',
    '    {',
    '      "hostname": "HOSTNAME",',
    '      "ip": "IPv4_OR_EMPTY",',
    '      "os": "Operating System (e.g. Windows Server 2022)",',
    '      "role": "Desktop | Server | Networking device | Attacker Infra | Other",',
    '      "compromised_status": "Infected | Accessed | Commodity | Clean",',
    '      "summary": "Brief context for this host"',
    '    }',
    '  ],',
    '  "accounts": [',
    '    {',
    '      "username": "Account name without domain",',
    '      "domain": "AD Domain or WORKGROUP",',
    '      "sid": "S-1-5-... if present",',
    '      "privilege_level": "Domain Admin | Local Admin | SYSTEM | Service Account | Standard User",',
    '      "last_activity": "YYYY-MM-DD HH:mm:ss or empty",',
    '      "context": "How the account was used or compromised"',
    '    }',
    '  ],',
    '  "malware": [',
    '    {',
    '      "filename": "binary_or_script.exe",',
    '      "path": "C:\\\\Temp\\\\",',
    '      "md5": "MD5 hex if present",',
    '      "sha1": "SHA1 hex if present",',
    '      "sha256": "SHA256 hex if present",',
    '      "host": "HOSTNAME",',
    '      "creation_date": "YYYY-MM-DD HH:mm:ss or empty",',
    '      "signed_status": "Unsigned | Signed (Valid) | Signed (Invalid/Revoked) | Unknown",',
    '      "notes": "Purpose, tooling family, or command context"',
    '    }',
    '  ],',
    '  "network_indicators": [',
    '    {',
    '      "ip": "IPv4/IPv6 if present",',
    '      "domain": "FQDN if present",',
    '      "url": "Full URL if present",',
    '      "port": 443,',
    '      "direction": "Outbound (->) | Inbound (<-)",',
    '      "last_activity": "YYYY-MM-DD HH:mm:ss or empty",',
    '      "context": "C2 beacon, download URL, DNS query, firewall flow, or sender IP"',
    '    }',
    '  ]',
    '}',
    'Rules:',
    '1. Normalize all timestamps to UTC "YYYY-MM-DD HH:mm:ss". Defang indicators back to clean values (e.g. hxxps://bad[.]com -> https://bad.com, 185.220.101[.]4 -> 185.220.101.4).',
    '2. Deduplicate identical hosts, accounts, hashes, and network indicators within the JSON.',
    '3. Do not invent hashes or IPs that do not appear in the payload.'
].join('\n');

function ensureDir(dirPath) {
    if (!dirPath) return;
    var resolved = path.resolve(dirPath);
    if (fs.existsSync(resolved)) return;
    var parent = path.dirname(resolved);
    if (parent && parent !== resolved && !fs.existsSync(parent)) ensureDir(parent);
    try { fs.mkdirSync(resolved); } catch (_) {}
}

function loadAIConfig(configFilePath) {
    try {
        if (configFilePath && fs.existsSync(configFilePath)) {
            var raw = JSON.parse(fs.readFileSync(configFilePath, 'utf8'));
            return Object.assign({}, DEFAULT_AI_CONFIG, raw);
        }
    } catch (_) {}
    return Object.assign({}, DEFAULT_AI_CONFIG);
}

function saveAIConfig(configFilePath, newConfig) {
    var merged = Object.assign({}, DEFAULT_AI_CONFIG, newConfig || {});
    if (configFilePath) {
        ensureDir(path.dirname(configFilePath));
        fs.writeFileSync(configFilePath, JSON.stringify(merged, null, 2), 'utf8');
    }
    return merged;
}

/**
 * Low-level HTTP/HTTPS JSON request supporting self-signed local certs & air-gapped endpoints
 */
function httpJsonRequest(method, targetUrl, headers, bodyObj, timeoutMs) {
    return new Promise(function (resolve, reject) {
        var started = Date.now();
        var parsed;
        try {
            parsed = urlModule.parse(targetUrl);
        } catch (err) {
            return reject(new Error('Invalid endpoint URL: ' + targetUrl));
        }

        var isHttps = parsed.protocol === 'https:';
        var transport = isHttps ? https : http;
        var payloadStr = bodyObj ? JSON.stringify(bodyObj) : null;

        var reqHeaders = Object.assign({
            'Accept': 'application/json'
        }, headers || {});

        if (payloadStr) {
            reqHeaders['Content-Type'] = 'application/json';
            reqHeaders['Content-Length'] = Buffer.byteLength(payloadStr, 'utf8');
        }

        var options = {
            protocol: parsed.protocol,
            hostname: parsed.hostname,
            port: parsed.port || (isHttps ? 443 : 80),
            path: parsed.path || '/',
            method: method || 'GET',
            headers: reqHeaders,
            rejectUnauthorized: false // Support private self-signed Open WebUI / vLLM internal certs
        };

        var finished = false;
        var req = transport.request(options, function (res) {
            var chunks = [];
            res.on('data', function (chunk) { chunks.push(chunk); });
            res.on('end', function () {
                if (finished) return;
                finished = true;
                var latencyMs = Date.now() - started;
                var rawText = Buffer.concat(chunks).toString('utf8');
                var json = null;
                try { json = JSON.parse(rawText); } catch (_) {}
                resolve({
                    statusCode: res.statusCode,
                    latencyMs: latencyMs,
                    rawText: rawText,
                    json: json
                });
            });
        });

        req.setTimeout(timeoutMs || 15000, function () {
            if (finished) return;
            finished = true;
            req.abort();
            reject(new Error('Request timed out after ' + (timeoutMs || 15000) + ' ms'));
        });

        req.on('error', function (err) {
            if (finished) return;
            finished = true;
            reject(err);
        });

        if (payloadStr) {
            req.write(payloadStr);
        }
        req.end();
    });
}

function normalizeBaseEndpoint(endpoint) {
    var clean = String(endpoint || DEFAULT_AI_CONFIG.endpoint).trim().replace(/\/+$/, '');
    if (!/^https?:\/\//i.test(clean)) {
        clean = 'http://' + clean;
    }
    return clean;
}

function buildAuthHeaders(apiKey) {
    var headers = {};
    if (apiKey && String(apiKey).trim() !== '') {
        headers['Authorization'] = 'Bearer ' + String(apiKey).trim();
    }
    return headers;
}

/**
 * Fetch available models from OpenAI-compatible `/models` (with Ollama `/api/tags` fallback)
 */
function fetchModels(config) {
    var cfg = Object.assign({}, DEFAULT_AI_CONFIG, config || {});
    var base = normalizeBaseEndpoint(cfg.endpoint);
    var headers = buildAuthHeaders(cfg.apiKey);
    var modelsUrl = base.endsWith('/models') ? base : (base + '/models');

    return httpJsonRequest('GET', modelsUrl, headers, null, 8000)
        .then(function (res) {
            if (res.statusCode >= 200 && res.statusCode < 300 && res.json) {
                var list = [];
                if (Array.isArray(res.json.data)) {
                    list = res.json.data.map(function (m) { return m.id || m.name; }).filter(Boolean);
                } else if (Array.isArray(res.json.models)) {
                    list = res.json.models.map(function (m) { return m.name || m.model || m.id; }).filter(Boolean);
                }
                return { ok: true, latencyMs: res.latencyMs, models: list, endpointUsed: modelsUrl };
            }
            // Fallback: if user configured `http://localhost:11434` without `/v1`, probe Ollama `/api/tags`
            var rootUrl = base.replace(/\/v1$/i, '') + '/api/tags';
            return httpJsonRequest('GET', rootUrl, headers, null, 6000).then(function (ollamaRes) {
                if (ollamaRes.statusCode >= 200 && ollamaRes.statusCode < 300 && ollamaRes.json && Array.isArray(ollamaRes.json.models)) {
                    var mlist = ollamaRes.json.models.map(function (m) { return m.name || m.model; }).filter(Boolean);
                    return { ok: true, latencyMs: ollamaRes.latencyMs, models: mlist, endpointUsed: rootUrl };
                }
                return {
                    ok: false,
                    latencyMs: res.latencyMs,
                    models: [],
                    error: 'HTTP ' + res.statusCode + (res.rawText ? ': ' + res.rawText.slice(0, 180) : '')
                };
            });
        })
        .catch(function (err) {
            return {
                ok: false,
                latencyMs: 0,
                models: [],
                error: err && err.message ? err.message : String(err)
            };
        });
}

function testConnection(config) {
    return fetchModels(config).then(function (result) {
        if (!result.ok) return result;
        return {
            ok: true,
            latencyMs: result.latencyMs,
            models: result.models,
            message: 'Connected (' + result.latencyMs + ' ms)' + (result.models.length ? ' • ' + result.models.length + ' model(s) available' : '')
        };
    });
}

/**
 * Parse JSON cleanly from LLM responses (stripping <think>...</think> or ```json fences)
 */
function parseStructuredJsonFromLLM(contentStr) {
    if (!contentStr) throw new Error('Empty response content from LLM');
    var cleaned = String(contentStr)
        .replace(/<think>[\s\S]*?<\/think>/gi, '')
        .trim();

    var fenceMatch = cleaned.match(/```(?:json)?\s*([\s\S]*?)```/i);
    if (fenceMatch && fenceMatch[1]) {
        cleaned = fenceMatch[1].trim();
    }

    var firstBrace = cleaned.indexOf('{');
    var lastBrace = cleaned.lastIndexOf('}');
    if (firstBrace !== -1 && lastBrace > firstBrace) {
        cleaned = cleaned.slice(firstBrace, lastBrace + 1);
    }

    return JSON.parse(cleaned);
}

function normalizeTimestampUTC(tsStr) {
    if (!tsStr) return '';
    var raw = String(tsStr).trim();
    // Already YYYY-MM-DD HH:mm:ss
    var simple = raw.match(/^(\d{4}-\d{2}-\d{2})[T\s](\d{2}:\d{2}:\d{2})/);
    if (simple) {
        var parsed = new Date(raw);
        if (!isNaN(parsed.getTime()) && (raw.endsWith('Z') || /[+-]\d{2}:?\d{2}$/.test(raw))) {
            return parsed.toISOString().slice(0, 19).replace('T', ' ');
        }
        return simple[1] + ' ' + simple[2];
    }
    var d = new Date(raw);
    if (!isNaN(d.getTime())) {
        return d.toISOString().slice(0, 19).replace('T', ' ');
    }
    return raw;
}

function defangToClean(val) {
    if (!val) return '';
    return String(val)
        .replace(/hxxps:\/\//gi, 'https://')
        .replace(/hxxp:\/\//gi, 'http://')
        .replace(/\[\.\]/g, '.')
        .replace(/\(dot\)/gi, '.')
        .replace(/\[:\]/g, ':')
        .trim();
}

function normalizeExtractedEntities(rawObj) {
    var src = rawObj || {};
    var out = {
        timeline_events: [],
        systems: [],
        accounts: [],
        malware: [],
        network_indicators: []
    };

    var tl = Array.isArray(src.timeline_events) ? src.timeline_events : [];
    for (var i = 0; i < tl.length; i++) {
        var e = tl[i] || {};
        out.timeline_events.push({
            timestamp_utc: normalizeTimestampUTC(e.timestamp_utc || e.date_time || e.timestamp || ''),
            event_type: e.event_type || 'EventLog',
            host: String(e.host || e.event_host || '').trim(),
            remote_host: defangToClean(e.remote_host || e.event_source_host || ''),
            direction: e.direction === '<-' || e.direction === '->' ? e.direction : (e.remote_host ? '->' : ''),
            user: String(e.user || '').trim(),
            process_command_line: String(e.process_command_line || e.command_line || '').trim(),
            summary: String(e.summary || e.event_data || '').trim(),
            mitre_attack: String(e.mitre_attack || '').trim(),
            killchain: e.killchain || 'Execution'
        });
    }

    var sys = Array.isArray(src.systems) ? src.systems : [];
    for (var s = 0; s < sys.length; s++) {
        var h = sys[s] || {};
        if (!h.hostname && !h.ip) continue;
        out.systems.push({
            hostname: String(h.hostname || h.ip || '').trim(),
            ip: defangToClean(h.ip || ''),
            os: String(h.os || '').trim(),
            role: h.role || 'Server',
            compromised_status: h.compromised_status || 'Infected',
            summary: String(h.summary || '').trim()
        });
    }

    var acc = Array.isArray(src.accounts) ? src.accounts : [];
    for (var a = 0; a < acc.length; a++) {
        var ac = acc[a] || {};
        if (!ac.username && !ac.sid) continue;
        out.accounts.push({
            username: String(ac.username || ac.account_name || '').trim(),
            domain: String(ac.domain || '').trim(),
            sid: String(ac.sid || '').trim(),
            privilege_level: String(ac.privilege_level || ac.privileges || 'Standard User').trim(),
            last_activity: normalizeTimestampUTC(ac.last_activity || ''),
            context: String(ac.context || '').trim()
        });
    }

    var mal = Array.isArray(src.malware) ? src.malware : [];
    for (var m = 0; m < mal.length; m++) {
        var ml = mal[m] || {};
        if (!ml.filename && !ml.sha256 && !ml.md5 && !ml.sha1) continue;
        var primaryHash = String(ml.sha256 || ml.sha1 || ml.md5 || '').trim().toLowerCase();
        out.malware.push({
            filename: String(ml.filename || 'artifact.bin').trim(),
            path: String(ml.path || '').trim(),
            md5: String(ml.md5 || '').trim().toLowerCase(),
            sha1: String(ml.sha1 || '').trim().toLowerCase(),
            sha256: String(ml.sha256 || '').trim().toLowerCase(),
            primary_hash: primaryHash,
            host: String(ml.host || '').trim(),
            creation_date: normalizeTimestampUTC(ml.creation_date || ''),
            signed_status: String(ml.signed_status || 'Unknown').trim(),
            notes: String(ml.notes || '').trim()
        });
    }

    var net = Array.isArray(src.network_indicators) ? src.network_indicators : [];
    for (var n = 0; n < net.length; n++) {
        var ni = net[n] || {};
        var cleanIp = defangToClean(ni.ip || '');
        var cleanDom = defangToClean(ni.domain || '');
        var cleanUrl = defangToClean(ni.url || '');
        if (!cleanIp && !cleanDom && !cleanUrl) continue;
        out.network_indicators.push({
            ip: cleanIp,
            domain: cleanDom,
            url: cleanUrl,
            port: ni.port ? parseInt(ni.port, 10) || '' : '',
            direction: String(ni.direction || 'Outbound (->)').trim(),
            last_activity: normalizeTimestampUTC(ni.last_activity || ''),
            context: String(ni.context || (cleanUrl ? 'URL: ' + cleanUrl : '')).trim()
        });
    }

    return out;
}

/**
 * Deterministic Offline DFIR Heuristic Extractor (EVTX XML, Sysmon, PowerShell, SIEM, Headers, IOCs)
 * Used when the analyst chooses Offline Heuristic mode or when local LLM is offline.
 */
function extractPayloadHeuristic(payloadText) {
    var raw = String(payloadText || '');
    var cleaned = defangToClean(raw);

    var result = {
        timeline_events: [],
        systems: [],
        accounts: [],
        malware: [],
        network_indicators: []
    };

    var seenHosts = {};
    var seenAccounts = {};
    var seenMalware = {};
    var seenNet = {};

    function addHost(hostname, ip, os, role, verdict, summary) {
        var key = String(hostname || ip || '').trim().toUpperCase();
        if (!key || key === '-' || key === 'LOCALHOST' || key === '127.0.0.1') return;
        if (seenHosts[key]) {
            if (ip && !seenHosts[key].ip) seenHosts[key].ip = ip;
            if (os && !seenHosts[key].os) seenHosts[key].os = os;
            return;
        }
        var obj = {
            hostname: String(hostname || ip).trim(),
            ip: ip || '',
            os: os || '',
            role: role || (/DC|SQL|SRV|PRD|EXCH/i.test(key) ? 'Server' : 'Desktop'),
            compromised_status: verdict || 'Infected',
            summary: summary || 'Extracted from forensic payload'
        };
        seenHosts[key] = obj;
        result.systems.push(obj);
    }

    function addAccount(userStr, sid, priv, ts, ctx) {
        var u = String(userStr || '').trim();
        if (!u || u === '-' || u.endsWith('$')) return;
        var domain = '';
        var username = u;
        if (u.indexOf('\\') !== -1) {
            var parts = u.split('\\');
            domain = parts[0];
            username = parts.slice(1).join('\\');
        } else if (u.indexOf('@') !== -1 && !/^https?:/i.test(u)) {
            var uparts = u.split('@');
            username = uparts[0];
            domain = uparts[1];
        }
        var key = (domain + '\\' + username).toLowerCase();
        if (seenAccounts[key]) {
            if (sid && !seenAccounts[key].sid) seenAccounts[key].sid = sid;
            return;
        }
        var inferredPriv = priv || (/admin|system|krbtgt|root|svc/i.test(username) ? 'Privileged / Admin' : 'Standard User');
        var obj = {
            username: username,
            domain: domain,
            sid: sid || '',
            privilege_level: inferredPriv,
            last_activity: normalizeTimestampUTC(ts || ''),
            context: ctx || 'Observed in forensic artifact'
        };
        seenAccounts[key] = obj;
        result.accounts.push(obj);
    }

    function addMalware(fullPathOrName, hashes, host, ts, signedStatus, notes) {
        var rawPath = String(fullPathOrName || '').trim().replace(/^["']|["']$/g, '');
        var filename = rawPath;
        var dirPath = '';
        var lastSlash = Math.max(rawPath.lastIndexOf('\\'), rawPath.lastIndexOf('/'));
        if (lastSlash !== -1) {
            dirPath = rawPath.slice(0, lastSlash + 1);
            filename = rawPath.slice(lastSlash + 1);
        }
        var h = hashes || {};
        var key = (h.sha256 || h.sha1 || h.md5 || (dirPath + filename)).toLowerCase();
        if (!key) return;
        if (seenMalware[key]) return;

        var obj = {
            filename: filename || 'suspicious_artifact.bin',
            path: dirPath,
            md5: (h.md5 || '').toLowerCase(),
            sha1: (h.sha1 || '').toLowerCase(),
            sha256: (h.sha256 || '').toLowerCase(),
            primary_hash: (h.sha256 || h.sha1 || h.md5 || '').toLowerCase(),
            host: host || '',
            creation_date: normalizeTimestampUTC(ts || ''),
            signed_status: signedStatus || 'Unknown',
            notes: notes || ''
        };
        seenMalware[key] = obj;
        result.malware.push(obj);
    }

    function addNet(ip, domain, url, port, direction, ts, context) {
        var key = [ip || '', domain || '', url || '', port || ''].join('|').toLowerCase();
        if (key === '|||') return;
        if (ip && /^(127\.|0\.0\.0\.0|255\.255)/.test(ip)) return;
        if (seenNet[key]) return;
        var obj = {
            ip: ip || '',
            domain: domain || '',
            url: url || '',
            port: port ? parseInt(port, 10) || '' : '',
            direction: direction || 'Outbound (->)',
            last_activity: normalizeTimestampUTC(ts || ''),
            context: context || (url ? 'Observed URL: ' + url : 'Extracted network indicator')
        };
        seenNet[key] = obj;
        result.network_indicators.push(obj);
    }

    // 1. Parse Windows EVTX / Sysmon <Event> XML blocks if present
    var eventBlocks = raw.match(/<Event[\s\S]*?<\/Event>/gi) || [];
    for (var eb = 0; eb < eventBlocks.length; eb++) {
        var blk = eventBlocks[eb];
        var evIdMatch = blk.match(/<EventID[^>]*>(\d+)<\/EventID>/i);
        var compMatch = blk.match(/<Computer>([^<]+)<\/Computer>/i);
        var timeMatch = blk.match(/TimeCreated[^>]*SystemTime=['"]([^'"]+)['"]/i);
        var evId = evIdMatch ? evIdMatch[1] : '';
        var comp = compMatch ? compMatch[1].trim() : '';
        var evTime = timeMatch ? normalizeTimestampUTC(timeMatch[1]) : '';

        var dataMap = {};
        var dataRegex = /<Data\s+Name=['"]([^'"]+)['"]>([\s\S]*?)<\/Data>/gi;
        var dm;
        while ((dm = dataRegex.exec(blk)) !== null) {
            dataMap[dm[1]] = dm[2].replace(/&quot;/g, '"').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').trim();
        }

        if (comp) addHost(comp, dataMap.SourceIp || '', 'Windows', null, 'Infected', 'Windows EVTX host (EventID ' + evId + ')');

        var userField = dataMap.User || (dataMap.TargetDomainName && dataMap.TargetUserName ? dataMap.TargetDomainName + '\\' + dataMap.TargetUserName : dataMap.SubjectUserName) || '';
        var sidField = dataMap.TargetUserSid || dataMap.SubjectUserSid || '';
        if (userField) addAccount(userField, sidField, null, evTime, 'EventID ' + evId + ' on ' + (comp || 'host'));

        var hashObj = {};
        if (dataMap.Hashes) {
            var md5m = dataMap.Hashes.match(/MD5=([a-fA-F0-9]{32})/i);
            var sha1m = dataMap.Hashes.match(/SHA1=([a-fA-F0-9]{40})/i);
            var sha256m = dataMap.Hashes.match(/SHA256=([a-fA-F0-9]{64})/i);
            if (md5m) hashObj.md5 = md5m[1];
            if (sha1m) hashObj.sha1 = sha1m[1];
            if (sha256m) hashObj.sha256 = sha256m[1];
        }

        var cmdLine = dataMap.CommandLine || dataMap.ProcessCommandLine || '';
        var image = dataMap.Image || dataMap.NewProcessName || dataMap.TargetFilename || '';
        var signed = dataMap.Signed === 'false' ? 'Unsigned' : (dataMap.Signed === 'true' ? 'Signed (' + (dataMap.SignatureStatus || 'Valid') + ')' : 'Unknown');

        if (image && (Object.keys(hashObj).length > 0 || /temp|appdata|programdata|public|powershell|cmd|rundll32|regsvr32|wmic|psexec|mimikatz|cobalt|beacon/i.test(image + ' ' + cmdLine))) {
            addMalware(image, hashObj, comp, dataMap.CreationUtcTime || evTime, signed, cmdLine ? 'Cmd: ' + cmdLine : 'EventID ' + evId);
        }

        if (dataMap.DestinationIp || dataMap.QueryName) {
            addNet(
                dataMap.DestinationIp || '',
                dataMap.QueryName || dataMap.DestinationHostname || '',
                '',
                dataMap.DestinationPort || '',
                dataMap.Initiated === 'false' ? 'Inbound (<-)' : 'Outbound (->)',
                evTime,
                'Sysmon EventID ' + evId + (image ? ' via ' + image : '')
            );
        }

        var mitre = 'T1059 Command & Scripting Interpreter';
        var killchain = 'Exploitation';
        var evType = 'EventLog';
        if (evId === '3' || evId === '22') { mitre = 'T1071 Application Layer Protocol'; killchain = 'C2'; evType = 'C2'; }
        else if (evId === '4624' || evId === '4625') { mitre = 'T1078 Valid Accounts'; killchain = 'Lateral Movement'; evType = 'Lateral Movement'; }
        else if (evId === '11') { mitre = 'T1105 Ingress Tool Transfer'; killchain = 'Installation'; evType = 'File'; }
        else if (evId === '7045' || evId === '4698') { mitre = 'T1543.003 Windows Service / Persistence'; killchain = 'Installation'; evType = 'Malware'; }
        else if (/powershell|-enc|encodedcommand/i.test(cmdLine)) { mitre = 'T1059.001 PowerShell'; killchain = 'Exploitation'; evType = 'Malware'; }

        var remoteHost = dataMap.DestinationIp || dataMap.IpAddress || dataMap.WorkstationName || '';
        result.timeline_events.push({
            timestamp_utc: evTime,
            event_type: evType,
            host: comp,
            remote_host: remoteHost && remoteHost !== '-' ? remoteHost : '',
            direction: remoteHost && remoteHost !== '-' ? (evId === '4624' ? '<-' : '->') : '',
            user: userField,
            process_command_line: cmdLine || image,
            summary: 'EventID ' + evId + (image ? ' (' + path.win32.basename(image) + ')' : '') + (cmdLine ? ': ' + cmdLine : (dataMap.TargetFilename ? ': Created ' + dataMap.TargetFilename : '')),
            mitre_attack: mitre,
            killchain: killchain
        });
    }

    // 2. Line-by-line & regex scan for non-XML logs (SIEM alerts, EDR trees, firewall logs, PowerShell, raw IOCs)
    var timestamps = cleaned.match(/\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?/g) || [];
    var primaryTs = timestamps.length > 0 ? normalizeTimestampUTC(timestamps[0]) : '';

    // SIDs
    var sids = cleaned.match(/\bS-1-5-21-\d+-\d+-\d+-\d+\b/g) || [];
    // Domain\User patterns
    var domUsers = cleaned.match(/\b[A-Za-z0-9_.-]{2,24}\\[A-Za-z0-9_.-]{2,32}\b/g) || [];
    for (var du = 0; du < domUsers.length; du++) {
        var cand = domUsers[du];
        if (/^(c:|d:|windows|system32|users|program|temp|appdata|microsoft|sysinternals)/i.test(cand)) continue;
        addAccount(cand, sids[0] || '', null, primaryTs, 'Extracted domain\\account reference');
    }

    // Hostnames via key=value or FQDN internal hosts
    var hostKvRegex = /\b(?:host|hostname|computer|computer_name|src_host|dest_host|workstation|endpoint)\s*[:=]\s*["']?([A-Za-z0-9._-]{3,64})["']?/gi;
    var hm;
    while ((hm = hostKvRegex.exec(cleaned)) !== null) {
        addHost(hm[1], '', '', null, 'Infected', 'Host referenced in log field');
    }

    // Hashes (SHA256, SHA1, MD5)
    var sha256s = cleaned.match(/\b[a-fA-F0-9]{64}\b/g) || [];
    var sha1s = cleaned.match(/\b[a-fA-F0-9]{40}\b/g) || [];
    var md5s = cleaned.match(/\b[a-fA-F0-9]{32}\b/g) || [];

    // Windows file paths
    var winPaths = cleaned.match(/[A-Za-z]:\\(?:[^\\/:*?"<>|\r\n\s]+\\)*[^\\/:*?"<>|\r\n\s"']+\.(?:exe|dll|ps1|bat|vbs|js|hta|zip|7z|rar|sys|dmp|lnk)/gi) || [];
    for (var wp = 0; wp < winPaths.length; wp++) {
        addMalware(
            winPaths[wp],
            { sha256: sha256s[wp] || '', sha1: sha1s[wp] || '', md5: md5s[wp] || '' },
            result.systems[0] ? result.systems[0].hostname : '',
            primaryTs,
            'Unknown',
            'Suspicious file path extracted from payload'
        );
    }
    for (var sh = 0; sh < sha256s.length; sh++) {
        addMalware('artifact_' + sha256s[sh].slice(0, 8) + '.bin', { sha256: sha256s[sh] }, result.systems[0] ? result.systems[0].hostname : '', primaryTs, 'Unknown', 'SHA-256 indicator from payload');
    }
    if (sha256s.length === 0) {
        for (var mh = 0; mh < md5s.length; mh++) {
            addMalware('artifact_' + md5s[mh].slice(0, 8) + '.bin', { md5: md5s[mh] }, result.systems[0] ? result.systems[0].hostname : '', primaryTs, 'Unknown', 'MD5 indicator from payload');
        }
    }

    // URLs
    var urls = cleaned.match(/https?:\/\/[^\s"'<>)\]]+/gi) || [];
    for (var u = 0; u < urls.length; u++) {
        try {
            var parsedU = urlModule.parse(urls[u]);
            var uHost = parsedU.hostname || '';
            var isIpHost = /^\d{1,3}(?:\.\d{1,3}){3}$/.test(uHost);
            addNet(
                isIpHost ? uHost : '',
                isIpHost ? '' : uHost,
                urls[u],
                parsedU.port || (parsedU.protocol === 'https:' ? 443 : 80),
                'Outbound (->)',
                primaryTs,
                'URL extracted from payload'
            );
        } catch (_) {}
    }

    // IPv4(:Port)
    var ipPortRegex = /\b((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?::(\d{1,5}))?\b/g;
    var ipm;
    while ((ipm = ipPortRegex.exec(cleaned)) !== null) {
        var ipVal = ipm[1];
        var portVal = ipm[2] || '';
        if (/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ipVal)) {
            if (result.systems.length === 0) {
                addHost(ipVal, ipVal, '', 'Server', 'Accessed', 'Internal RFC1918 host');
            }
        }
        addNet(ipVal, '', '', portVal, 'Outbound (->)', primaryTs, 'IPv4 indicator from payload');
    }

    // Domains (non-URL standalone FQDNs)
    var domainRegex = /\b([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+)\b/g;
    var commonExts = { exe: 1, dll: 1, ps1: 1, bat: 1, vbs: 1, sys: 1, log: 1, xml: 1, txt: 1, json: 1, csv: 1, evtx: 1, dmp: 1, zip: 1, local: 1, corp: 1, lan: 1 };
    var dmMatch;
    while ((dmMatch = domainRegex.exec(cleaned)) !== null) {
        var dCand = dmMatch[1].toLowerCase();
        if (/^\d+\.\d+/.test(dCand)) continue;
        var tld = dCand.split('.').pop();
        if (!tld || tld.length < 2 || commonExts[tld]) continue;
        if (/microsoft\.com|windows\.net|schemas\.microsoft\.com/i.test(dCand)) continue;
        addNet('', dCand, '', '', 'Outbound (->)', primaryTs, 'Domain indicator extracted from payload');
    }

    // If no XML events were found, synthesize timeline events from timestamped lines or script commands
    if (result.timeline_events.length === 0) {
        var lines = cleaned.split(/\r?\n/).map(function (l) { return l.trim(); }).filter(Boolean);
        for (var ln = 0; ln < lines.length && result.timeline_events.length < 15; ln++) {
            var line = lines[ln];
            var lineTsMatch = line.match(/(\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)/);
            var isSuspiciousCmd = /(powershell|invoke-webrequest|iwr|irm|rundll32|regsvr32|certutil|mimikatz|lsass|psexec|wmic|schtasks|vssadmin|ntdsutil|curl|wget|-enc)/i.test(line);
            if (lineTsMatch || isSuspiciousCmd) {
                var tsNorm = lineTsMatch ? normalizeTimestampUTC(lineTsMatch[1]) : (primaryTs || new Date().toISOString().slice(0, 19).replace('T', ' '));
                var mitreTag = isSuspiciousCmd ? 'T1059 Command & Scripting Interpreter' : 'T1071 Network / Log Event';
                if (/lsass|mimikatz|sekurlsa/i.test(line)) mitreTag = 'T1003.001 OS Credential Dumping: LSASS';
                else if (/schtasks/i.test(line)) mitreTag = 'T1053.005 Scheduled Task';
                else if (/vssadmin/i.test(line)) mitreTag = 'T1490 Inhibit System Recovery';

                result.timeline_events.push({
                    timestamp_utc: tsNorm,
                    event_type: isSuspiciousCmd ? 'Malware' : 'EventLog',
                    host: result.systems[0] ? result.systems[0].hostname : '',
                    remote_host: result.network_indicators[0] ? (result.network_indicators[0].ip || result.network_indicators[0].domain) : '',
                    direction: result.network_indicators[0] ? '->' : '',
                    user: result.accounts[0] ? ((result.accounts[0].domain ? result.accounts[0].domain + '\\' : '') + result.accounts[0].username) : '',
                    process_command_line: isSuspiciousCmd ? line.slice(0, 300) : '',
                    summary: line.slice(0, 260),
                    mitre_attack: mitreTag,
                    killchain: /lsass|psexec|wmic/i.test(line) ? 'Actions on Obj.' : (isSuspiciousCmd ? 'Exploitation' : 'C2')
                });
            }
        }
    }

    return normalizeExtractedEntities(result);
}

/**
 * Extract structured DFIR entities via configured OpenAI-compatible Local LLM
 * (with optional automatic or explicit heuristic fallback)
 */
function extractPayloadWithLLM(payloadText, config, options) {
    var opts = options || {};
    if (opts.mode === 'heuristic') {
        var heurStarted = Date.now();
        var heurEntities = extractPayloadHeuristic(payloadText);
        return Promise.resolve({
            ok: true,
            source: 'heuristic',
            latencyMs: Date.now() - heurStarted,
            model: 'Offline DFIR Heuristic Engine',
            entities: heurEntities
        });
    }

    var cfg = Object.assign({}, DEFAULT_AI_CONFIG, config || {});
    var base = normalizeBaseEndpoint(cfg.endpoint);
    var chatUrl = base.endsWith('/chat/completions') ? base : (base + '/chat/completions');
    var headers = buildAuthHeaders(cfg.apiKey);

    var reqBody = {
        model: cfg.model || 'llama3.1:8b',
        temperature: typeof cfg.temperature === 'number' ? cfg.temperature : 0.1,
        response_format: { type: 'json_object' },
        messages: [
            { role: 'system', content: DFIR_EXTRACTION_SYSTEM_PROMPT },
            { role: 'user', content: 'Extract all DFIR entities into the required Aurora JSON schema from the following raw forensic artifact:\n\n' + String(payloadText || '') }
        ]
    };

    return httpJsonRequest('POST', chatUrl, headers, reqBody, cfg.timeoutMs || 45000)
        .then(function (res) {
            // Retry without `response_format` if an older local vLLM/OpenAI server rejects response_format
            if (res.statusCode === 400 && /response_format/i.test(res.rawText || '')) {
                delete reqBody.response_format;
                return httpJsonRequest('POST', chatUrl, headers, reqBody, cfg.timeoutMs || 45000);
            }
            return res;
        })
        .then(function (res) {
            if (res.statusCode < 200 || res.statusCode >= 300 || !res.json) {
                throw new Error('LLM Endpoint returned HTTP ' + res.statusCode + ': ' + String(res.rawText || '').slice(0, 220));
            }
            var choice = res.json.choices && res.json.choices[0];
            var content = choice && choice.message && choice.message.content;
            var parsed = parseStructuredJsonFromLLM(content);
            return {
                ok: true,
                source: 'llm',
                latencyMs: res.latencyMs,
                model: res.json.model || cfg.model,
                entities: normalizeExtractedEntities(parsed)
            };
        })
        .catch(function (err) {
            return {
                ok: false,
                source: 'llm',
                error: err && err.message ? err.message : String(err),
                fallbackEntities: extractPayloadHeuristic(payloadText)
            };
        });
}

module.exports = {
    DEFAULT_AI_CONFIG: DEFAULT_AI_CONFIG,
    DFIR_EXTRACTION_SYSTEM_PROMPT: DFIR_EXTRACTION_SYSTEM_PROMPT,
    loadAIConfig: loadAIConfig,
    saveAIConfig: saveAIConfig,
    fetchModels: fetchModels,
    testConnection: testConnection,
    extractPayloadWithLLM: extractPayloadWithLLM,
    extractPayloadHeuristic: extractPayloadHeuristic,
    normalizeExtractedEntities: normalizeExtractedEntities
};
