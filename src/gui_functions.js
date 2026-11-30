/**
 * Aurora IR — GUI Functions, ReadOnly/Editable Grid Control & Visualizations
 */

var ALL_GRIDS = [
    { name: 'grd_timeline', cfg: 'grd_timeline' },
    { name: 'grd_investigated_systems', cfg: 'grd_investigated_systems' },
    { name: 'grd_malware', cfg: 'grd_malware' },
    { name: 'grd_accounts', cfg: 'grd_accounts' },
    { name: 'grd_network', cfg: 'grd_network' },
    { name: 'grd_exfiltration', cfg: 'grd_exfiltration' },
    { name: 'grd_osint', cfg: 'grd_osint' },
    { name: 'grd_systems', cfg: 'grd_systems' },
    { name: 'grd_actions', cfg: 'grd_actions' },
    { name: 'grd_casenotes', cfg: 'grd_casenotes' },
    { name: 'grd_investigators', cfg: 'grd_investigators' },
    { name: 'grd_evidence', cfg: 'grd_evidence' }
];

function setColDropdownItems(grid, field, items) {
    if (!grid || typeof grid.getColumn !== 'function') return;
    var col = grid.getColumn(field);
    if (col && col.editable) col.editable.items = items;
}

function propagateDropdownLookups() {
    if (!lockedByMe) return;
    var inv = case_data.investigators || [];
    var sys = case_data.systems || [];
    var mal = case_data.malware || [];

    setColDropdownItems(w2ui.grd_timeline, 'owner', inv);
    setColDropdownItems(w2ui.grd_timeline, 'event_host', sys);
    setColDropdownItems(w2ui.grd_timeline, 'event_source_host', sys);
    setColDropdownItems(w2ui.grd_timeline, 'direction', case_data.direction);
    setColDropdownItems(w2ui.grd_timeline, 'killchain', case_data.killchain);

    setColDropdownItems(w2ui.grd_investigated_systems, 'analyst', inv);
    setColDropdownItems(w2ui.grd_investigated_systems, 'hostname', sys);

    setColDropdownItems(w2ui.grd_malware, 'hostname', sys);
    setColDropdownItems(w2ui.grd_network, 'malware', mal);

    setColDropdownItems(w2ui.grd_exfiltration, 'stagingsystem', sys);
    setColDropdownItems(w2ui.grd_exfiltration, 'original', sys);
    setColDropdownItems(w2ui.grd_exfiltration, 'exfil_to', sys);

    setColDropdownItems(w2ui.grd_actions, 'owner', inv);
    setColDropdownItems(w2ui.grd_casenotes, 'owner', inv);
    setColDropdownItems(w2ui.grd_evidence, 'provider', inv);
}

/**
 * Set grids to Read-Only Reference Mode (used on `[Master Case]` when Direct Edit is off)
 */
function activateReadOnly() {
    for (var i = 0; i < ALL_GRIDS.length; i++) {
        var g = w2ui[ALL_GRIDS[i].name];
        if (!g) continue;
        // Keep Export CSV & Image viewing available even in read-only reference mode!
        g.toolbar.disable('add', 'remove', 'import');
        g.toolbar.enable('export', 'images');
        deactivate_all_context_items(g.menu);
        writeprotect_grid(g);
        g.refresh();
    }
}

/**
 * Enable inline editing, toolbar buttons & context menus (active in all Analyst Workspaces)
 */
function deactivateReadOnly() {
    for (var i = 0; i < ALL_GRIDS.length; i++) {
        var g = w2ui[ALL_GRIDS[i].name];
        var tpl = config[ALL_GRIDS[i].cfg];
        if (!g || !tpl) continue;
        g.toolbar.enable('add', 'remove', 'import', 'export');
        writeenable_grid(g, tpl);
        activate_all_context_items(g.menu);
    }
    propagateDropdownLookups();
    for (var r = 0; r < ALL_GRIDS.length; r++) {
        if (w2ui[ALL_GRIDS[r].name]) w2ui[ALL_GRIDS[r].name].refresh();
    }
}

////////////////////////
//////// Popups ////////
////////////////////////

function openAboutPopup() {
    var modal = document.getElementById('modal-about-aurora');
    if (modal) {
        var body = document.getElementById('about-modal-body');
        if (body) body.innerHTML = about_content;
        modal.classList.add('open');
        return;
    }
    w2popup.open({ title: 'About Aurora Incident Response', width: 640, height: 380, body: about_content });
}

function closeAboutModal() {
    var modal = document.getElementById('modal-about-aurora');
    if (modal) modal.classList.remove('open');
}

function setCaseConfigTab(tabId) {
    var tabs = ['general', 'misp', 'vt'];
    for (var i = 0; i < tabs.length; i++) {
        var pane = document.getElementById('cfg-pane-' + tabs[i]);
        var btn = document.getElementById('cfg-tab-btn-' + tabs[i]);
        if (pane) pane.style.display = tabs[i] === tabId ? 'block' : 'none';
        if (btn) btn.classList.toggle('active', tabs[i] === tabId);
    }
}

function openCasePopup(initialTab) {
    var canEditCfg = typeof hasUserPermission === 'function' ? hasUserPermission('canEditCaseSettings') : true;
    if (!canEditCfg && typeof requireCaseOwner === 'function' && !requireCaseOwner('modify Case Settings, MISP & VirusTotal', function () { openCasePopup(initialTab); })) {
        return;
    }
    var modal = document.getElementById('modal-case-config');
    if (!modal) return;
    document.getElementById('cfg-case-id').value = master_case_data.case_id || '';
    document.getElementById('cfg-case-client').value = master_case_data.client || '';
    document.getElementById('cfg-case-date').value = master_case_data.start_date || '';
    document.getElementById('cfg-case-summary').value = master_case_data.summary || '';
    document.getElementById('cfg-misp-url').value = master_case_data.mispserver || '';
    document.getElementById('cfg-misp-key').value = master_case_data.mispapikey || '';
    document.getElementById('cfg-misp-event').value = master_case_data.mispeventid || '';
    document.getElementById('cfg-vt-key').value = master_case_data.vtapikey || '';
    document.getElementById('cfg-misp-status').innerHTML = '';
    document.getElementById('cfg-vt-status').innerHTML = '';
    setCaseConfigTab(initialTab || 'general');
    modal.classList.add('open');
}

function closeCaseConfigModal() {
    var modal = document.getElementById('modal-case-config');
    if (modal) modal.classList.remove('open');
}

function saveCaseConfigModal() {
    if (typeof requireCaseOwner === 'function' && !requireCaseOwner('save Case Settings')) {
        return;
    }
    master_case_data.case_id = document.getElementById('cfg-case-id').value.trim() || 'INC-2026-001';
    master_case_data.client = document.getElementById('cfg-case-client').value.trim();
    master_case_data.start_date = document.getElementById('cfg-case-date').value.trim();
    master_case_data.summary = document.getElementById('cfg-case-summary').value.trim();
    master_case_data.mispserver = document.getElementById('cfg-misp-url').value.trim();
    master_case_data.mispapikey = document.getElementById('cfg-misp-key').value.trim();
    master_case_data.mispeventid = document.getElementById('cfg-misp-event').value.trim();
    master_case_data.vtapikey = document.getElementById('cfg-vt-key').value.trim();

    case_data.case_id = master_case_data.case_id;
    case_data.client = master_case_data.client;
    case_data.start_date = master_case_data.start_date;
    case_data.summary = master_case_data.summary;
    case_data.mispserver = master_case_data.mispserver;
    case_data.mispapikey = master_case_data.mispapikey;
    case_data.mispeventid = master_case_data.mispeventid;
    case_data.vtapikey = master_case_data.vtapikey;

    closeCaseConfigModal();
    if (typeof updateMultiplayerChrome === 'function') updateMultiplayerChrome();
    if (active_module_id === 'overview' && typeof renderCaseOverviewDashboard === 'function') {
        renderCaseOverviewDashboard(document.getElementById('custom-view-host'));
    }
    if (typeof scheduleCrashRecoverySave === 'function') scheduleCrashRecoverySave();
    showAuroraToast('Saved Case Details & API Integrations');
}

function openMispAddMalwarePopup(recid) {
    var rec = w2ui.grd_malware.get(recid);
    if (!rec) return;
    var filename = rec.text || '';
    var p = rec.path_on_disk || '';
    var fullpath = p.endsWith('\\') ? (p + filename) : (p ? p + '\\' + filename : filename);
    var hash = rec.md5 || '';
    var notes = rec.notes || '';

    var hashtype = 'md5';
    if (hash.length === 40) hashtype = 'sha1';
    if (hash.length === 64) hashtype = 'sha256';

    var records = [
        { recid: 1, aurora_field_type: 'Filename', misp_field_type: 'filename', value: filename, comment: notes },
        { recid: 2, aurora_field_type: 'Fullpath', misp_field_type: 'filename', value: fullpath, comment: notes },
        { recid: 3, aurora_field_type: 'Hash', misp_field_type: hashtype, value: hash, comment: notes }
    ];

    w2ui.grd_add_misp.records = records;
    w2ui.grd_add_misp.refresh();

    w2popup.open({
        title: 'Export Malware Attributes to MISP',
        width: 580,
        height: 400,
        showMax: true,
        body: '<div id="misp-popup-host" style="width:100%;height:100%;"></div>',
        onOpen: function (event) {
            event.onComplete = function () {
                $('#w2ui-popup #misp-popup-host').w2render('popup_layout');
                w2ui.popup_layout.content('main', w2ui.grd_add_misp);
            };
        },
        onToggle: function (event) {
            event.onComplete = function () { w2ui.popup_layout.resize(); };
        }
    });
}

function openMispAddNetworkPopup(recid) {
    var rec = w2ui.grd_network.get(recid);
    if (!rec) return;
    var domainname = rec.domainname;
    var ip = rec.ip;
    var port = rec.port;
    var notes = rec.context;
    var records = [];

    if (domainname) {
        records.push({ recid: records.length + 1, aurora_field_type: 'Domain Name', misp_field_type: 'domain', value: domainname, comment: notes });
    }
    if (ip) {
        records.push({ recid: records.length + 1, aurora_field_type: 'IP', misp_field_type: 'ip-dst', value: ip, comment: notes });
    }
    if (ip && domainname) {
        records.push({ recid: records.length + 1, aurora_field_type: 'Domain IP', misp_field_type: 'domain|ip', value: domainname + '|' + ip, comment: notes });
    }
    if (ip && port) {
        records.push({ recid: records.length + 1, aurora_field_type: 'IP Port', misp_field_type: 'ip-dst|port', value: ip + '|' + port, comment: notes });
    }

    w2ui.grd_add_misp.records = records;
    w2ui.grd_add_misp.refresh();

    w2popup.open({
        title: 'Export Network Indicators to MISP',
        width: 580,
        height: 400,
        showMax: true,
        body: '<div id="net-misp-popup-host" style="width:100%;height:100%;"></div>',
        onOpen: function (event) {
            event.onComplete = function () {
                $('#w2ui-popup #net-misp-popup-host').w2render('popup_layout');
                w2ui.popup_layout.content('main', w2ui.grd_add_misp);
            };
        },
        onToggle: function (event) {
            event.onComplete = function () { w2ui.popup_layout.resize(); };
        }
    });
}

///////////////////////////////
//////// Timeline View ////////
///////////////////////////////

var _visTimelineInstance = null;
var _visNetworkInstance = null;
var _activityChartInstance = null;

function normalizeVisDate(rawDate) {
    if (!rawDate) return null;
    if (rawDate instanceof Date) return isNaN(rawDate.getTime()) ? null : rawDate;
    var s = String(rawDate).trim();
    if (!s) return null;
    var isoTry = s.replace(/^(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2}(?::\d{2})?)/, '$1T$2');
    var parsed = new Date(isoTry);
    if (!isNaN(parsed.getTime())) return parsed;
    var fallback = new Date(s);
    return isNaN(fallback.getTime()) ? null : fallback;
}

function unwrapFieldText(val) {
    if (val === null || val === undefined) return '';
    if (typeof val === 'object') return val.text || val.name || '';
    return String(val);
}

function timeline2vis(tl) {
    var vis_array = [];
    for (var i = 0; i < tl.length; i++) {
        if (!tl[i].visual) continue;
        var event_data = unwrapFieldText(tl[i].event_data);
        var parsedDate = normalizeVisDate(tl[i].date_time);
        if (!parsedDate) continue;

        var classname = 'misc';
        var et = unwrapFieldText(tl[i].event_type);
        if (et === 'EventLog') classname = 'log';
        else if (et === 'File') classname = 'file';
        else if (et === 'Human') classname = 'human';
        else if (et === 'Engagement') classname = 'engagement';
        else if (et === 'Lateral Movement') classname = 'lateral';
        else if (et === 'Exfil') classname = 'exfil';
        else if (et === 'Tanium Trace') classname = 'tanium';
        else if (et === 'Malware') classname = 'malware';
        else if (et === 'eMail') classname = 'email';
        else if (et === 'C2') classname = 'c2';

        var host = unwrapFieldText(tl[i].event_host) || 'N/A';
        var source_host = unwrapFieldText(tl[i].event_source_host) || 'N/A';
        var dir = unwrapFieldText(tl[i].direction);
        var systems = dir === '<-' ? (host + ' ← ' + source_host) : (dir === '->' ? (host + ' → ' + source_host) : host);
        var event_type = et ? '<b>[' + escapeCellHtml(et) + ']</b> ' : '';

        vis_array.push({
            id: vis_array.length,
            content: event_type + escapeCellHtml(systems) + '<br><small>' + escapeCellHtml(event_data) + '</small>',
            start: parsedDate,
            className: classname
        });
    }
    return vis_array;
}

function showTimelineView(skipSync) {
    if (typeof auroraShowLoadingBar === 'function') auroraShowLoadingBar();
    if (!skipSync) syncAllChanges();
    if (_visTimelineInstance && typeof _visTimelineInstance.destroy === 'function') {
        try { _visTimelineInstance.destroy(); } catch (_) {}
        _visTimelineInstance = null;
    }
    w2ui.main_layout.content('main', '<div style="height:100%;width:100%" id="graph"></div>');
    setTimeout(function () {
        if (active_module_id !== 'vis_timeline') return;
        var data = timeline2vis(case_data.timeline || []);
        if (data.length === 0) {
            $('#graph').html(
                '<div style="height:100%;display:flex;flex-direction:column;align-items:center;justify-content:center;color:var(--text-secondary);padding:32px;text-align:center;">' +
                '  <div style="font-size:28px;margin-bottom:8px;">🕒</div>' +
                '  <h3 style="margin:0 0 6px;color:var(--text-primary);">No Visualizable Timeline Events Yet</h3>' +
                '  <p style="max-width:420px;margin:0;">Check the <strong>Visual</strong> checkbox on events in the Timeline grid (or extract events via <strong>AI Extract</strong>) to plot them interactively here.</p>' +
                '</div>'
            );
        } else {
            var container = document.getElementById('graph');
            if (container) {
                _visTimelineInstance = new vis.Timeline(container, new vis.DataSet(data), { border: false });
            }
        }
        if (typeof auroraHideLoadingBar === 'function') auroraHideLoadingBar();
    }, 20);
}

///////////////////////////////////////
//////// Lateral Movement View ////////
///////////////////////////////////////

function getHostIP(systems, target_host) {
    for (var i = 0; i < systems.length; i++) {
        if (systems[i].text == target_host) {
            return systems[i].ip || 'N/A';
        }
    }
    return 'N/A';
}

var _lateralLayoutMode = 'hierarchical';
var _lateralShowNarrative = true;
var _lateralLastData = null;

function getHostMeta(data, targetHost) {
    var systems = (data && data.systems) || [];
    var inv = (data && data.investigated_systems) || [];
    var mal = (data && data.malware) || [];
    var net = (data && data.network_indicators) || [];

    var ip = '';
    var sysType = 'Internal Asset';
    var os = '';
    for (var i = 0; i < systems.length; i++) {
        if (unwrapFieldText(systems[i].text) === targetHost) {
            ip = systems[i].ip || '';
            sysType = unwrapFieldText(systems[i].system_type) || 'Internal Asset';
            os = systems[i].os || '';
            break;
        }
    }

    var verdict = '';
    var summary = '';
    for (var j = 0; j < inv.length; j++) {
        if (unwrapFieldText(inv[j].hostname) === targetHost) {
            verdict = unwrapFieldText(inv[j].verdict) || '';
            summary = inv[j].summary || '';
            if (!ip && inv[j].ip) ip = inv[j].ip;
            break;
        }
    }

    var malCount = 0;
    for (var m = 0; m < mal.length; m++) {
        if (unwrapFieldText(mal[m].hostname) === targetHost) malCount++;
    }

    var isExternal = /external|attacker|c2/i.test(sysType);
    if (!isExternal) {
        for (var n = 0; n < net.length; n++) {
            if (net[n].ip === targetHost || net[n].domainname === targetHost) {
                isExternal = true;
                break;
            }
        }
    }
    if (!isExternal && /^\d{1,3}(\.\d{1,3}){3}$/.test(targetHost)) {
        if (!/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.)/.test(targetHost)) {
            isExternal = true;
        }
    }

    return {
        ip: ip || (/^\d{1,3}(\.\d{1,3}){3}$/.test(targetHost) ? targetHost : ''),
        system_type: isExternal ? 'External / C2' : sysType,
        os: os,
        verdict: verdict,
        summary: summary,
        malwareCount: malCount,
        isExternal: isExternal
    };
}

function getEdgeStyleForEventType(et) {
    var lower = String(et || '').toLowerCase();
    if (lower.indexOf('malware') !== -1 || lower.indexOf('execution') !== -1) return { color: '#FF3B30', label: et || 'Execution' };
    if (lower.indexOf('lateral') !== -1) return { color: '#FF9500', label: et || 'Lateral Movement' };
    if (lower.indexOf('c2') !== -1) return { color: '#AF52DE', label: et || 'C2' };
    if (lower.indexOf('exfil') !== -1) return { color: '#D70015', label: et || 'Exfiltration' };
    if (lower.indexOf('initial') !== -1 || lower.indexOf('email') !== -1) return { color: '#007AFF', label: et || 'Initial Access' };
    if (lower.indexOf('persist') !== -1) return { color: '#5856D6', label: et || 'Persistence' };
    return { color: '#34C759', label: et || 'Activity' };
}

function getLateralMovements(data) {
    var nodes = [];
    var edges = [];
    var hosts = [];
    var hostMetaMap = {};
    var narrative = [];

    var rawTl = (data && data.timeline) || [];
    var validEvents = [];
    for (var i = 0; i < rawTl.length; i++) {
        var ev = rawTl[i];
        var h1 = unwrapFieldText(ev.event_host).trim();
        var h2 = unwrapFieldText(ev.event_source_host).trim();
        if (!h1 || !h2) continue;
        if (!ev.visual) continue;
        validEvents.push({
            ev: ev,
            h1: h1,
            h2: h2,
            tsObj: normalizeVisDate(ev.date_time),
            tsStr: ev.date_time ? String(ev.date_time) : ''
        });
    }

    // Sort chronologically so management reads Attack Step #1 -> #2 -> #3
    validEvents.sort(function (a, b) {
        var ta = a.tsObj ? a.tsObj.getTime() : 0;
        var tb = b.tsObj ? b.tsObj.getTime() : 0;
        return ta - tb;
    });

    function ensureHostNode(hostName) {
        var idx = hosts.indexOf(hostName);
        if (idx === -1) {
            hosts.push(hostName);
            hostMetaMap[hostName] = getHostMeta(data, hostName);
            idx = hosts.length - 1;
        }
        return idx;
    }

    var isDarkTheme = false;
    try {
        isDarkTheme = !!(document.documentElement && document.documentElement.getAttribute('data-theme') === 'dark');
    } catch (_) {}

    var patientZero = '';

    for (var k = 0; k < validEvents.length; k++) {
        var item = validEvents[k];
        var evObj = item.ev;
        var idx1 = ensureHostNode(item.h1);
        var idx2 = ensureHostNode(item.h2);

        var dir = unwrapFieldText(evObj.direction);
        var sourceIdx = dir === '->' ? idx1 : idx2;
        var destIdx = dir === '->' ? idx2 : idx1;
        var srcName = hosts[sourceIdx];
        var dstName = hosts[destIdx];

        if (!patientZero) {
            if (!hostMetaMap[dstName].isExternal) patientZero = dstName;
            else if (!hostMetaMap[srcName].isExternal) patientZero = srcName;
        }

        var etRaw = unwrapFieldText(evObj.event_type) || 'Event';
        var style = getEdgeStyleForEventType(etRaw);
        var hopNum = k + 1;
        var evText = unwrapFieldText(evObj.event_data) || '';

        edges.push({
            id: 'hop_' + hopNum,
            from: sourceIdx,
            to: destIdx,
            label: '#' + hopNum + ' ' + style.label,
            arrows: { to: { enabled: true, scaleFactor: 0.9 } },
            width: 2.5,
            smooth: { enabled: true, type: 'curvedCW', roundness: 0.24 },
            color: { color: style.color, highlight: style.color, hover: style.color },
            font: {
                size: 11,
                face: '-apple-system, BlinkMacSystemFont, Segoe UI, sans-serif',
                color: isDarkTheme ? '#F5F5F7' : '#1D1D1F',
                background: isDarkTheme ? 'rgba(26,26,30,0.92)' : 'rgba(255,255,255,0.92)',
                strokeWidth: 0,
                align: 'top'
            },
            title: '<div style="padding:6px 8px;max-width:300px;font-family:-apple-system,Segoe UI,sans-serif;">' +
                '<div style="font-weight:700;color:' + style.color + ';margin-bottom:3px;">Step #' + hopNum + ' — ' + escapeCellHtml(etRaw) + '</div>' +
                '<div style="font-size:11px;color:#555;margin-bottom:4px;">' + escapeCellHtml(item.tsStr || 'N/A') + ' • ' + escapeCellHtml(srcName) + ' → ' + escapeCellHtml(dstName) + '</div>' +
                '<div style="font-size:12px;color:#111;">' + escapeCellHtml(evText) + '</div></div>'
        });

        narrative.push({
            hop: hopNum,
            fromId: sourceIdx,
            toId: destIdx,
            srcName: srcName,
            dstName: dstName,
            time: item.tsStr,
            eventType: etRaw,
            color: style.color,
            summary: evText
        });
    }

    var compromisedCount = 0;
    var externalCount = 0;

    for (var n = 0; n < hosts.length; n++) {
        var hName = hosts[n];
        var meta = hostMetaMap[hName];
        var isP0 = (hName === patientZero);
        var vLower = (meta.verdict || '').toLowerCase();
        var isCompromised = (vLower === 'infected' || vLower === 'compromised');
        var isAccessed = (vLower === 'accessed' || vLower === 'suspicious');

        if (meta.isExternal) externalCount++;
        else if (isCompromised || meta.malwareCount > 0) compromisedCount++;

        var bgCol = isDarkTheme ? '#1C2533' : '#F2F8FF';
        var borderCol = isDarkTheme ? '#0A84FF' : '#007AFF';
        var statusTag = meta.verdict ? ('● ' + meta.verdict.toUpperCase()) : '● MONITORED';

        if (meta.isExternal) {
            bgCol = isDarkTheme ? '#2B1F36' : '#FAF2FF';
            borderCol = isDarkTheme ? '#BF5AF2' : '#AF52DE';
            statusTag = '⚠ EXTERNAL / C2';
        } else if (isCompromised || meta.malwareCount > 0) {
            bgCol = isDarkTheme ? '#331E20' : '#FFF2F2';
            borderCol = isDarkTheme ? '#FF453A' : '#FF3B30';
            statusTag = '● ' + (meta.verdict ? meta.verdict.toUpperCase() : 'INFECTED');
        } else if (isAccessed) {
            bgCol = isDarkTheme ? '#33281A' : '#FFF8EE';
            borderCol = isDarkTheme ? '#FF9F0A' : '#FF9500';
            statusTag = '● ' + meta.verdict.toUpperCase();
        }

        if (isP0 && !meta.isExternal) {
            statusTag = '★ ENTRY POINT  •  ' + statusTag;
        }
        if (meta.malwareCount > 0) {
            statusTag += '  •  ' + meta.malwareCount + ' Malware';
        }

        var subLine = [meta.ip, meta.system_type].filter(Boolean).join(' • ');
        var cardLabel = '<b>' + hName + '</b>\n' + (subLine ? subLine + '\n' : '') + statusTag;

        nodes.push({
            id: n,
            hostName: hName,
            meta: meta,
            label: cardLabel,
            shape: 'box',
            margin: { top: 10, right: 14, bottom: 10, left: 14 },
            borderWidth: isCompromised || meta.isExternal ? 2.5 : 1.8,
            borderWidthSelected: 3.5,
            shapeProperties: { borderRadius: 10 },
            color: {
                background: bgCol,
                border: borderCol,
                highlight: { background: isDarkTheme ? '#2C2C34' : '#FFFFFF', border: '#0A84FF' },
                hover: { background: isDarkTheme ? '#2C2C34' : '#FFFFFF', border: borderCol }
            },
            font: {
                multi: true,
                size: 12,
                face: '-apple-system, BlinkMacSystemFont, Segoe UI, sans-serif',
                color: isDarkTheme ? '#E5E5EA' : '#1D1D1F',
                bold: { size: 14, color: isDarkTheme ? '#FFFFFF' : '#111111', face: '-apple-system, BlinkMacSystemFont, Segoe UI, sans-serif' }
            },
            shadow: { enabled: true, color: isDarkTheme ? 'rgba(0,0,0,0.45)' : 'rgba(0,0,0,0.08)', size: 10, x: 0, y: 3 }
        });
    }

    return {
        nodes: nodes,
        edges: edges,
        narrative: narrative,
        stats: {
            totalHosts: hosts.length,
            compromisedCount: compromisedCount,
            externalCount: externalCount,
            hopCount: edges.length,
            patientZero: patientZero || '—',
            timeStart: validEvents.length ? validEvents[0].tsStr : '',
            timeEnd: validEvents.length ? validEvents[validEvents.length - 1].tsStr : ''
        }
    };
}

window.setLateralLayoutMode = function (mode) {
    _lateralLayoutMode = mode === 'cluster' ? 'cluster' : 'hierarchical';
    showLateralMovement(true);
};

window.fitLateralGraph = function () {
    if (_visNetworkInstance && typeof _visNetworkInstance.fit === 'function') {
        _visNetworkInstance.fit({ animation: { duration: 350, easingFunction: 'easeInOutQuad' } });
    }
};

window.toggleLateralNarrative = function () {
    _lateralShowNarrative = !_lateralShowNarrative;
    var pane = document.getElementById('lat-narrative-pane');
    if (pane) pane.classList.toggle('hidden', !_lateralShowNarrative);
    setTimeout(function () { window.fitLateralGraph(); }, 100);
};

window.focusLateralHop = function (fromId, toId) {
    if (!_visNetworkInstance) return;
    try {
        _visNetworkInstance.selectNodes([fromId, toId], false);
        _visNetworkInstance.fit({ nodes: [fromId, toId], animation: { duration: 350, easingFunction: 'easeInOutQuad' } });
    } catch (_) {}
};

window.exportLateralMapPng = function () {
    var netCanvas = document.querySelector('#lat-graph-canvas canvas');
    if (!netCanvas) {
        if (typeof showAuroraToast === 'function') showAuroraToast('No attack map canvas available to export');
        return;
    }
    try {
        var pad = 28;
        var headH = 86;
        var footH = 44;
        var outCanvas = document.createElement('canvas');
        outCanvas.width = Math.max(netCanvas.width + pad * 2, 1200);
        outCanvas.height = netCanvas.height + headH + footH + pad;
        var ctx = outCanvas.getContext('2d');

        // Clean executive white slide background
        ctx.fillStyle = '#FFFFFF';
        ctx.fillRect(0, 0, outCanvas.width, outCanvas.height);

        // Header banner
        ctx.fillStyle = '#0B2545';
        ctx.fillRect(0, 0, outCanvas.width, headH);
        ctx.fillStyle = '#FFFFFF';
        ctx.font = 'bold 22px -apple-system, Segoe UI, sans-serif';
        var cid = (master_case_data && master_case_data.case_id) || 'INC-CASE';
        var client = (master_case_data && master_case_data.client) ? ('  |  ' + master_case_data.client) : '';
        ctx.fillText('Executive Attack Path & Lateral Movement Map — ' + cid + client, pad, 36);

        var st = (_lateralLastData && _lateralLastData.stats) || {};
        ctx.fillStyle = '#C7DDF7';
        ctx.font = '14px -apple-system, Segoe UI, sans-serif';
        var subMeta = 'Compromised Hosts: ' + (st.compromisedCount || 0) +
            '   •   External/C2 Nodes: ' + (st.externalCount || 0) +
            '   •   Attack Hops: ' + (st.hopCount || 0) +
            '   •   Entry Point: ' + (st.patientZero || 'N/A') +
            (st.timeStart ? ('   •   Window: ' + st.timeStart + ' → ' + st.timeEnd) : '');
        ctx.fillText(subMeta, pad, 64);

        // Draw network graph canvas
        ctx.drawImage(netCanvas, pad, headH + 10);

        // Footer legend
        var fy = outCanvas.height - footH;
        ctx.fillStyle = '#F5F7FA';
        ctx.fillRect(0, fy, outCanvas.width, footH);
        ctx.fillStyle = '#333333';
        ctx.font = '13px -apple-system, Segoe UI, sans-serif';
        ctx.fillText('Legend:  [Red] Infected / Malware    [Purple] External C2    [Orange] Lateral Movement / Accessed    [Blue] Initial Access / Internal Asset    •    Generated by Aurora IR', pad, fy + 26);

        var dataUrl = outCanvas.toDataURL('image/png');
        var base64Data = dataUrl.replace(/^data:image\/png;base64,/, '');

        try {
            var remote = require('electron').remote;
            var chosen = normalizeDialogPath(remote.dialog.showSaveDialog({
                title: 'Export Executive Attack Map (PNG)',
                defaultPath: cid + '_Lateral_Movement_Map.png',
                filters: [{ name: 'PNG Image', extensions: ['png'] }]
            }));
            if (chosen) {
                require('fs').writeFileSync(chosen, Buffer.from(base64Data, 'base64'));
                showAuroraToast('Exported slide-ready PNG: ' + require('path').basename(chosen));
            }
        } catch (_) {
            var a = document.createElement('a');
            a.href = dataUrl;
            a.download = cid + '_Lateral_Movement_Map.png';
            a.click();
            showAuroraToast('Downloaded slide-ready Attack Map PNG');
        }
    } catch (err) {
        console.error('PNG Export error:', err);
        showAuroraToast('Could not export PNG: ' + err.message);
    }
};

function showLateralMovement(skipSync) {
    if (typeof auroraShowLoadingBar === 'function') auroraShowLoadingBar();
    if (!skipSync) syncAllChanges();
    if (_visNetworkInstance && typeof _visNetworkInstance.destroy === 'function') {
        try { _visNetworkInstance.destroy(); } catch (_) {}
        _visNetworkInstance = null;
    }

    var data = getLateralMovements(case_data);
    _lateralLastData = data;
    var st = data.stats;
    var cid = (master_case_data && master_case_data.case_id) || 'Active Case';
    var clientStr = (master_case_data && master_case_data.client) ? (' • ' + escapeCellHtml(master_case_data.client)) : '';
    var winStr = st.timeStart ? (' • Attack Window: ' + escapeCellHtml(st.timeStart) + ' → ' + escapeCellHtml(st.timeEnd)) : '';

    var narrativeHtml = '';
    for (var i = 0; i < data.narrative.length; i++) {
        var h = data.narrative[i];
        narrativeHtml +=
            '<div class="lat-hop-card" onclick="focusLateralHop(' + h.fromId + ',' + h.toId + ')">' +
            '  <div class="lat-hop-top">' +
            '    <div><span class="lat-hop-num" style="background:' + h.color + ';">#' + h.hop + '</span><span style="font-size:11.5px;font-weight:700;color:' + h.color + ';">' + escapeCellHtml(h.eventType) + '</span></div>' +
            '    <span class="mono-cell" style="font-size:10.5px;color:var(--text-tertiary);">' + escapeCellHtml(h.time || '') + '</span>' +
            '  </div>' +
            '  <div class="lat-hop-path mono-cell">' + escapeCellHtml(h.srcName) + ' → ' + escapeCellHtml(h.dstName) + '</div>' +
            '  <div class="lat-hop-desc">' + escapeCellHtml(h.summary || 'No summary provided') + '</div>' +
            '</div>';
    }

    var shellHtml =
        '<div class="lat-exec-shell">' +
        '  <div class="lat-exec-header">' +
        '    <div class="lat-exec-title-group">' +
        '      <div class="lat-exec-title-row">' +
        '        <h2 class="lat-exec-title">Executive Attack Path &amp; Lateral Movement Map</h2>' +
        '        <span class="hig-pill hig-pill-blue mono-cell" style="margin-left:10px;">' + escapeCellHtml(cid) + '</span>' +
        '      </div>' +
        '      <div class="lat-exec-subtitle">Chronological blast-radius view for management briefings &amp; IR war rooms' + clientStr + winStr + '</div>' +
        '    </div>' +
        '    <div style="display:flex;align-items:center;">' +
        '      <div class="hig-segmented" style="margin-right:8px;">' +
        '        <button type="button" class="hig-seg-btn ' + (_lateralLayoutMode === 'hierarchical' ? 'active' : '') + '" onclick="setLateralLayoutMode(\'hierarchical\')">Attack Flow (L→R)</button>' +
        '        <button type="button" class="hig-seg-btn ' + (_lateralLayoutMode === 'cluster' ? 'active' : '') + '" onclick="setLateralLayoutMode(\'cluster\')">Topology Map</button>' +
        '      </div>' +
        '      <button type="button" class="hig-btn" style="margin-right:6px;" onclick="fitLateralGraph()" title="Fit entire attack map to screen"><i class="fa fa-compress-arrows-alt"></i> Fit</button>' +
        '      <button type="button" class="hig-btn" style="margin-right:6px;" onclick="toggleLateralNarrative()" title="Show or hide Step-by-Step Attack Narrative"><i class="fa fa-list-ol"></i> Narrative</button>' +
        '      <button type="button" class="hig-btn hig-btn-primary" onclick="exportLateralMapPng()" title="Save slide-ready PNG with executive header &amp; legend"><i class="fa fa-camera"></i> Export Slide PNG</button>' +
        '    </div>' +
        '  </div>' +
        '  <div class="lat-kpi-strip">' +
        '    <span class="lat-kpi-chip"><span class="kpi-dot" style="background:#FF3B30;"></span>Compromised Hosts: ' + st.compromisedCount + '</span>' +
        '    <span class="lat-kpi-chip"><span class="kpi-dot" style="background:#AF52DE;"></span>External / C2 Nodes: ' + st.externalCount + '</span>' +
        '    <span class="lat-kpi-chip"><span class="kpi-dot" style="background:#FF9500;"></span>Attack Hops: ' + st.hopCount + '</span>' +
        '    <span class="lat-kpi-chip"><span class="kpi-dot" style="background:#007AFF;"></span>Entry Point: <span class="mono-cell" style="margin-left:4px;">' + escapeCellHtml(st.patientZero) + '</span></span>' +
        '  </div>' +
        '  <div class="lat-exec-body">' +
        '    <div class="lat-canvas-wrap">' +
        '      <div id="lat-graph-canvas"></div>' +
        '      <div id="lat-node-float-bar" class="lat-node-float-bar"></div>' +
        '    </div>' +
        '    <aside id="lat-narrative-pane" class="lat-narrative-pane ' + (_lateralShowNarrative ? '' : 'hidden') + '">' +
        '      <div class="lat-narrative-head"><span>Attack Narrative (' + data.narrative.length + ' Steps)</span><span style="font-weight:500;font-size:10.5px;text-transform:none;">Click step to focus</span></div>' +
        '      <div class="lat-narrative-list">' + (narrativeHtml || '<div style="padding:20px;text-align:center;color:var(--text-tertiary);font-size:12px;">No lateral hops logged yet.</div>') + '</div>' +
        '    </aside>' +
        '  </div>' +
        '  <div class="lat-legend-bar">' +
        '    <div class="lat-legend-items">' +
        '      <span class="lat-legend-item"><span class="lat-legend-swatch" style="background:#FF3B30;"></span>Infected / Malware</span>' +
        '      <span class="lat-legend-item"><span class="lat-legend-swatch" style="background:#AF52DE;"></span>External C2 / Attacker</span>' +
        '      <span class="lat-legend-item"><span class="lat-legend-swatch" style="background:#FF9500;"></span>Lateral Movement / Accessed</span>' +
        '      <span class="lat-legend-item"><span class="lat-legend-swatch" style="background:#007AFF;"></span>Initial Access / Internal Asset</span>' +
        '    </div>' +
        '    <span>Click any host card to inspect full Host Dossier • Drag to arrange for slides</span>' +
        '  </div>' +
        '</div>';

    w2ui.main_layout.content('main', shellHtml);

    setTimeout(function () {
        if (active_module_id !== 'lateral') return;
        var container = document.getElementById('lat-graph-canvas');
        if (!container) return;

        if (data.nodes.length === 0) {
            container.innerHTML =
                '<div style="height:100%;display:flex;flex-direction:column;align-items:center;justify-content:center;color:var(--text-secondary);padding:32px;text-align:center;">' +
                '  <div style="font-size:32px;margin-bottom:10px;">🗺️</div>' +
                '  <h3 style="margin:0 0 6px;color:var(--text-primary);">No Lateral Movement Paths to Plot Yet</h3>' +
                '  <p style="max-width:440px;margin:0 0 14px;">Add Timeline events with both <strong>Event System</strong> and <strong>Remote System</strong> populated (with <strong>Visual ✓</strong> checked) to build the executive attack map.</p>' +
                '  <button type="button" class="hig-btn hig-btn-primary" onclick="selectModule(\'timeline\')">Go to Timeline</button>' +
                '</div>';
        } else {
            var layoutOpt = _lateralLayoutMode === 'hierarchical'
                ? {
                    hierarchical: {
                        enabled: true,
                        direction: 'LR',
                        sortMethod: 'directed',
                        levelSeparation: 300,
                        nodeSpacing: 155,
                        treeSpacing: 180
                    }
                }
                : { improvedLayout: true };

            var options = {
                layout: layoutOpt,
                physics: _lateralLayoutMode === 'hierarchical'
                    ? { enabled: false }
                    : { enabled: true, barnesHut: { gravitationalConstant: -4500, springLength: 230, springConstant: 0.04 }, stabilization: { iterations: 120 } },
                interaction: { hover: true, tooltipDelay: 120, navigationButtons: false, zoomView: true },
                edges: { selectionWidth: 2 },
                nodes: { widthConstraint: { minimum: 160, maximum: 240 } }
            };

            _visNetworkInstance = new vis.Network(container, { nodes: data.nodes, edges: data.edges }, options);

            if (typeof _visNetworkInstance.on === 'function') {
                _visNetworkInstance.on('selectNode', function (params) {
                    var nid = params.nodes && params.nodes[0];
                    var nodeObj = data.nodes.find(function (nd) { return nd.id === nid; });
                    var bar = document.getElementById('lat-node-float-bar');
                    if (nodeObj && bar) {
                        bar.innerHTML =
                            '<strong class="mono-cell" style="margin-right:8px;">' + escapeCellHtml(nodeObj.hostName) + '</strong>' +
                            '<span style="color:var(--text-secondary);margin-right:10px;">' + escapeCellHtml(nodeObj.meta.ip || nodeObj.meta.system_type) + '</span>' +
                            '<button type="button" class="hig-btn hig-btn-primary" style="height:24px;font-size:11.5px;padding:0 10px;" onclick="openEntityDossier(\'' + escapeCellHtml(nodeObj.hostName).replace(/'/g, "\\'") + '\')">Open Host Dossier →</button>';
                        bar.style.display = 'flex';
                    }
                });
                _visNetworkInstance.on('deselectNode', function () {
                    var bar = document.getElementById('lat-node-float-bar');
                    if (bar) bar.style.display = 'none';
                });
                _visNetworkInstance.on('doubleClick', function (params) {
                    var nid = params.nodes && params.nodes[0];
                    var nodeObj = data.nodes.find(function (nd) { return nd.id === nid; });
                    if (nodeObj && typeof openEntityDossier === 'function') {
                        openEntityDossier(nodeObj.hostName);
                    }
                });
            }

            setTimeout(function () { window.fitLateralGraph(); }, 80);
        }
        if (typeof auroraHideLoadingBar === 'function') auroraHideLoadingBar();
    }, 25);
}

///////////////////////////////
//////// Activity Plot ////////
///////////////////////////////

timeseries_labels = [
    '00:00-01:00', '01:00-02:00', '02:00-03:00', '03:00-04:00', '04:00-05:00', '05:00-06:00',
    '06:00-07:00', '07:00-08:00', '08:00-09:00', '09:00-10:00', '10:00-11:00', '11:00-12:00',
    '12:00-13:00', '13:00-14:00', '14:00-15:00', '15:00-16:00', '16:00-17:00', '17:00-18:00',
    '18:00-19:00', '19:00-20:00', '20:00-21:00', '21:00-22:00', '22:00-23:00', '23:00-24:00'
];

function getActivity(tl) {
    var buckets = new Array(24).fill(0);
    for (var i = 0; i < tl.length; i++) {
        if (tl[i].event_type === 'Engagement' || tl[i].event_type === 'Engagement Management') continue;
        var date = new Date(tl[i].date_time);
        var hour = date.getHours();
        if (!isNaN(hour) && hour >= 0 && hour < 24) {
            buckets[hour]++;
        }
    }
    return buckets;
}

function showActivityPlot(skipSync) {
    if (typeof auroraShowLoadingBar === 'function') auroraShowLoadingBar();
    if (!skipSync) syncAllChanges();
    if (_activityChartInstance && typeof _activityChartInstance.destroy === 'function') {
        try { _activityChartInstance.destroy(); } catch (_) {}
        _activityChartInstance = null;
    }
    w2ui.main_layout.content('main', '<div style="width:100%;height:100%;padding:24px;position:relative;background:var(--bg-elevated);"><canvas id="chart"></canvas></div>');
    setTimeout(function () {
        if (active_module_id !== 'activity') return;
        var chart = document.getElementById('chart');
        if (!chart) return;
        var data = getActivity(case_data.timeline || []);
        _activityChartInstance = new Chart(chart, {
            type: 'bar',
            data: {
                labels: timeseries_labels,
                datasets: [{
                    label: 'Threat Actor Activity Distribution (UTC Hour of Day)',
                    data: data,
                    backgroundColor: 'rgba(0, 122, 255, 0.22)',
                    borderColor: '#007AFF',
                    borderWidth: 1.5
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                scales: {
                    yAxes: [{ ticks: { beginAtZero: true, stepSize: 1 } }]
                }
            }
        });
        if (typeof auroraHideLoadingBar === 'function') auroraHideLoadingBar();
    }, 20);
}

//////////////////////////////////////
//////// Import GUI Functions ////////
//////////////////////////////////////

function openImportPopup(fields, content, import_fieldset) {
    var records = [];
    firstline = CSVtoArrayEasy(content[0]);
    for (var i = 0; i < fields.length; i++) {
        records.push({ recid: records.length + 1, csv: '', grid: fields[i], fieldname: import_fieldset[i] });
    }
    w2ui.grd_import_mapping.getColumn('csv').editable.items = CSVtoArray(content[0]);
    w2ui.grd_import_mapping.records = records;
    w2ui.grd_import_mapping.refresh();

    w2popup.open({
        title: 'CSV Field Mapping',
        width: 580,
        height: 420,
        showMax: true,
        body: '<div id="csv-popup-host" style="width:100%;height:100%;"></div>',
        onOpen: function (event) {
            event.onComplete = function () {
                $('#w2ui-popup #csv-popup-host').w2render('popup_layout');
                w2ui.popup_layout.content('main', w2ui.grd_import_mapping);
            };
        },
        onToggle: function (event) {
            event.onComplete = function () { w2ui.popup_layout.resize(); };
        }
    });
}

//////////////////////////////////
//////// Helper Functions ////////
//////////////////////////////////

function writeprotect_grid(grid) {
    for (var i = 0; i < grid.columns.length; i++) {
        grid.columns[i].editable = null;
    }
    grid.refresh();
}

function writeenable_grid(grid, template) {
    for (var i = 0; i < grid.columns.length; i++) {
        if (template.columns[i] && template.columns[i].editable) {
            grid.columns[i].editable = JSON.parse(JSON.stringify(template.columns[i].editable));
        } else {
            grid.columns[i].editable = null;
        }
    }
    grid.refresh();
}

function deactivate_all_context_items(menu) {
    if (!menu) return;
    for (var i = 0; i < menu.length; i++) menu[i].disabled = true;
}

function activate_all_context_items(menu) {
    if (!menu) return;
    for (var i = 0; i < menu.length; i++) menu[i].disabled = false;
}
