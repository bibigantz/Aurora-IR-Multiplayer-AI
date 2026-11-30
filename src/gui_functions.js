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
        // Keep Export CSV available even in read-only reference mode!
        g.toolbar.disable('add', 'remove', 'import');
        g.toolbar.enable('export');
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

function getHostType(systems, target_host) {
    for (var i = 0; i < systems.length; i++) {
        if (systems[i].text == target_host) {
            return systems[i].system_type || 'Other';
        }
    }
    return 'Other';
}

function getLateralMovements(data) {
    var nodes = [];
    var edges = [];
    var hosts = [];
    var types = [];

    var tl = data.timeline || [];
    for (var i = 0; i < tl.length; i++) {
        if (!tl[i].event_host || !tl[i].event_source_host) continue;
        if (!tl[i].visual) continue;

        var host1 = tl[i].event_host;
        var idx1 = hosts.indexOf(host1);
        if (idx1 === -1) {
            hosts.push(host1);
            types.push(getHostType(data.systems || [], host1));
            idx1 = hosts.length - 1;
        }

        var host2 = tl[i].event_source_host;
        var idx2 = hosts.indexOf(host2);
        if (idx2 === -1) {
            hosts.push(host2);
            types.push(getHostType(data.systems || [], host2));
            idx2 = hosts.length - 1;
        }

        var source = tl[i].direction === '->' ? idx1 : idx2;
        var destination = tl[i].direction === '->' ? idx2 : idx1;

        var color = '#8E8E93';
        var et = tl[i].event_type;
        if (et === 'EventLog') color = '#34C759';
        else if (et === 'File') color = '#FF9500';
        else if (et === 'Lateral Movement') color = '#00C7BE';
        else if (et === 'Exfil') color = '#AF52DE';
        else if (et === 'Malware') color = '#FF3B30';
        else if (et === 'C2') color = '#5856D6';
        else if (et === 'eMail') color = '#007AFF';

        edges.push({
            from: source,
            to: destination,
            arrows: { enabled: true, type: 'vee', to: { enabled: true } },
            value: 1,
            smooth: 'discrete',
            length: 280,
            color: { color: color },
            title: '<div style="padding:4px 6px;"><b>[' + (et || 'Event') + ']</b> ' + (tl[i].date_time || '') + '<br><small>' + (tl[i].event_data || '') + '</small></div>'
        });
    }

    for (var n = 0; n < hosts.length; n++) {
        nodes.push({
            id: n,
            label: '\n' + hosts[n] + '\n' + getHostIP(data.systems || [], hosts[n]),
            group: types[n]
        });
    }

    return { nodes: nodes, edges: edges };
}

function showLateralMovement(skipSync) {
    if (typeof auroraShowLoadingBar === 'function') auroraShowLoadingBar();
    if (!skipSync) syncAllChanges();
    if (_visNetworkInstance && typeof _visNetworkInstance.destroy === 'function') {
        try { _visNetworkInstance.destroy(); } catch (_) {}
        _visNetworkInstance = null;
    }
    w2ui.main_layout.content('main', '<div style="height:100%;width:100%" id="graph"></div>');

    setTimeout(function () {
        if (active_module_id !== 'lateral') return;
        var data = getLateralMovements(case_data);
        if (data.nodes.length === 0) {
            $('#graph').html(
                '<div style="height:100%;display:flex;flex-direction:column;align-items:center;justify-content:center;color:var(--text-secondary);padding:32px;text-align:center;">' +
                '  <div style="font-size:28px;margin-bottom:8px;">🕸️</div>' +
                '  <h3 style="margin:0 0 6px;color:var(--text-primary);">No Lateral Movement Edges to Plot</h3>' +
                '  <p style="max-width:440px;margin:0;">Populate both <strong>Event System</strong> and <strong>Remote System</strong> on Timeline events with <strong>Visual</strong> checked to render host-to-host lateral pivots.</p>' +
                '</div>'
            );
        } else {
            var container = document.getElementById('graph');
            if (!container) return;
            var options = {
                edges: {},
                nodes: { font: { size: 13, face: '-apple-system, BlinkMacSystemFont, Segoe UI, sans-serif', color: '#1D1D1F' } },
                groups: {
                    'Workstation': { shape: 'icon', icon: { face: 'FontAwesome', code: '\uf109', size: 46, color: '#007AFF' } },
                    'Desktop': { shape: 'icon', icon: { face: 'FontAwesome', code: '\uf109', size: 46, color: '#007AFF' } },
                    'Server': { shape: 'icon', icon: { face: 'FontAwesome', code: '\uf233', size: 46, color: '#5856D6' } },
                    'Domain Controller': { shape: 'icon', icon: { face: 'FontAwesome', code: '\uf233', size: 50, color: '#AF52DE' } },
                    'Cloud / VM': { shape: 'icon', icon: { face: 'FontAwesome', code: '\uf0c2', size: 46, color: '#00C7BE' } },
                    'Networking / Firewall': { shape: 'icon', icon: { face: 'FontAwesome', code: '\uf0e8', size: 46, color: '#FF9500' } },
                    'Networking device': { shape: 'icon', icon: { face: 'FontAwesome', code: '\uf0c2', size: 46, color: '#00C7BE' } },
                    'Identity / SaaS': { shape: 'icon', icon: { face: 'FontAwesome', code: '\uf084', size: 46, color: '#34C759' } },
                    'Other': { shape: 'icon', icon: { face: 'FontAwesome', code: '\uf1e6', size: 46, color: '#8E8E93' } },
                    'Attacker Infra': { shape: 'icon', icon: { face: 'FontAwesome', code: '\uf21b', size: 46, color: '#FF3B30' } }
                }
            };
            _visNetworkInstance = new vis.Network(container, data, options);
        }
        if (typeof auroraHideLoadingBar === 'function') auroraHideLoadingBar();
    }, 20);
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
    w2ui.main_layout.content('main', '<div style="width:100%;height:100%;padding:24px;position:relative;background:#fff;"><canvas id="chart"></canvas></div>');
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
