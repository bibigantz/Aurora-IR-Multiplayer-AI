/**
 * Aurora IR — Responder Powertools (`responder_powertools.js`)
 *
 * Implements the 6 high-impact DFIR responder accelerators:
 *   1. Live Case Overview Dashboard (`overview`) with interactive KPIs & live task completion
 *   2. 1-Click SitRep Briefing Generator (Hebrew RTL & English LTR + Clipboard & HTML Report export)
 *   3. 1-Click Containment & Blocklist Exporter (Firewall EDL, Defanged IOCs, EDR Hashes, AD Accounts)
 *   4. Single-Line Quick-Add Bar + Auto-Host Creation + Paste Table Rows from Excel/SIEM
 *   5. New Case Modal with customizable IR Playbook Scenario Templates
 *   6. Click-to-Pivot Host / Entity Dossier Drawer across all case tables
 *
 * Strictly ES2018 compatible for Electron 4 (Chromium 69 / Node 10) and Node 24+.
 */

(function () {
    'use strict';

    var _sitrepLang = 'he';
    var _sitrepScope = 'all'; // 'all' | 'since_last' | 'since_time'
    var _sitrepCustomSinceMs = 0;
    var _blocklistMode = 'fw_raw';
    var _selectedNewCaseTplIdx = -1; // -1 = Blank Case

    function esc(str) {
        if (str === null || str === undefined) return '';
        return String(str)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;');
    }

    function copyTextToClipboard(text) {
        try {
            var electron = require('electron');
            if (electron && electron.clipboard) {
                electron.clipboard.writeText(String(text || ''));
                return true;
            }
        } catch (_) {}
        var ta = document.createElement('textarea');
        ta.value = String(text || '');
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        document.body.removeChild(ta);
        return true;
    }

    /**
     * Auto-register any new hostname into `grd_systems` so analysts never have to switch tabs first
     */
    window.ensureHostInSystemsInventory = function (hostname, ip, role) {
        var clean = String(hostname || '').trim();
        if (!clean || clean === '-' || clean.toLowerCase() === 'n/a') return;
        // Skip pure external IPs unless no systems exist
        var sysGrid = w2ui.grd_systems;
        if (!sysGrid) return;
        sysGrid.save();
        var exists = (sysGrid.records || []).some(function (r) {
            return r && String(r.text || '').toLowerCase() === clean.toLowerCase();
        });
        if (!exists) {
            var inferredRole = role || (/dc|ad/i.test(clean) ? 'Domain Controller' : (/srv|sql|web|exch|prd|app/i.test(clean) ? 'Server' : 'Workstation'));
            sysGrid.add(createStampedRecord(sysGrid, {
                text: clean,
                ip: ip || '',
                system_type: inferredRole,
                os: '',
                owner: getActiveAnalystProfile().callsign,
                description: 'Auto-linked from investigation entry'
            }));
            propagateDropdownLookups();
        }
    };

    /* ======================================================================
       1. Live Case Overview Dashboard (`overview`)
       ====================================================================== */

    window.renderCaseOverviewDashboard = function (container) {
        if (!container) return;

        var tl = case_data.timeline || [];
        var invSys = case_data.investigated_systems || [];
        var mal = case_data.malware || [];
        var acc = case_data.compromised_accounts || [];
        var net = case_data.network_indicators || [];
        var acts = case_data.actions || [];
        var sysInv = case_data.systems || [];

        var infectedHosts = invSys.filter(function (h) {
            var v = String(h.verdict || '').toLowerCase();
            return v === 'infected' || v === 'accessed';
        });
        var openTasks = acts.filter(function (a) {
            var s = String(a.status || '').toLowerCase();
            return s !== 'completed' && s !== 'closed' && s !== 'rejected';
        });
        var completedTasksCount = acts.length - openTasks.length;
        var pctDone = acts.length > 0 ? Math.round((completedTasksCount / acts.length) * 100) : 0;

        // Compute timeline window (Patient Zero -> Latest)
        var validTimes = tl.map(function (e) { return e.date_time; }).filter(Boolean).sort();
        var firstSeen = validTimes.length > 0 ? validTimes[0] : '—';
        var lastSeen = validTimes.length > 0 ? validTimes[validTimes.length - 1] : '—';

        // Aggregate unique hosts mentioned across case for quick Dossier clicking
        var hostCounts = {};
        for (var s = 0; s < sysInv.length; s++) {
            if (sysInv[s].text) hostCounts[sysInv[s].text] = (hostCounts[sysInv[s].text] || 0) + 1;
        }
        for (var is = 0; is < invSys.length; is++) {
            if (invSys[is].hostname) hostCounts[invSys[is].hostname] = (hostCounts[invSys[is].hostname] || 0) + 2;
        }
        for (var t = 0; t < tl.length; t++) {
            if (tl[t].event_host) hostCounts[tl[t].event_host] = (hostCounts[tl[t].event_host] || 0) + 1;
        }
        var topHosts = Object.keys(hostCounts).sort(function (a, b) { return hostCounts[b] - hostCounts[a]; }).slice(0, 12);

        var hostPillsHtml = topHosts.length > 0
            ? topHosts.map(function (hName) {
                var invMatch = invSys.find(function (x) { return x && x.hostname === hName; });
                var pillCls = invMatch && String(invMatch.verdict || '').toLowerCase() === 'infected' ? 'hig-pill-red' : 'hig-pill-blue';
                return '<button type="button" class="hig-btn" style="height:28px;margin:0 6px 6px 0;" onclick="openEntityDossier(\'' + esc(hName.replace(/'/g, "\\'")) + '\')">' +
                    '<span class="hig-pill ' + pillCls + '" style="padding:0 6px;font-size:10px;">Host</span>' +
                    '<span class="mono-cell">' + esc(hName) + '</span>' +
                    '</button>';
            }).join('')
            : '<div style="color:var(--text-tertiary);font-size:12.5px;">No hosts logged yet. Use <strong>AI Extract</strong> or add events in Timeline — hosts link automatically!</div>';

        var openTasksHtml = openTasks.length > 0
            ? openTasks.slice(0, 8).map(function (tk) {
                return '<div style="display:flex;align-items:center;justify-content:space-between;padding:8px 10px;border-bottom:var(--border-subtle);">' +
                    '<label style="display:flex;align-items:center;cursor:pointer;flex:1;min-width:0;">' +
                    '  <input type="checkbox" style="margin-right:9px;" onchange="completeActionItemFromOverview(\'' + esc(tk.record_id || '') + '\', ' + Number(tk.recid) + ')">' +
                    '  <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:12.5px;">' + esc(tk.task) + '</span>' +
                    '</label>' +
                    '<span class="hig-pill hig-pill-amber" style="margin-left:8px;">' + esc(tk.task_type || tk.status || 'Open') + '</span>' +
                    '</div>';
            }).join('')
            : '<div style="padding:18px;text-align:center;color:var(--text-tertiary);font-size:12.5px;">' +
              (acts.length === 0
                  ? 'No action items yet. Click <strong>Load IR Playbook</strong> above to populate a Ransomware, BEC, or AD checklist!'
                  : 'All ' + acts.length + ' action items completed! ✓') +
              '</div>';

        var recentTlHtml = tl.length > 0
            ? tl.slice(-6).reverse().map(function (ev) {
                return '<div style="display:grid;grid-template-columns:138px 110px 1fr;gap:8px;padding:7px 10px;border-bottom:var(--border-subtle);align-items:center;font-size:12px;">' +
                    '<span class="mono-cell" style="color:var(--text-secondary);">' + esc(ev.date_time || '') + '</span>' +
                    '<span class="mono-cell" style="font-weight:600;cursor:pointer;color:var(--accent-blue);" onclick="if(\'' + esc((ev.event_host || '').replace(/'/g, "\\'")) + '\') openEntityDossier(\'' + esc((ev.event_host || '').replace(/'/g, "\\'")) + '\')">' + esc(ev.event_host || '—') + '</span>' +
                    '<span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">' + esc(ev.event_data || '') + '</span>' +
                    '</div>';
            }).join('')
            : '<div style="padding:18px;text-align:center;color:var(--text-tertiary);font-size:12.5px;">Timeline is empty. Paste logs via <strong>AI Extract</strong> or add your first event.</div>';

        var _btnL = typeof getStudioButtonLabel === 'function' ? getStudioButtonLabel : function (_k, fb) { return fb; };
        var html = '<div class="help-page-wrap" style="max-width:1160px;">' +
            /* Hero Case Bar */
            '<div class="help-hero" style="padding:18px 22px;margin-bottom:16px;">' +
            '  <div>' +
            '    <div style="display:flex;align-items:center;margin-bottom:4px;">' +
            '      <span class="hig-pill hig-pill-blue mono-cell" style="margin-right:8px;">' + esc(master_case_data.case_id || 'INC-2026-001') + '</span>' +
            (master_case_data.client ? '<span style="font-size:12.5px;font-weight:600;color:var(--text-secondary);margin-right:8px;">Client: ' + esc(master_case_data.client) + '</span>' : '') +
            '      <span style="font-size:11.5px;color:var(--text-tertiary);">Window: <span class="mono-cell">' + esc(firstSeen) + '</span> → <span class="mono-cell">' + esc(lastSeen) + '</span></span>' +
            '    </div>' +
            '    <h2 style="margin:0 0 4px;font-size:20px;letter-spacing:-0.02em;">Incident Command Overview</h2>' +
            '    <p style="margin:0;color:var(--text-secondary);font-size:12.5px;max-width:650px;">' + esc(master_case_data.summary || 'Click Case ID or Load Playbook to set engagement scope, generate 1-click SitRep updates, or export containment blocklists.') + '</p>' +
            '  </div>' +
            '  <div style="display:flex;flex-wrap:wrap;gap:8px;justify-content:flex-end;">' +
            '    <button type="button" class="hig-btn" onclick="openNewCaseModal()"><i class="fa fa-clipboard-list"></i> ' + esc(_btnL('ov_new_case', 'Load Playbook / New Case')) + '</button>' +
            '    <button type="button" class="hig-btn" onclick="openBlocklistModal()"><i class="fa fa-ban" style="color:var(--accent-red);"></i> ' + esc(_btnL('ov_blocklists', 'Blocklists (FW / EDR)')) + '</button>' +
            '    <button type="button" class="hig-btn hig-btn-primary" onclick="openSitRepModal()"><i class="fa fa-file-alt"></i> ' + esc(_btnL('ov_sitrep', 'Generate SitRep')) + '</button>' +
            '  </div>' +
            '</div>' +

            /* 5 Clickable KPI Cards */
            '<div style="display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:12px;margin-bottom:16px;">' +
            '  <div class="stat-card" style="background:var(--bg-elevated);cursor:pointer;" onclick="selectModule(\'timeline\')">' +
            '    <div class="stat-card-value" style="color:var(--accent-blue);">' + tl.length + '</div>' +
            '    <div class="stat-card-label">Timeline Events</div>' +
            '  </div>' +
            '  <div class="stat-card" style="background:var(--bg-elevated);cursor:pointer;" onclick="selectModule(\'investigated_systems\')">' +
            '    <div class="stat-card-value" style="color:' + (infectedHosts.length > 0 ? 'var(--accent-red-text)' : 'var(--text-primary)') + ';">' + infectedHosts.length + ' <span style="font-size:13px;font-weight:500;color:var(--text-tertiary);">/ ' + Math.max(invSys.length, sysInv.length) + '</span></div>' +
            '    <div class="stat-card-label">Compromised Hosts</div>' +
            '  </div>' +
            '  <div class="stat-card" style="background:var(--bg-elevated);cursor:pointer;" onclick="selectModule(\'accounts\')">' +
            '    <div class="stat-card-value" style="color:' + (acc.length > 0 ? 'var(--accent-amber-text)' : 'var(--text-primary)') + ';">' + acc.length + '</div>' +
            '    <div class="stat-card-label">Compromised Accounts</div>' +
            '  </div>' +
            '  <div class="stat-card" style="background:var(--bg-elevated);cursor:pointer;" onclick="selectModule(\'malware\')">' +
            '    <div class="stat-card-value">' + (mal.length + net.length) + '</div>' +
            '    <div class="stat-card-label">Malware &amp; Network IOCs</div>' +
            '  </div>' +
            '  <div class="stat-card" style="background:var(--bg-elevated);cursor:pointer;" onclick="selectModule(\'actions\')">' +
            '    <div class="stat-card-value" style="color:var(--accent-green-text);">' + openTasks.length + ' <span style="font-size:12px;color:var(--text-tertiary);">open (' + pctDone + '%)</span></div>' +
            '    <div class="stat-card-label">IR Action Items</div>' +
            '  </div>' +
            '</div>' +

            /* Two-Column Operational Cards */
            '<div class="help-cards-grid" style="margin-top:0;">' +
            '  <div class="help-doc-card" style="padding:16px 18px;">' +
            '    <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:10px;">' +
            '      <h3 style="margin:0;font-size:14px;">Open IR Playbook Tasks (' + openTasks.length + ')</h3>' +
            '      <button type="button" class="hig-btn hig-btn-subtle" style="height:24px;font-size:11.5px;color:var(--accent-blue);" onclick="selectModule(\'actions\')">View All →</button>' +
            '    </div>' +
            openTasksHtml +
            '  </div>' +

            '  <div class="help-doc-card" style="padding:16px 18px;">' +
            '    <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:10px;">' +
            '      <h3 style="margin:0;font-size:14px;">Latest Timeline Activity</h3>' +
            '      <button type="button" class="hig-btn hig-btn-subtle" style="height:24px;font-size:11.5px;color:var(--accent-blue);" onclick="selectModule(\'timeline\')">Open Timeline →</button>' +
            '    </div>' +
            recentTlHtml +
            '  </div>' +

            '  <div class="help-doc-card full" style="padding:16px 18px;">' +
            '    <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:8px;">' +
            '      <div>' +
            '        <h3 style="margin:0;font-size:14px;">Host Pivot Dossiers (Click Any Host to Inspect Full Footprint)</h3>' +
            '      </div>' +
            '      <button type="button" class="hig-btn hig-btn-subtle" style="height:24px;font-size:11.5px;color:var(--accent-blue);" onclick="selectModule(\'lateral\')">Open Lateral Graph →</button>' +
            '    </div>' +
            '    <div>' + hostPillsHtml + '</div>' +
            '  </div>' +
            '</div>' +
            '</div>';

        container.innerHTML = html;
    };

    window.completeActionItemFromOverview = function (recordId, recid) {
        var g = w2ui.grd_actions;
        if (!g) return;
        for (var i = 0; i < g.records.length; i++) {
            if ((recordId && g.records[i].record_id === recordId) || g.records[i].recid === recid) {
                g.records[i].status = 'Completed';
                break;
            }
        }
        g.refresh();
        syncAllChanges();
        renderCaseOverviewDashboard(document.getElementById('custom-view-host'));
        showAuroraToast('Marked task Completed ✓');
    };

    /* ======================================================================
       2. 1-Click Executive SitRep Generator (Hebrew & English + Delta Mode)
       ====================================================================== */

    function getSitRepStorageKey() {
        var cid = (typeof master_case_data !== 'undefined' && master_case_data && master_case_data.case_id) || 'default';
        return 'sir_last_sitrep_at_' + String(cid);
    }

    function getLastSitRepTimestampMs() {
        var iso = (typeof master_case_data !== 'undefined' && master_case_data && master_case_data.last_sitrep_at) || '';
        if (!iso) {
            try { iso = localStorage.getItem(getSitRepStorageKey()) || ''; } catch (_) {}
        }
        var ms = iso ? Date.parse(iso) : NaN;
        return isNaN(ms) ? 0 : ms;
    }

    function saveLastSitRepTimestampNow() {
        var iso = new Date().toISOString();
        if (typeof master_case_data !== 'undefined' && master_case_data) {
            master_case_data.last_sitrep_at = iso;
        }
        if (typeof case_data !== 'undefined' && case_data) {
            case_data.last_sitrep_at = iso;
        }
        try { localStorage.setItem(getSitRepStorageKey(), iso); } catch (_) {}
        if (typeof scheduleCrashRecoverySave === 'function') scheduleCrashRecoverySave();
        return Date.parse(iso);
    }

    function formatLocalDateTimeInput(ms) {
        var d = new Date(ms || (Date.now() - 3600000));
        var pad = function (n) { return n < 10 ? '0' + n : String(n); };
        return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + 'T' + pad(d.getHours()) + ':' + pad(d.getMinutes());
    }

    function formatDisplayTime(ms) {
        if (!ms) return '';
        var d = new Date(ms);
        var pad = function (n) { return n < 10 ? '0' + n : String(n); };
        return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + ' ' + pad(d.getHours()) + ':' + pad(d.getMinutes());
    }

    function getRecordEffectiveTimestampMs(rec) {
        if (!rec || typeof rec !== 'object') return 0;
        var candidates = [rec.updated_at, rec.date_updated, rec.date_added, rec.date_time];
        for (var i = 0; i < candidates.length; i++) {
            var v = candidates[i];
            if (v === null || v === undefined || v === '') continue;
            if (typeof v === 'number' && !isNaN(v) && v > 0) return v;
            var s = String(v).trim();
            if (!s) continue;
            // Support "YYYY-MM-DD HH:MM:SS"
            if (/^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}/.test(s)) {
                var parsedSpace = Date.parse(s.replace(' ', 'T') + (s.indexOf('Z') === -1 ? 'Z' : ''));
                if (!isNaN(parsedSpace)) return parsedSpace;
            }
            var parsed = Date.parse(s);
            if (!isNaN(parsed)) return parsed;
        }
        return 0;
    }

    function getActiveSitRepCutoffMs() {
        if (_sitrepScope === 'since_last') {
            return getLastSitRepTimestampMs();
        }
        if (_sitrepScope === 'since_time') {
            return _sitrepCustomSinceMs || 0;
        }
        return 0;
    }

    window.openSitRepModal = function () {
        syncAllChanges();
        var cfg = window.auroraStudioConfig || {};
        _sitrepLang = cfg.sitrepDefaultLang || 'he';
        if (!_sitrepCustomSinceMs) {
            _sitrepCustomSinceMs = getLastSitRepTimestampMs() || (Date.now() - 3600000);
        }
        var inp = document.getElementById('sitrep-since-input');
        if (inp) inp.value = formatLocalDateTimeInput(_sitrepCustomSinceMs);
        var modal = document.getElementById('modal-sitrep');
        if (!modal) return;
        refreshSitRepPreview();
        modal.classList.add('open');
    };

    window.closeSitRepModal = function () {
        var modal = document.getElementById('modal-sitrep');
        if (modal) modal.classList.remove('open');
    };

    window.setSitRepModalLang = function (lang) {
        _sitrepLang = lang === 'en' ? 'en' : 'he';
        refreshSitRepPreview();
    };

    window.setSitRepScope = function (scope) {
        _sitrepScope = (scope === 'since_last' || scope === 'since_time') ? scope : 'all';
        if (_sitrepScope === 'since_time' && !_sitrepCustomSinceMs) {
            _sitrepCustomSinceMs = getLastSitRepTimestampMs() || (Date.now() - 3600000);
            var inp = document.getElementById('sitrep-since-input');
            if (inp) inp.value = formatLocalDateTimeInput(_sitrepCustomSinceMs);
        }
        refreshSitRepPreview();
    };

    window.onSitRepCustomTimeChange = function (val) {
        var ms = val ? Date.parse(val) : NaN;
        if (!isNaN(ms)) {
            _sitrepCustomSinceMs = ms;
            _sitrepScope = 'since_time';
            refreshSitRepPreview();
        }
    };

    window.markSitRepCheckpointNow = function () {
        var nowMs = saveLastSitRepTimestampNow();
        _sitrepCustomSinceMs = nowMs;
        var inp = document.getElementById('sitrep-since-input');
        if (inp) inp.value = formatLocalDateTimeInput(nowMs);
        refreshSitRepPreview();
        showAuroraToast(_sitrepLang === 'he'
            ? 'נקודת הציון לעדכון האחרון נשמרה (' + formatDisplayTime(nowMs) + ')'
            : 'SitRep checkpoint set to ' + formatDisplayTime(nowMs));
    };

    function generateSitRepText(lang) {
        var cfg = window.auroraStudioConfig || {};
        var sec = cfg.sitrepSections || {};
        var isHe = lang === 'he';
        var nowStr = formatDisplayTime(Date.now());
        var cid = master_case_data.case_id || 'INC-2026-001';
        var client = master_case_data.client || (isHe ? 'כללי' : 'Internal');
        var tlp = cfg.sitrepClassification || 'TLP:AMBER+STRICT';
        var org = cfg.orgName || 'SOC / IR Team';

        var isDelta = _sitrepScope !== 'all';
        var cutoffMs = getActiveSitRepCutoffMs();
        var filterRecs = function (arr) {
            var list = Array.isArray(arr) ? arr : [];
            if (!isDelta || !cutoffMs) return list;
            return list.filter(function (r) { return getRecordEffectiveTimestampMs(r) >= cutoffMs; });
        };

        var invSys = filterRecs(case_data.investigated_systems);
        var acc = filterRecs(case_data.compromised_accounts);
        var mal = filterRecs(case_data.malware);
        var net = filterRecs(case_data.network_indicators);
        var tl = filterRecs(case_data.timeline);
        var notes = filterRecs(case_data.casenotes);
        var actsAll = filterRecs(case_data.actions);
        var acts = isDelta
            ? actsAll
            : actsAll.filter(function (a) {
                var s = String(a.status || '').toLowerCase();
                return s !== 'completed' && s !== 'closed' && s !== 'rejected';
            });

        var totalDeltaCount = invSys.length + acc.length + mal.length + net.length + tl.length + acts.length + notes.length;

        // Update status pill in modal
        var statusEl = document.getElementById('sitrep-delta-status');
        if (statusEl) {
            var lastMs = getLastSitRepTimestampMs();
            if (!isDelta) {
                statusEl.textContent = lastMs
                    ? (isHe ? 'עדכון אחרון שנשלח: ' + formatDisplayTime(lastMs) : 'Last sent: ' + formatDisplayTime(lastMs))
                    : (isHe ? 'טרם נשלח עדכון קודם' : 'No previous SitRep sent');
                statusEl.className = 'hig-pill hig-pill-neutral';
            } else if (_sitrepScope === 'since_last' && !lastMs) {
                statusEl.textContent = isHe ? 'טרם סומן עדכון אחרון — מציג הכל' : 'No prior checkpoint — showing all';
                statusEl.className = 'hig-pill hig-pill-amber';
            } else {
                statusEl.textContent = isHe
                    ? (totalDeltaCount + ' עדכונים מאז ' + formatDisplayTime(cutoffMs))
                    : (totalDeltaCount + ' update(s) since ' + formatDisplayTime(cutoffMs));
                statusEl.className = totalDeltaCount > 0 ? 'hig-pill hig-pill-blue' : 'hig-pill hig-pill-neutral';
            }
        }

        var lines = [];
        if (isHe) {
            if (isDelta && cutoffMs) {
                lines.push('[' + tlp + '] דוח עדכון ביניים למנהלים (SitRep Delta) — ' + cid);
                lines.push('ארגון / לקוח: ' + client + ' | צוות: ' + org + ' | מועד הפקה: ' + nowStr);
                lines.push('טווח עדכונים: שינויים וממצאים חדשים מאז ' + formatDisplayTime(cutoffMs) + ' (סה"כ ' + totalDeltaCount + ' פריטים)');
            } else {
                lines.push('[' + tlp + '] דוח תמונת מצב אירוע סייבר (SitRep) — ' + cid);
                lines.push('ארגון / לקוח: ' + client + ' | צוות: ' + org + ' | עדכון: ' + nowStr);
            }
            lines.push('================================================================');
            if (isDelta && cutoffMs && totalDeltaCount === 0) {
                lines.push('\n■ סטטוס עדכון:');
                lines.push('לא נרשמו ממצאים חדשים או שינויים מאז ' + formatDisplayTime(cutoffMs) + '. החקירה נמשכת כסדרה.');
                return lines.join('\n');
            }
            if (sec.summary !== false && (!isDelta || !cutoffMs)) {
                lines.push('\n■ תקציר מנהלים:');
                lines.push(master_case_data.summary || 'חקירה פעילה בעיצומה. להלן ריכוז הממצאים והפעולות הנדרשות.');
            }
            if (sec.hosts !== false && (!isDelta || invSys.length > 0)) {
                lines.push('\n■ מערכות נחקרות / נגועות (' + invSys.length + '):');
                if (invSys.length === 0) lines.push('  - טרם תועדו שרתים נגועים.');
                invSys.forEach(function (h) {
                    lines.push('  - ' + (h.hostname || '?') + ' [' + (h.verdict || 'בבדיקה') + ']' + (h.summary ? ' — ' + h.summary : ''));
                });
            }
            if (sec.accounts !== false && (!isDelta || acc.length > 0)) {
                lines.push('\n■ חשבונות שנפרצו לאיפוס/ניטור (' + acc.length + '):');
                if (acc.length === 0) lines.push('  - לא זוהו חשבונות פרוצים עד כה.');
                acc.forEach(function (a) {
                    lines.push('  - ' + (a.domain ? a.domain + '\\' : '') + (a.account_name || '?') + (a.privileges ? ' (' + a.privileges + ')' : '') + (a.context ? ' — ' + a.context : ''));
                });
            }
            if (sec.malware !== false && (!isDelta || mal.length > 0)) {
                lines.push('\n■ נוזקות וקבצים זדוניים לחסימה ב-EDR (' + mal.length + '):');
                if (mal.length === 0) lines.push('  - טרם תועדו קבצים זדוניים.');
                mal.forEach(function (m) {
                    lines.push('  - ' + (m.text || 'קובץ') + (m.md5 ? ' | Hash: ' + m.md5 : '') + (m.hostname ? ' | שרת: ' + m.hostname : ''));
                });
            }
            if (sec.network !== false && (!isDelta || net.length > 0)) {
                lines.push('\n■ אינדיקטורים רשתיים לחסימה ב-FW (' + net.length + '):');
                if (net.length === 0) lines.push('  - טרם תועדו כתובות C2 / רשת.');
                net.forEach(function (n) {
                    lines.push('  - ' + [n.ip, n.domainname].filter(Boolean).join(' / ') + (n.port ? ':' + n.port : '') + (n.context ? ' (' + n.context + ')' : ''));
                });
            }
            if (sec.timeline !== false && tl.length > 0) {
                var tlSlice = isDelta ? tl : tl.slice(-5);
                lines.push('\n■ ' + (isDelta ? 'אירועים חדשים/מעודכנים בציר הזמן (' + tlSlice.length + '):' : 'אבני דרך מרכזיות בציר הזמן (אחרונים):'));
                tlSlice.forEach(function (e) {
                    lines.push('  - [' + (e.date_time || 'UTC') + '] ' + (e.event_host || '') + ': ' + (e.event_data || ''));
                });
            }
            if (isDelta && notes.length > 0) {
                lines.push('\n■ הערות חקירה חדשות (' + notes.length + '):');
                notes.forEach(function (nt) {
                    lines.push('  - ' + (nt.note || nt.text || '') + (nt.owner ? ' (' + nt.owner + ')' : ''));
                });
            }
            if (sec.actions !== false && (!isDelta || acts.length > 0)) {
                lines.push('\n■ ' + (isDelta ? 'משימות חדשות / שעודכנו (' + acts.length + '):' : 'משימות פתוחות להמשך ביצוע (' + acts.length + '):'));
                if (acts.length === 0) lines.push('  - אין משימות פתוחות.');
                acts.forEach(function (tk) {
                    var doneMark = /completed|closed/i.test(String(tk.status || '')) ? '[✓]' : '[ ]';
                    lines.push('  - ' + doneMark + ' ' + tk.task + (tk.status && isDelta ? ' [' + tk.status + ']' : '') + (tk.owner ? ' (אחראי: ' + tk.owner + ')' : ''));
                });
            }
        } else {
            if (isDelta && cutoffMs) {
                lines.push('[' + tlp + '] INCREMENTAL SITREP UPDATE (DELTA) — ' + cid);
                lines.push('Client: ' + client + ' | Team: ' + org + ' | Generated: ' + nowStr);
                lines.push('Scope: New & updated items since ' + formatDisplayTime(cutoffMs) + ' (' + totalDeltaCount + ' item(s))');
            } else {
                lines.push('[' + tlp + '] INCIDENT SITUATION REPORT (SitRep) — ' + cid);
                lines.push('Client: ' + client + ' | Team: ' + org + ' | Generated: ' + nowStr);
            }
            lines.push('================================================================');
            if (isDelta && cutoffMs && totalDeltaCount === 0) {
                lines.push('\n■ UPDATE STATUS:');
                lines.push('No new findings or record updates since ' + formatDisplayTime(cutoffMs) + '. Investigation continues.');
                return lines.join('\n');
            }
            if (sec.summary !== false && (!isDelta || !cutoffMs)) {
                lines.push('\n■ EXECUTIVE SUMMARY:');
                lines.push(master_case_data.summary || 'Active DFIR investigation in progress.');
            }
            if (sec.hosts !== false && (!isDelta || invSys.length > 0)) {
                lines.push('\n■ INVESTIGATED / COMPROMISED HOSTS (' + invSys.length + '):');
                if (invSys.length === 0) lines.push('  - None recorded yet.');
                invSys.forEach(function (h) {
                    lines.push('  - ' + (h.hostname || '?') + ' [' + (h.verdict || 'Triage') + ']' + (h.summary ? ' — ' + h.summary : ''));
                });
            }
            if (sec.accounts !== false && (!isDelta || acc.length > 0)) {
                lines.push('\n■ COMPROMISED ACCOUNTS (' + acc.length + '):');
                if (acc.length === 0) lines.push('  - None recorded yet.');
                acc.forEach(function (a) {
                    lines.push('  - ' + (a.domain ? a.domain + '\\' : '') + (a.account_name || '?') + (a.privileges ? ' (' + a.privileges + ')' : '') + (a.context ? ' — ' + a.context : ''));
                });
            }
            if (sec.malware !== false && (!isDelta || mal.length > 0)) {
                lines.push('\n■ MALWARE & EDR HASHES (' + mal.length + '):');
                if (mal.length === 0) lines.push('  - None recorded yet.');
                mal.forEach(function (m) {
                    lines.push('  - ' + (m.text || 'File') + (m.md5 ? ' | Hash: ' + m.md5 : '') + (m.hostname ? ' | Host: ' + m.hostname : ''));
                });
            }
            if (sec.network !== false && (!isDelta || net.length > 0)) {
                lines.push('\n■ NETWORK IOCs (' + net.length + '):');
                if (net.length === 0) lines.push('  - None recorded yet.');
                net.forEach(function (n) {
                    lines.push('  - ' + [n.ip, n.domainname].filter(Boolean).join(' / ') + (n.port ? ':' + n.port : '') + (n.context ? ' (' + n.context + ')' : ''));
                });
            }
            if (sec.timeline !== false && tl.length > 0) {
                var tlEnSlice = isDelta ? tl : tl.slice(-5);
                lines.push('\n■ ' + (isDelta ? 'NEW / UPDATED TIMELINE EVENTS (' + tlEnSlice.length + '):' : 'KEY TIMELINE MILESTONES:'));
                tlEnSlice.forEach(function (e) {
                    lines.push('  - [' + (e.date_time || 'UTC') + '] ' + (e.event_host || '') + ': ' + (e.event_data || ''));
                });
            }
            if (isDelta && notes.length > 0) {
                lines.push('\n■ NEW CASE NOTES (' + notes.length + '):');
                notes.forEach(function (nt) {
                    lines.push('  - ' + (nt.note || nt.text || '') + (nt.owner ? ' (' + nt.owner + ')' : ''));
                });
            }
            if (sec.actions !== false && (!isDelta || acts.length > 0)) {
                lines.push('\n■ ' + (isDelta ? 'NEW / UPDATED ACTION ITEMS (' + acts.length + '):' : 'OPEN ACTION ITEMS (' + acts.length + '):'));
                if (acts.length === 0) lines.push('  - All tasks completed.');
                acts.forEach(function (tk) {
                    var doneEn = /completed|closed/i.test(String(tk.status || '')) ? '[✓]' : '[ ]';
                    lines.push('  - ' + doneEn + ' ' + tk.task + (tk.status && isDelta ? ' [' + tk.status + ']' : '') + (tk.owner ? ' (' + tk.owner + ')' : ''));
                });
            }
        }
        return lines.join('\n');
    }

    function refreshSitRepPreview() {
        var ta = document.getElementById('sitrep-output-textarea');
        var heBtn = document.getElementById('sitrep-btn-he');
        var enBtn = document.getElementById('sitrep-btn-en');
        if (heBtn) heBtn.classList.toggle('active', _sitrepLang === 'he');
        if (enBtn) enBtn.classList.toggle('active', _sitrepLang === 'en');

        var scAll = document.getElementById('sitrep-scope-all');
        var scLast = document.getElementById('sitrep-scope-last');
        var scTime = document.getElementById('sitrep-scope-time');
        var sinceInp = document.getElementById('sitrep-since-input');
        if (scAll) scAll.classList.toggle('active', _sitrepScope === 'all');
        if (scLast) scLast.classList.toggle('active', _sitrepScope === 'since_last');
        if (scTime) scTime.classList.toggle('active', _sitrepScope === 'since_time');
        if (sinceInp) sinceInp.style.display = _sitrepScope === 'since_time' ? 'inline-block' : 'none';

        if (ta) {
            ta.dir = _sitrepLang === 'he' ? 'rtl' : 'ltr';
            ta.value = generateSitRepText(_sitrepLang);
        }
    }

    window.copySitRepNow = function () {
        var ta = document.getElementById('sitrep-output-textarea');
        if (!ta) return;
        copyTextToClipboard(ta.value);
        var nowMs = saveLastSitRepTimestampNow();
        // Update status pill without wiping what the user just copied
        var statusEl = document.getElementById('sitrep-delta-status');
        if (statusEl) {
            statusEl.textContent = _sitrepLang === 'he'
                ? ('נשלח עכשיו: ' + formatDisplayTime(nowMs))
                : ('Sent just now: ' + formatDisplayTime(nowMs));
            statusEl.className = 'hig-pill hig-pill-green';
        }
        showAuroraToast(_sitrepLang === 'he'
            ? 'דוח ה-SitRep הועתק ללוח! נקודת העדכון האחרון נשמרה.'
            : 'SitRep copied! Checkpoint saved for next incremental update.');
    };

    window.exportSitRepHtmlFile = function () {
        var ta = document.getElementById('sitrep-output-textarea');
        if (!ta) return;
        try {
            var remote = require('electron').remote;
            var suffix = _sitrepScope === 'all' ? '_SitRep.html' : '_SitRep_Delta.html';
            var selected = remote.dialog.showSaveDialog({
                title: 'Export Executive SitRep HTML',
                defaultPath: 'SIR_' + (master_case_data.case_id || 'Case') + suffix,
                filters: [{ name: 'HTML Report', extensions: ['html'] }]
            });
            var target = normalizeDialogPath(selected);
            if (!target) return;
            var isHe = _sitrepLang === 'he';
            var htmlDoc = '<!DOCTYPE html><html lang="' + _sitrepLang + '" dir="' + (isHe ? 'rtl' : 'ltr') + '"><head><meta charset="UTF-8"><title>SitRep ' + esc(master_case_data.case_id) + '</title>' +
                '<style>body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;background:#F5F5F7;color:#1D1D1F;padding:36px;max-width:860px;margin:0 auto;}pre{white-space:pre-wrap;background:#fff;padding:28px;border-radius:16px;border:1px solid rgba(0,0,0,0.1);line-height:1.65;font-family:inherit;font-size:14px;}</style></head>' +
                '<body><pre>' + esc(ta.value) + '</pre></body></html>';
            require('fs').writeFileSync(target, htmlDoc, 'utf8');
            saveLastSitRepTimestampNow();
            showAuroraToast(_sitrepLang === 'he' ? 'דוח ה-SitRep נשמר ונקודת העדכון האחרון עודכנה' : 'Saved HTML Executive SitRep & updated checkpoint');
        } catch (err) {
            w2alert('Export failed: ' + err.message);
        }
    };

    /* ======================================================================
       3. 1-Click Containment & Blocklist Pack (Firewall / EDR / AD)
       ====================================================================== */

    window.openBlocklistModal = function () {
        syncAllChanges();
        var modal = document.getElementById('modal-blocklists');
        if (!modal) return;
        setBlocklistMode(_blocklistMode);
        modal.classList.add('open');
    };

    window.closeBlocklistModal = function () {
        var modal = document.getElementById('modal-blocklists');
        if (modal) modal.classList.remove('open');
    };

    function defangStr(s) {
        return String(s || '')
            .replace(/^https:\/\//i, 'hxxps://')
            .replace(/^http:\/\//i, 'hxxp://')
            .replace(/\./g, '[.]');
    }

    window.setBlocklistMode = function (mode) {
        _blocklistMode = mode || 'fw_raw';
        var btns = document.querySelectorAll('#blocklist-seg-bar .hig-seg-btn');
        for (var i = 0; i < btns.length; i++) {
            btns[i].classList.toggle('active', btns[i].getAttribute('data-bmode') === _blocklistMode);
        }

        var seen = {};
        var lines = [];
        var addUnique = function (v) {
            var clean = String(v || '').trim();
            if (!clean || seen[clean.toLowerCase()]) return;
            seen[clean.toLowerCase()] = true;
            lines.push(clean);
        };

        if (_blocklistMode === 'fw_raw' || _blocklistMode === 'defanged') {
            var net = case_data.network_indicators || [];
            for (var n = 0; n < net.length; n++) {
                if (net[n].ip) addUnique(_blocklistMode === 'defanged' ? defangStr(net[n].ip) : net[n].ip);
                if (net[n].domainname) addUnique(_blocklistMode === 'defanged' ? defangStr(net[n].domainname) : net[n].domainname);
            }
        } else if (_blocklistMode === 'edr_hashes') {
            var mal = case_data.malware || [];
            for (var m = 0; m < mal.length; m++) {
                if (mal[m].md5) addUnique(mal[m].md5);
            }
            var ev = case_data.evidence || [];
            for (var e = 0; e < ev.length; e++) {
                if (ev[e].hash) addUnique(ev[e].hash);
            }
        } else if (_blocklistMode === 'ad_accounts') {
            var acc = case_data.compromised_accounts || [];
            for (var a = 0; a < acc.length; a++) {
                var idStr = (acc[a].domain ? acc[a].domain + '\\' : '') + (acc[a].account_name || '');
                if (acc[a].sid) idStr += '  # SID: ' + acc[a].sid;
                addUnique(idStr);
            }
        }

        var ta = document.getElementById('blocklist-output-textarea');
        if (ta) {
            ta.value = lines.length > 0 ? lines.join('\n') : '# No matching indicators recorded in this category yet.';
        }
    };

    window.copyBlocklistNow = function () {
        var ta = document.getElementById('blocklist-output-textarea');
        if (!ta) return;
        copyTextToClipboard(ta.value);
        showAuroraToast('Copied containment list to clipboard');
    };

    window.exportBlocklistTxtFile = function () {
        var ta = document.getElementById('blocklist-output-textarea');
        if (!ta) return;
        try {
            var remote = require('electron').remote;
            var selected = remote.dialog.showSaveDialog({
                title: 'Save Containment Blocklist (.txt)',
                defaultPath: 'SIR_' + (master_case_data.case_id || 'Case') + '_' + _blocklistMode + '.txt',
                filters: [{ name: 'Text Blocklist', extensions: ['txt'] }]
            });
            var target = normalizeDialogPath(selected);
            if (!target) return;
            require('fs').writeFileSync(target, ta.value, 'utf8');
            showAuroraToast('Saved blocklist .txt file');
        } catch (err) {
            w2alert('Export failed: ' + err.message);
        }
    };

    /* ======================================================================
       4. Fast Single-Line Quick-Add Bar & Clipboard Table Paste
       ====================================================================== */

    var QUICK_ADD_SCHEMAS = {
        timeline: [
            { id: 'qa-tl-time', placeholder: 'UTC Timestamp (blank = now)', mono: true, width: '165px' },
            { id: 'qa-tl-host', placeholder: 'Host (auto-adds to Systems)', mono: true, width: '155px' },
            { id: 'qa-tl-remote', placeholder: 'Remote Host / IP (optional)', mono: true, width: '155px' },
            { id: 'qa-tl-summary', placeholder: 'Event summary or command (Ctrl+V to paste image) — press Enter…', flex: true }
        ],
        investigated_systems: [
            { id: 'qa-is-host', placeholder: 'Hostname (e.g. DC01)', mono: true, width: '170px' },
            { id: 'qa-is-verdict', placeholder: 'Verdict (Infected/Accessed/Clean)', width: '185px' },
            { id: 'qa-is-summary', placeholder: 'Triage summary — press Enter to add…', flex: true }
        ],
        malware: [
            { id: 'qa-mal-name', placeholder: 'Filename (e.g. beacon.exe)', mono: true, width: '160px' },
            { id: 'qa-mal-path', placeholder: 'Path (e.g. C:\\Temp\\)', mono: true, width: '170px' },
            { id: 'qa-mal-hash', placeholder: 'SHA256 / SHA1 / MD5 Hash', mono: true, width: '210px' },
            { id: 'qa-mal-host', placeholder: 'Host', mono: true, width: '125px' },
            { id: 'qa-mal-notes', placeholder: 'Notes — press Enter…', flex: true }
        ],
        accounts: [
            { id: 'qa-acc-user', placeholder: 'Account (DOMAIN\\user or user)', mono: true, width: '190px' },
            { id: 'qa-acc-priv', placeholder: 'Privileges (e.g. Domain Admin)', width: '175px' },
            { id: 'qa-acc-sid', placeholder: 'SID (optional)', mono: true, width: '185px' },
            { id: 'qa-acc-ctx', placeholder: 'Compromise context — press Enter…', flex: true }
        ],
        network: [
            { id: 'qa-net-ip', placeholder: 'IP Address', mono: true, width: '140px' },
            { id: 'qa-net-dom', placeholder: 'Domain / FQDN', mono: true, width: '180px' },
            { id: 'qa-net-port', placeholder: 'Port', mono: true, width: '75px' },
            { id: 'qa-net-ctx', placeholder: 'Context / URL — press Enter…', flex: true }
        ],
        systems: [
            { id: 'qa-sys-host', placeholder: 'Hostname', mono: true, width: '175px' },
            { id: 'qa-sys-ip', placeholder: 'IP Address', mono: true, width: '140px' },
            { id: 'qa-sys-os', placeholder: 'OS (e.g. Windows Server 2022)', width: '195px' },
            { id: 'qa-sys-desc', placeholder: 'Description / Role — press Enter…', flex: true }
        ],
        actions: [
            { id: 'qa-act-task', placeholder: 'New IR Task / Action Item — press Enter to assign…', flex: true },
            { id: 'qa-act-owner', placeholder: 'Assignee Callsign', mono: true, width: '145px' }
        ],
        casenotes: [
            { id: 'qa-note-txt', placeholder: 'Write an investigation note or hypothesis and press Enter…', flex: true }
        ]
    };

    window.renderQuickAddBar = function () {
        var bar = document.getElementById('quick-add-bar');
        if (!bar) return;

        var cfg = window.auroraStudioConfig || {};
        var fields = QUICK_ADD_SCHEMAS[active_module_id];
        if (cfg.quickAddVisible === false || !fields || !isCurrentWorkspaceEditable()) {
            bar.style.display = 'none';
            return;
        }

        var inputsHtml = fields.map(function (f) {
            var style = f.flex ? 'flex:1;min-width:140px;' : ('width:' + f.width + ';');
            return '<input id="' + f.id + '" class="hig-input ' + (f.mono ? 'mono' : '') + '" style="height:28px;font-size:12px;' + style + '" placeholder="' + esc(f.placeholder) + '" onkeydown="if(event.key===\'Enter\') submitQuickAddRow()">';
        }).join('');

        var _btnL = typeof getStudioButtonLabel === 'function' ? getStudioButtonLabel : function (_k, fb) { return fb; };
        bar.innerHTML =
            '<span style="font-size:11px;font-weight:700;color:var(--accent-blue);white-space:nowrap;">' + esc(_btnL('qa_label', '⚡ Quick Add')) + '</span>' +
            inputsHtml +
            '<span id="qa-pending-imgs-chip" style="display:none;align-items:center;"></span>' +
            '<button type="button" class="hig-btn" style="height:28px;padding:0 8px;font-size:12px;" title="Attach or paste image (Ctrl+V in summary) for this new row" onclick="pickImageForQuickAdd()"><i class="fa fa-camera"></i></button>' +
            '<input id="qa-att-file-input" type="file" accept="image/*" multiple style="display:none;" onchange="handleQuickAddFileInput(this.files)">' +
            '<button type="button" class="hig-btn hig-btn-primary" style="height:28px;padding:0 10px;font-size:12px;" onclick="submitQuickAddRow()">' + esc(_btnL('qa_add', '+ Add')) + '</button>' +
            '<button type="button" class="hig-btn" style="height:28px;padding:0 9px;font-size:11.5px;" title="Paste multi-row table from Excel, Splunk, Sentinel, or QRadar" onclick="openClipboardTablePasteModal()"><i class="fa fa-paste"></i> ' + esc(_btnL('qa_paste', 'Paste Rows')) + '</button>';
        bar.style.display = 'flex';
        if (typeof renderQuickAddImagePreviewChip === 'function') renderQuickAddImagePreviewChip();
    };

    function valOf(id) {
        var el = document.getElementById(id);
        return el ? el.value.trim() : '';
    }

    function clearInputs(ids) {
        for (var i = 0; i < ids.length; i++) {
            var el = document.getElementById(ids[i]);
            if (el) el.value = '';
        }
        var first = document.getElementById(ids[ids.length - 1]);
        if (first) first.focus();
    }

    window.submitQuickAddRow = function () {
        if (!isCurrentWorkspaceEditable()) return;
        var profile = getActiveAnalystProfile();
        var pendingImgs = typeof getQuickAddPendingImages === 'function' ? getQuickAddPendingImages() : [];
        var createdRec = null;

        if (active_module_id === 'timeline') {
            var summary = valOf('qa-tl-summary');
            var host = valOf('qa-tl-host');
            var remote = valOf('qa-tl-remote');
            if (!summary && !host && pendingImgs.length === 0) return;
            var ts = valOf('qa-tl-time') || new Date().toISOString().slice(0, 19).replace('T', ' ');
            if (host) ensureHostInSystemsInventory(host);
            if (remote && !/^\d{1,3}(\.\d{1,3}){3}$/.test(remote)) ensureHostInSystemsInventory(remote);

            createdRec = createStampedRecord(w2ui.grd_timeline, {
                date_time: ts,
                event_type: 'EventLog',
                event_host: host,
                direction: remote ? '->' : '',
                event_source_host: remote,
                event_data: summary || (pendingImgs.length > 0 ? '[Screenshot Evidence]' : ''),
                visual: false,
                attachments: pendingImgs,
                owner: profile.callsign !== 'MASTER' ? profile.callsign : ''
            });
            w2ui.grd_timeline.add(createdRec);
            clearInputs(['qa-tl-remote', 'qa-tl-summary']);
        } else if (active_module_id === 'investigated_systems') {
            var isHost = valOf('qa-is-host');
            if (!isHost) return;
            ensureHostInSystemsInventory(isHost);
            w2ui.grd_investigated_systems.add(createStampedRecord(w2ui.grd_investigated_systems, {
                date_added: Date.now(),
                hostname: isHost,
                verdict: valOf('qa-is-verdict') || 'Infected',
                summary: valOf('qa-is-summary'),
                analysis_status: 'In Progress',
                analyst: profile.callsign !== 'MASTER' ? profile.callsign : ''
            }));
            clearInputs(['qa-is-host', 'qa-is-verdict', 'qa-is-summary']);
        } else if (active_module_id === 'malware') {
            var mName = valOf('qa-mal-name');
            var mHash = valOf('qa-mal-hash');
            if (!mName && !mHash) return;
            var mHost = valOf('qa-mal-host');
            if (mHost) ensureHostInSystemsInventory(mHost);
            w2ui.grd_malware.add(createStampedRecord(w2ui.grd_malware, {
                date_added: Date.now(),
                text: mName || 'artifact.bin',
                path_on_disk: valOf('qa-mal-path'),
                md5: mHash.toLowerCase(),
                hostname: mHost,
                notes: valOf('qa-mal-notes')
            }));
            clearInputs(['qa-mal-name', 'qa-mal-path', 'qa-mal-hash', 'qa-mal-notes']);
        } else if (active_module_id === 'accounts') {
            var rawUser = valOf('qa-acc-user');
            if (!rawUser) return;
            var dom = '';
            var uName = rawUser;
            if (rawUser.indexOf('\\') !== -1) {
                var sp = rawUser.split('\\');
                dom = sp[0];
                uName = sp.slice(1).join('\\');
            }
            w2ui.grd_accounts.add(createStampedRecord(w2ui.grd_accounts, {
                date_added: Date.now(),
                account_name: uName,
                domain: dom,
                privileges: valOf('qa-acc-priv') || 'Standard User',
                sid: valOf('qa-acc-sid'),
                context: valOf('qa-acc-ctx')
            }));
            clearInputs(['qa-acc-user', 'qa-acc-priv', 'qa-acc-sid', 'qa-acc-ctx']);
        } else if (active_module_id === 'network') {
            var ip = valOf('qa-net-ip');
            var domN = valOf('qa-net-dom');
            if (!ip && !domN) return;
            w2ui.grd_network.add(createStampedRecord(w2ui.grd_network, {
                date_added: Date.now(),
                ip: ip,
                domainname: domN,
                port: valOf('qa-net-port') ? Number(valOf('qa-net-port')) : '',
                context: valOf('qa-net-ctx')
            }));
            clearInputs(['qa-net-ip', 'qa-net-dom', 'qa-net-port', 'qa-net-ctx']);
        } else if (active_module_id === 'systems') {
            var sHost = valOf('qa-sys-host');
            if (!sHost) return;
            w2ui.grd_systems.add(createStampedRecord(w2ui.grd_systems, {
                text: sHost,
                ip: valOf('qa-sys-ip'),
                system_type: 'Server',
                os: valOf('qa-sys-os'),
                description: valOf('qa-sys-desc')
            }));
            propagateDropdownLookups();
            clearInputs(['qa-sys-host', 'qa-sys-ip', 'qa-sys-os', 'qa-sys-desc']);
        } else if (active_module_id === 'actions') {
            var tsk = valOf('qa-act-task');
            if (!tsk) return;
            w2ui.grd_actions.add(createStampedRecord(w2ui.grd_actions, {
                date_added: Date.now(),
                date_due: Date.now(),
                task_type: 'Analysis',
                task: tsk,
                status: 'Assigned',
                owner: valOf('qa-act-owner') || (profile.callsign !== 'MASTER' ? profile.callsign : '')
            }));
            clearInputs(['qa-act-task']);
        } else if (active_module_id === 'casenotes') {
            var nt = valOf('qa-note-txt');
            if (!nt) return;
            w2ui.grd_casenotes.add(createStampedRecord(w2ui.grd_casenotes, {
                date_added: Date.now(),
                note: nt,
                owner: profile.callsign
            }));
            clearInputs(['qa-note-txt']);
        }

        var activeGridMap = {
            timeline: w2ui.grd_timeline,
            investigated_systems: w2ui.grd_investigated_systems,
            malware: w2ui.grd_malware,
            accounts: w2ui.grd_accounts,
            network: w2ui.grd_network,
            systems: w2ui.grd_systems,
            actions: w2ui.grd_actions,
            casenotes: w2ui.grd_casenotes
        };
        var activeGrid = activeGridMap[active_module_id];
        if (activeGrid) {
            // Attach pending Quick-Add images onto newly added row for non-timeline modules too
            if (!createdRec && pendingImgs.length > 0 && activeGrid.records.length > 0) {
                var lastAdded = activeGrid.records[activeGrid.records.length - 1];
                if (lastAdded) lastAdded.attachments = pendingImgs;
            }
            activeGrid.refresh();
            if (typeof activeGrid.scrollIntoView === 'function' && activeGrid.records.length > 0) {
                try { activeGrid.scrollIntoView(activeGrid.records.length - 1); } catch (_) {}
            }
        }
        if (typeof clearQuickAddPendingImages === 'function') clearQuickAddPendingImages();
        syncAllChanges();
        showAuroraToast('Added row to ' + active_module_id.replace(/_/g, ' ') + (pendingImgs.length > 0 ? (' with ' + pendingImgs.length + ' image(s)') : ''));
    };

    /* Paste Multi-Row Table (Excel / Splunk / Sentinel TSV or CSV) */
    window.openClipboardTablePasteModal = function () {
        var modal = document.getElementById('modal-paste-rows');
        if (!modal) return;
        document.getElementById('paste-rows-textarea').value = '';
        modal.classList.add('open');
        setTimeout(function () { document.getElementById('paste-rows-textarea').focus(); }, 50);
    };

    window.closeClipboardTablePasteModal = function () {
        var modal = document.getElementById('modal-paste-rows');
        if (modal) modal.classList.remove('open');
    };

    window.commitClipboardTablePaste = function () {
        var raw = document.getElementById('paste-rows-textarea').value.trim();
        if (!raw) return;
        var gridMap = {
            timeline: w2ui.grd_timeline,
            investigated_systems: w2ui.grd_investigated_systems,
            malware: w2ui.grd_malware,
            accounts: w2ui.grd_accounts,
            network: w2ui.grd_network,
            exfiltration: w2ui.grd_exfiltration,
            osint: w2ui.grd_osint,
            systems: w2ui.grd_systems,
            investigators: w2ui.grd_investigators,
            evidence: w2ui.grd_evidence,
            actions: w2ui.grd_actions,
            casenotes: w2ui.grd_casenotes
        };
        var targetGrid = gridMap[active_module_id] || w2ui.grd_timeline;
        var lines = raw.split(/\r?\n/).filter(function (l) { return l.trim().length > 0; });
        var delim = lines[0].indexOf('\t') !== -1 ? '\t' : ',';
        var cols = targetGrid.columns.map(function (c) { return c.field; });

        // Detect if first row matches column headers
        var firstParts = lines[0].split(delim).map(function (s) { return s.trim().replace(/^"|"$/g, ''); });
        var startIdx = 0;
        var headerLower = firstParts.join(' ').toLowerCase();
        if (/timestamp|date|hostname|filename|account|ip|task|note/.test(headerLower) && lines.length > 1) {
            startIdx = 1;
        }

        var count = 0;
        for (var r = startIdx; r < lines.length; r++) {
            var cells = delim === '\t'
                ? lines[r].split('\t')
                : (CSVtoArray(lines[r]) || lines[r].split(','));
            if (!cells || cells.length === 0) continue;
            var obj = { date_added: Date.now() };
            for (var c = 0; c < Math.min(cells.length, cols.length); c++) {
                obj[cols[c]] = String(cells[c] || '').trim().replace(/^"|"$/g, '');
            }
            if (obj.event_host) ensureHostInSystemsInventory(obj.event_host);
            if (obj.hostname) ensureHostInSystemsInventory(obj.hostname);
            targetGrid.add(createStampedRecord(targetGrid, obj));
            count++;
        }

        targetGrid.refresh();
        syncAllChanges();
        closeClipboardTablePasteModal();
        showAuroraToast('Pasted ' + count + ' row(s) into ' + targetGrid.name.replace(/^grd_/, ''));
    };

    /* ======================================================================
       5. New Case + IR Playbook Scenario Picker Modal
       ====================================================================== */

    window.openNewCaseModal = function () {
        var modal = document.getElementById('modal-new-case');
        if (!modal) return;
        _selectedNewCaseTplIdx = -1;
        document.getElementById('new-case-id-input').value = 'INC-' + new Date().getFullYear() + '-' + String(Math.floor(100 + Math.random() * 900));
        document.getElementById('new-case-client-input').value = '';
        renderNewCaseTemplateCards();
        modal.classList.add('open');
    };

    window.closeNewCaseModal = function () {
        var modal = document.getElementById('modal-new-case');
        if (modal) modal.classList.remove('open');
    };

    window.selectNewCaseTemplateCard = function (idx) {
        _selectedNewCaseTplIdx = idx;
        renderNewCaseTemplateCards();
    };

    function renderNewCaseTemplateCards() {
        var container = document.getElementById('new-case-templates-grid');
        if (!container) return;
        var templates = (window.auroraStudioConfig && window.auroraStudioConfig.templates) || [];

        var html = '<div class="diff-card" style="cursor:pointer;margin-bottom:0;border-color:' + (_selectedNewCaseTplIdx === -1 ? 'var(--accent-blue)' : 'rgba(0,0,0,0.08)') + ';background:' + (_selectedNewCaseTplIdx === -1 ? 'rgba(0,122,255,0.05)' : '#fff') + ';" onclick="selectNewCaseTemplateCard(-1)">' +
            '<div style="font-weight:600;margin-bottom:4px;">Blank Case (Empty)</div>' +
            '<div style="font-size:11.5px;color:var(--text-secondary);">Start with clean tables and no pre-loaded tasks.</div>' +
            '</div>';

        for (var i = 0; i < templates.length; i++) {
            var t = templates[i];
            var sel = _selectedNewCaseTplIdx === i;
            html += '<div class="diff-card" style="cursor:pointer;margin-bottom:0;border-color:' + (sel ? 'var(--accent-blue)' : 'rgba(0,0,0,0.08)') + ';background:' + (sel ? 'rgba(0,122,255,0.05)' : '#fff') + ';" onclick="selectNewCaseTemplateCard(' + i + ')">' +
                '<div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:4px;">' +
                '  <span style="font-weight:600;"><span class="workspace-tab-dot" style="display:inline-block;margin-right:6px;background:' + esc(t.color || '#007AFF') + '"></span>' + esc(t.name) + '</span>' +
                '  <span class="hig-pill hig-pill-blue" style="font-size:10px;">' + (t.tasks ? t.tasks.length : 0) + ' tasks</span>' +
                '</div>' +
                '<div style="font-size:11.5px;color:var(--text-secondary);">' + esc(t.summaryPrefix || '') + '</div>' +
                '</div>';
        }
        container.innerHTML = html;
    }

    window.confirmCreateNewCaseWithTemplate = function (applyToExistingOnly) {
        if (!applyToExistingOnly && typeof requireCaseOwner === 'function') {
            if (!requireCaseOwner('create a fresh case and replace current data', function () { window.confirmCreateNewCaseWithTemplate(false); })) {
                return;
            }
        }
        if (applyToExistingOnly && _selectedNewCaseTplIdx < 0) {
            showAuroraToast('Click one of the Playbook Templates above first');
            return;
        }
        var cid = document.getElementById('new-case-id-input').value.trim() || 'INC-2026-001';
        var client = document.getElementById('new-case-client-input').value.trim();

        if (!applyToExistingOnly) {
            master_case_data = persistenceEngine.migrateCaseData(data_template, data_template);
            applyStudioDictionariesToCase();
            master_case_data.case_id = cid;
            master_case_data.client = client;
            master_case_data.start_date = new Date().toISOString().slice(0, 10);
            analyst_shards = {};
            active_workspace_id = 'master';
            currentfile = '';
            loadActiveWorkspaceIntoGrids();
        }

        if (_selectedNewCaseTplIdx >= 0) {
            applyPlaybookTemplateToCurrentCase(_selectedNewCaseTplIdx);
        }

        closeNewCaseModal();
        selectModule('overview');
        if (typeof saveCrashRecoverySnapshot === 'function') saveCrashRecoverySnapshot();
    };

    /* ======================================================================
       6. Click-to-Pivot Host & Entity Dossier Modal
       ====================================================================== */

    window.openEntityDossier = function (entityQuery) {
        var q = String(entityQuery || '').trim();
        if (!q) return;
        syncAllChanges();
        var lower = q.toLowerCase();

        var sysHit = (case_data.systems || []).find(function (s) { return s && (String(s.text || '').toLowerCase() === lower || String(s.ip || '').toLowerCase() === lower); });
        var invHit = (case_data.investigated_systems || []).find(function (s) { return s && String(s.hostname || '').toLowerCase() === lower; });
        var tlHits = (case_data.timeline || []).filter(function (e) {
            return e && (String(e.event_host || '').toLowerCase() === lower || String(e.event_source_host || '').toLowerCase() === lower || String(e.event_data || '').toLowerCase().indexOf(lower) !== -1);
        });
        var malHits = (case_data.malware || []).filter(function (m) {
            return m && (String(m.hostname || '').toLowerCase() === lower || String(m.text || '').toLowerCase().indexOf(lower) !== -1);
        });
        var exfilHits = (case_data.exfiltration || []).filter(function (x) {
            return x && (String(x.stagingsystem || '').toLowerCase() === lower || String(x.original || '').toLowerCase() === lower || String(x.exfil_to || '').toLowerCase() === lower);
        });

        var titleEl = document.getElementById('dossier-entity-title');
        var bodyEl = document.getElementById('dossier-entity-body');
        var modal = document.getElementById('modal-entity-dossier');
        if (!modal || !bodyEl) return;

        if (titleEl) titleEl.textContent = 'Host / Entity Dossier: ' + q;

        var html = '<div class="summary-stat-strip" style="margin-bottom:14px;">' +
            '<div class="stat-card"><div class="stat-card-value" style="font-size:15px;">' + esc((invHit && invHit.verdict) || 'Unclassified') + '</div><div class="stat-card-label">Triage Verdict</div></div>' +
            '<div class="stat-card"><div class="stat-card-value" style="font-size:15px;">' + esc((sysHit && sysHit.ip) || 'N/A') + '</div><div class="stat-card-label">IP Address</div></div>' +
            '<div class="stat-card"><div class="stat-card-value">' + tlHits.length + '</div><div class="stat-card-label">Timeline Events</div></div>' +
            '<div class="stat-card"><div class="stat-card-value">' + malHits.length + '</div><div class="stat-card-label">Malware Artifacts</div></div>' +
            '</div>';

        if (invHit && invHit.summary) {
            html += '<div class="diff-card"><strong>Investigation Summary:</strong> ' + esc(invHit.summary) + '</div>';
        }

        html += '<h4 style="margin:12px 0 6px;font-size:13px;">Chronological Timeline Activity (' + tlHits.length + ')</h4>';
        if (tlHits.length === 0) {
            html += '<div style="color:var(--text-tertiary);font-size:12px;margin-bottom:12px;">No timeline events reference ' + esc(q) + '.</div>';
        } else {
            for (var i = 0; i < tlHits.length; i++) {
                var e = tlHits[i];
                html += '<div style="padding:7px 10px;border-radius:8px;background:var(--bg-window);margin-bottom:5px;font-size:12px;display:flex;gap:10px;">' +
                    '<span class="mono-cell" style="color:var(--text-secondary);white-space:nowrap;">' + esc(e.date_time || '') + '</span>' +
                    '<span class="hig-pill hig-pill-blue">' + esc(e.event_type || 'Event') + '</span>' +
                    '<span>' + esc(e.event_data || '') + '</span>' +
                    '</div>';
            }
        }

        if (malHits.length > 0) {
            html += '<h4 style="margin:14px 0 6px;font-size:13px;">Malware &amp; Suspicious Files (' + malHits.length + ')</h4>';
            for (var m = 0; m < malHits.length; m++) {
                var ml = malHits[m];
                html += '<div class="diff-card" style="padding:9px 12px;margin-bottom:6px;">' +
                    '<span class="mono-cell" style="font-weight:600;">' + esc((ml.path_on_disk || '') + (ml.text || '')) + '</span>' +
                    (ml.md5 ? ' <span class="mono-cell" style="color:var(--text-tertiary);">[' + esc(ml.md5) + ']</span>' : '') +
                    (ml.notes ? '<div style="font-size:11.5px;color:var(--text-secondary);margin-top:3px;">' + esc(ml.notes) + '</div>' : '') +
                    '</div>';
            }
        }

        if (exfilHits.length > 0) {
            html += '<h4 style="margin:14px 0 6px;font-size:13px;">Exfiltration Activity (' + exfilHits.length + ')</h4>';
            for (var x = 0; x < exfilHits.length; x++) {
                html += '<div class="diff-card" style="padding:9px 12px;margin-bottom:6px;">' +
                    esc(exfilHits[x].filename || 'Archive') + ' (' + esc(exfilHits[x].stagingsystem || '') + ' → ' + esc(exfilHits[x].exfil_to || '') + ')' +
                    '</div>';
            }
        }

        bodyEl.innerHTML = html;
        modal.classList.add('open');
    };

    window.closeEntityDossier = function () {
        var modal = document.getElementById('modal-entity-dossier');
        if (modal) modal.classList.remove('open');
    };
})();
