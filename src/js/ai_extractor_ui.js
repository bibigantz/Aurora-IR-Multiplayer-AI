/**
 * Aurora IR — Local LLM Settings & "Paste Payload" Smart Ingestion UI
 */

(function () {
    'use strict';

    var llmBackend = null;
    var ipcRenderer = null;
    try {
        llmBackend = require('./backend/llm_service');
        ipcRenderer = require('electron').ipcRenderer;
    } catch (_) {}

    var _aiConfig = llmBackend ? Object.assign({}, llmBackend.DEFAULT_AI_CONFIG) : {
        providerPreset: 'ollama',
        endpoint: 'http://localhost:11434/v1',
        apiKey: '',
        model: 'llama3.1:8b',
        temperature: 0.1,
        timeoutMs: 45000
    };

    var _stagedPreview = null;
    var _reqCounter = 1;

    var SAMPLE_PAYLOADS = {
        sysmon: [
            '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">',
            '  <System>',
            '    <Provider Name="Microsoft-Windows-Sysmon" />',
            '    <EventID>1</EventID>',
            '    <TimeCreated SystemTime="2026-11-29T09:14:22.410Z" />',
            '    <Computer>FIN-SRV-04.corp.example.local</Computer>',
            '  </System>',
            '  <EventData>',
            '    <Data Name="Image">C:\\ProgramData\\AppSync\\sync_agent.exe</Data>',
            '    <Data Name="CommandLine">sync_agent.exe --config C:\\ProgramData\\AppSync\\task.cfg --endpoint https://updates.example[.]invalid:8443/check</Data>',
            '    <Data Name="User">CORP\\svc_backup</Data>',
            '    <Data Name="TargetUserSid">S-1-5-21-384920192-190283741-884726115-1109</Data>',
            '    <Data Name="Hashes">MD5=a1b2c3d4e5f60718293a4b5c6d7e8f90,SHA256=9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08</Data>',
            '    <Data Name="Signed">false</Data>',
            '  </EventData>',
            '</Event>',
            '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">',
            '  <System>',
            '    <EventID>3</EventID>',
            '    <TimeCreated SystemTime="2026-11-29T09:14:25.902Z" />',
            '    <Computer>FIN-SRV-04.corp.example.local</Computer>',
            '  </System>',
            '  <EventData>',
            '    <Data Name="Image">C:\\ProgramData\\AppSync\\sync_agent.exe</Data>',
            '    <Data Name="User">CORP\\svc_backup</Data>',
            '    <Data Name="DestinationIp">198.51.100.42</Data>',
            '    <Data Name="DestinationHostname">updates.example.invalid</Data>',
            '    <Data Name="DestinationPort">8443</Data>',
            '    <Data Name="Initiated">true</Data>',
            '  </EventData>',
            '</Event>'
        ].join('\n'),
        edr: [
            '2026-11-29T10:02:11Z [HIGH EDR ALERT] Host=DC01-PROD IP=10.20.1.10 OS="Windows Server 2022"',
            'Account: CORP\\adm_jchen (SID: S-1-5-21-384920192-190283741-884726115-512)',
            'Process Tree: services.exe -> C:\\Windows\\Temp\\diag_helper.exe',
            'Command: diag_helper.exe --export-archive C:\\Windows\\Temp\\bundle_01.zip --remote 203.0.113.88',
            'Artifact SHA256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
            '2026-11-29T10:04:49Z Outbound HTTPS transfer from 10.20.1.10 to 203.0.113.88:443 (https://drop.example.invalid/upload)'
        ].join('\n')
    };

    function esc(str) {
        if (str === null || str === undefined) return '';
        return String(str)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;');
    }

    function sendIpcAsync(channel, argsArray, callback) {
        if (ipcRenderer) {
            var reqId = 'req_' + Date.now() + '_' + (_reqCounter++);
            ipcRenderer.once('aurora:ai:response:' + reqId, function (_ev, res) {
                callback(res);
            });
            ipcRenderer.send.apply(ipcRenderer, [channel, reqId].concat(argsArray || []));
            return;
        }
        // Direct Node fallback when running outside IPC
        if (!llmBackend) return callback({ ok: false, error: 'LLM backend unavailable' });
        if (channel === 'aurora:ai:testConnection') {
            llmBackend.testConnection(argsArray[0]).then(callback);
        } else if (channel === 'aurora:ai:fetchModels') {
            llmBackend.fetchModels(argsArray[0]).then(callback);
        } else if (channel === 'aurora:ai:extractPayload') {
            llmBackend.extractPayloadWithLLM(argsArray[0], argsArray[1], argsArray[2]).then(callback);
        }
    }

    window.initAISubsystem = function () {
        try {
            if (ipcRenderer) {
                var loaded = ipcRenderer.sendSync('aurora:ai:getSettingsSync');
                if (loaded && loaded.endpoint) _aiConfig = loaded;
            } else {
                var local = localStorage.getItem('aurora_ai_config');
                if (local) _aiConfig = Object.assign(_aiConfig, JSON.parse(local));
            }
        } catch (_) {}
    };

    /* ======================================================================
       AI Connection Settings Modal
       ====================================================================== */

    window.openAISettingsModal = function () {
        if (typeof requireCaseOwner === 'function' && !requireCaseOwner('configure AI / LLM connection settings', window.openAISettingsModal)) {
            return;
        }
        initAISubsystem();
        var modal = document.getElementById('modal-ai-settings');
        if (!modal) return;

        document.getElementById('ai-endpoint-input').value = _aiConfig.endpoint || 'http://localhost:11434/v1';
        document.getElementById('ai-apikey-input').value = _aiConfig.apiKey || '';
        document.getElementById('ai-model-input').value = _aiConfig.model || 'llama3.1:8b';
        document.getElementById('ai-temp-input').value = String(_aiConfig.temperature !== undefined ? _aiConfig.temperature : 0.1);
        document.getElementById('ai-test-status').innerHTML = '<span style="color:var(--text-tertiary);">Ready to test OpenAI-compatible local or private endpoint.</span>';

        highlightPresetButtons(_aiConfig.providerPreset || 'ollama');
        modal.classList.add('open');
    };

    window.closeAISettingsModal = function () {
        var modal = document.getElementById('modal-ai-settings');
        if (modal) modal.classList.remove('open');
    };

    function highlightPresetButtons(preset) {
        _aiConfig.providerPreset = preset;
        var btns = document.querySelectorAll('#ai-preset-strip .hig-seg-btn');
        for (var i = 0; i < btns.length; i++) {
            btns[i].classList.toggle('active', btns[i].getAttribute('data-preset') === preset);
        }
    }

    window.applyAIPreset = function (preset) {
        highlightPresetButtons(preset);
        var ep = document.getElementById('ai-endpoint-input');
        var md = document.getElementById('ai-model-input');
        if (preset === 'ollama') {
            ep.value = 'http://localhost:11434/v1';
            if (!md.value) md.value = 'llama3.1:8b';
        } else if (preset === 'lmstudio') {
            ep.value = 'http://localhost:1234/v1';
            md.value = 'local-model';
        } else if (preset === 'openwebui') {
            ep.value = 'http://localhost:3000/api';
        } else if (preset === 'vllm') {
            ep.value = 'http://localhost:8000/v1';
        } else if (preset === 'gemini') {
            ep.value = 'https://generativelanguage.googleapis.com/v1beta/openai';
            md.value = 'gemini-2.5-flash';
        }
    };

    function readDraftConfigFromModal() {
        return {
            providerPreset: _aiConfig.providerPreset || 'custom',
            endpoint: document.getElementById('ai-endpoint-input').value.trim() || 'http://localhost:11434/v1',
            apiKey: document.getElementById('ai-apikey-input').value.trim(),
            model: document.getElementById('ai-model-input').value.trim() || 'llama3.1:8b',
            temperature: parseFloat(document.getElementById('ai-temp-input').value) || 0.1,
            timeoutMs: 45000
        };
    }

    window.fetchAIModelsList = function () {
        var cfg = readDraftConfigFromModal();
        var statusEl = document.getElementById('ai-test-status');
        statusEl.innerHTML = '<span style="color:var(--accent-blue);">Querying ' + esc(cfg.endpoint) + '/models…</span>';

        sendIpcAsync('aurora:ai:fetchModels', [cfg], function (res) {
            if (res && res.ok) {
                var sel = document.getElementById('ai-model-datalist');
                if (sel && Array.isArray(res.models)) {
                    sel.innerHTML = res.models.map(function (m) { return '<option value="' + esc(m) + '">'; }).join('');
                    if (res.models.length > 0 && (!cfg.model || cfg.model === 'local-model')) {
                        document.getElementById('ai-model-input').value = res.models[0];
                    }
                }
                statusEl.innerHTML = '<span class="hig-pill hig-pill-green">✓ Fetched ' + (res.models ? res.models.length : 0) + ' model(s) in ' + res.latencyMs + ' ms</span>';
            } else {
                statusEl.innerHTML = '<span class="hig-pill hig-pill-red">✕ Could not fetch models</span> <span style="color:var(--text-secondary);margin-left:6px;">' + esc((res && res.error) || 'Endpoint unreachable') + '</span>';
            }
        });
    };

    window.testAIConnectionNow = function () {
        var cfg = readDraftConfigFromModal();
        var statusEl = document.getElementById('ai-test-status');
        statusEl.innerHTML = '<span style="color:var(--accent-blue);">Testing connection to ' + esc(cfg.endpoint) + '…</span>';

        sendIpcAsync('aurora:ai:testConnection', [cfg], function (res) {
            var dot = document.getElementById('ai-status-dot');
            if (res && res.ok) {
                if (dot) { dot.classList.remove('warning'); }
                var sel = document.getElementById('ai-model-datalist');
                if (sel && Array.isArray(res.models) && res.models.length > 0) {
                    sel.innerHTML = res.models.map(function (m) { return '<option value="' + esc(m) + '">'; }).join('');
                }
                statusEl.innerHTML = '<span class="hig-pill hig-pill-green">✓ Connected • ' + res.latencyMs + ' ms</span> <span style="color:var(--text-secondary);margin-left:6px;">' + (res.models && res.models.length ? ('Available: ' + esc(res.models.slice(0, 4).join(', '))) : 'Endpoint responded HTTP 200') + '</span>';
            } else {
                if (dot) { dot.classList.add('warning'); }
                statusEl.innerHTML = '<span class="hig-pill hig-pill-amber">⚠ Offline / Unreachable</span> <span style="color:var(--text-secondary);margin-left:6px;">' + esc((res && res.error) || 'Connection refused') + ' (Offline Heuristic Parser remains available)</span>';
            }
        });
    };

    window.saveAISettingsFromModal = function () {
        _aiConfig = readDraftConfigFromModal();
        try {
            if (ipcRenderer) {
                ipcRenderer.sendSync('aurora:ai:saveSettingsSync', _aiConfig);
            }
            localStorage.setItem('aurora_ai_config', JSON.stringify(_aiConfig));
        } catch (_) {}
        closeAISettingsModal();
        showAuroraToast('Saved AI Endpoint Settings (' + _aiConfig.model + ')');
    };

    /* ======================================================================
       "Paste Payload (AI Extract)" Drawer & Human-in-the-Loop Preview
       ====================================================================== */

    window.openPastePayloadModal = function () {
        if (typeof hasUserPermission === 'function' && !hasUserPermission('canUseAIExtract')) {
            showAuroraToast('Your permission profile does not allow AI Payload Extraction');
            return;
        }
        initAISubsystem();
        var modal = document.getElementById('modal-paste-payload');
        if (!modal) return;
        var modelLabel = document.getElementById('paste-active-model-pill');
        if (modelLabel) {
            modelLabel.textContent = (_aiConfig.model || 'llama3.1:8b') + ' @ ' + (_aiConfig.endpoint || 'localhost:11434');
        }
        modal.classList.add('open');
        setTimeout(function () {
            var ta = document.getElementById('payload-raw-textarea');
            if (ta) ta.focus();
        }, 60);
    };

    window.closePastePayloadModal = function () {
        var modal = document.getElementById('modal-paste-payload');
        if (modal) modal.classList.remove('open');
    };

    window.loadSampleForensicPayload = function (key) {
        var ta = document.getElementById('payload-raw-textarea');
        if (ta && SAMPLE_PAYLOADS[key]) {
            ta.value = SAMPLE_PAYLOADS[key];
        }
    };

    window.runPayloadExtraction = function (mode) {
        var raw = document.getElementById('payload-raw-textarea').value.trim();
        var statusBanner = document.getElementById('payload-extract-status');
        if (!raw) {
            statusBanner.innerHTML = '<span class="hig-pill hig-pill-amber">Paste raw forensic log text or load a sample payload above first.</span>';
            return;
        }

        statusBanner.innerHTML = '<span style="color:var(--accent-blue);font-weight:500;">' +
            (mode === 'heuristic' ? 'Running deterministic DFIR heuristic extraction…' : 'Extracting structured entities via Local LLM (' + esc(_aiConfig.model) + ')…') +
            '</span>';
        if (typeof auroraShowLoadingBar === 'function') auroraShowLoadingBar();

        sendIpcAsync('aurora:ai:extractPayload', [raw, _aiConfig, { mode: mode || 'llm' }], function (res) {
            if (typeof auroraHideLoadingBar === 'function') auroraHideLoadingBar();
            if (res && res.ok && res.entities) {
                statusBanner.innerHTML = '<span class="hig-pill hig-pill-green">✓ Extracted via ' + esc(res.model || mode) + ' (' + res.latencyMs + ' ms)</span> ' +
                    '<span style="color:var(--text-secondary);margin-left:6px;">Review, edit inline, or uncheck items below before staging to your workspace.</span>';
                prepareStagedPreviewState(res.entities);
            } else if (res && res.fallbackEntities) {
                statusBanner.innerHTML = '<span class="hig-pill hig-pill-amber">⚠ Local LLM unreachable (' + esc(res.error || 'offline') + ') — Showing Offline Heuristic Extraction Preview</span> ' +
                    '<button type="button" class="hig-btn" style="height:24px;font-size:11px;margin-left:8px;" onclick="openAISettingsModal()">Configure AI Endpoint</button>';
                prepareStagedPreviewState(res.fallbackEntities);
            } else {
                statusBanner.innerHTML = '<span class="hig-pill hig-pill-red">Extraction Error: ' + esc((res && res.error) || 'Unknown error') + '</span>';
            }
        });
    };

    function prepareStagedPreviewState(entities) {
        _stagedPreview = {
            timeline_events: (entities.timeline_events || []).map(function (x) { return Object.assign({ _checked: true }, x); }),
            systems: (entities.systems || []).map(function (x) { return Object.assign({ _checked: true }, x); }),
            accounts: (entities.accounts || []).map(function (x) { return Object.assign({ _checked: true }, x); }),
            malware: (entities.malware || []).map(function (x) { return Object.assign({ _checked: true }, x); }),
            network_indicators: (entities.network_indicators || []).map(function (x) { return Object.assign({ _checked: true }, x); })
        };
        renderStagingPreviewCards();
    }

    function countCheckedPreviewItems() {
        if (!_stagedPreview) return 0;
        var total = 0;
        var cats = ['timeline_events', 'systems', 'accounts', 'malware', 'network_indicators'];
        for (var i = 0; i < cats.length; i++) {
            var arr = _stagedPreview[cats[i]] || [];
            for (var j = 0; j < arr.length; j++) {
                if (arr[j]._checked) total++;
            }
        }
        return total;
    }

    window.togglePreviewItemCheck = function (cat, idx, checked) {
        if (_stagedPreview && _stagedPreview[cat] && _stagedPreview[cat][idx]) {
            _stagedPreview[cat][idx]._checked = !!checked;
            updateAddToWorkspaceButtonCount();
        }
    };

    window.updatePreviewItemField = function (cat, idx, field, value) {
        if (_stagedPreview && _stagedPreview[cat] && _stagedPreview[cat][idx]) {
            _stagedPreview[cat][idx][field] = value;
        }
    };

    function updateAddToWorkspaceButtonCount() {
        var btn = document.getElementById('btn-commit-payload-preview');
        if (!btn) return;
        var count = countCheckedPreviewItems();
        btn.style.display = count > 0 || _stagedPreview ? 'inline-flex' : 'none';
        btn.disabled = count === 0;
        var targetLabel = active_workspace_id === 'master'
            ? (master_direct_edit ? 'Master Case' : 'My Analyst Workspace')
            : ('Workspace: ' + getActiveAnalystProfile().name);
        btn.textContent = 'Add to ' + targetLabel + ' (' + count + ')';
    }

    function renderStagingPreviewCards() {
        var container = document.getElementById('payload-staging-preview');
        if (!container || !_stagedPreview) return;

        var html = '';

        // 1. Timeline Events
        if (_stagedPreview.timeline_events.length > 0) {
            html += '<div class="staging-group-card"><div class="staging-group-header">' +
                '<span>1. Timeline Events <span class="hig-pill hig-pill-blue">' + _stagedPreview.timeline_events.length + '</span></span>' +
                '<span style="font-size:11.5px;color:var(--text-tertiary);">Routes → Timeline Grid</span></div>';
            for (var i = 0; i < _stagedPreview.timeline_events.length; i++) {
                var e = _stagedPreview.timeline_events[i];
                html += '<div class="staging-item-row">' +
                    '<input type="checkbox" ' + (e._checked ? 'checked' : '') + ' onchange="togglePreviewItemCheck(\'timeline_events\',' + i + ',this.checked)" style="margin-top:18px;">' +
                    '<div class="staging-inline-grid">' +
                    '  <div class="staging-mini-field"><label>Timestamp (UTC)</label><input class="mono" value="' + esc(e.timestamp_utc) + '" oninput="updatePreviewItemField(\'timeline_events\',' + i + ',\'timestamp_utc\',this.value)"></div>' +
                    '  <div class="staging-mini-field"><label>Event Type</label><input value="' + esc(e.event_type) + '" oninput="updatePreviewItemField(\'timeline_events\',' + i + ',\'event_type\',this.value)"></div>' +
                    '  <div class="staging-mini-field"><label>Host</label><input class="mono" value="' + esc(e.host) + '" oninput="updatePreviewItemField(\'timeline_events\',' + i + ',\'host\',this.value)"></div>' +
                    '  <div class="staging-mini-field"><label>Remote Host / IP</label><input class="mono" value="' + esc(e.remote_host) + '" oninput="updatePreviewItemField(\'timeline_events\',' + i + ',\'remote_host\',this.value)"></div>' +
                    '  <div class="staging-mini-field"><label>MITRE ATT&amp;CK</label><input class="mono" value="' + esc(e.mitre_attack) + '" oninput="updatePreviewItemField(\'timeline_events\',' + i + ',\'mitre_attack\',this.value)"></div>' +
                    '  <div class="staging-mini-field" style="grid-column:1 / -1;"><label>Summary / Process Command Line</label><input class="mono" value="' + esc(e.summary || e.process_command_line) + '" oninput="updatePreviewItemField(\'timeline_events\',' + i + ',\'summary\',this.value)"></div>' +
                    '</div></div>';
            }
            html += '</div>';
        }

        // 2. Systems / Hosts
        if (_stagedPreview.systems.length > 0) {
            html += '<div class="staging-group-card"><div class="staging-group-header">' +
                '<span>2. Systems / Hosts <span class="hig-pill hig-pill-indigo">' + _stagedPreview.systems.length + '</span></span>' +
                '<span style="font-size:11.5px;color:var(--text-tertiary);">Routes → Systems &amp; Investigated Systems</span></div>';
            for (var s = 0; s < _stagedPreview.systems.length; s++) {
                var h = _stagedPreview.systems[s];
                html += '<div class="staging-item-row">' +
                    '<input type="checkbox" ' + (h._checked ? 'checked' : '') + ' onchange="togglePreviewItemCheck(\'systems\',' + s + ',this.checked)" style="margin-top:18px;">' +
                    '<div class="staging-inline-grid">' +
                    '  <div class="staging-mini-field"><label>Hostname</label><input class="mono" value="' + esc(h.hostname) + '" oninput="updatePreviewItemField(\'systems\',' + s + ',\'hostname\',this.value)"></div>' +
                    '  <div class="staging-mini-field"><label>IP Address</label><input class="mono" value="' + esc(h.ip) + '" oninput="updatePreviewItemField(\'systems\',' + s + ',\'ip\',this.value)"></div>' +
                    '  <div class="staging-mini-field"><label>OS</label><input value="' + esc(h.os) + '" oninput="updatePreviewItemField(\'systems\',' + s + ',\'os\',this.value)"></div>' +
                    '  <div class="staging-mini-field"><label>Role</label><input value="' + esc(h.role) + '" oninput="updatePreviewItemField(\'systems\',' + s + ',\'role\',this.value)"></div>' +
                    '  <div class="staging-mini-field"><label>Verdict</label><input value="' + esc(h.compromised_status) + '" oninput="updatePreviewItemField(\'systems\',' + s + ',\'compromised_status\',this.value)"></div>' +
                    '</div></div>';
            }
            html += '</div>';
        }

        // 3. Compromised Accounts
        if (_stagedPreview.accounts.length > 0) {
            html += '<div class="staging-group-card"><div class="staging-group-header">' +
                '<span>3. Compromised Accounts <span class="hig-pill hig-pill-amber">' + _stagedPreview.accounts.length + '</span></span>' +
                '<span style="font-size:11.5px;color:var(--text-tertiary);">Routes → Compromised Accounts Grid</span></div>';
            for (var a = 0; a < _stagedPreview.accounts.length; a++) {
                var ac = _stagedPreview.accounts[a];
                html += '<div class="staging-item-row">' +
                    '<input type="checkbox" ' + (ac._checked ? 'checked' : '') + ' onchange="togglePreviewItemCheck(\'accounts\',' + a + ',this.checked)" style="margin-top:18px;">' +
                    '<div class="staging-inline-grid">' +
                    '  <div class="staging-mini-field"><label>Username</label><input class="mono" value="' + esc(ac.username) + '" oninput="updatePreviewItemField(\'accounts\',' + a + ',\'username\',this.value)"></div>' +
                    '  <div class="staging-mini-field"><label>Domain</label><input class="mono" value="' + esc(ac.domain) + '" oninput="updatePreviewItemField(\'accounts\',' + a + ',\'domain\',this.value)"></div>' +
                    '  <div class="staging-mini-field"><label>SID</label><input class="mono" value="' + esc(ac.sid) + '" oninput="updatePreviewItemField(\'accounts\',' + a + ',\'sid\',this.value)"></div>' +
                    '  <div class="staging-mini-field"><label>Privileges</label><input value="' + esc(ac.privilege_level) + '" oninput="updatePreviewItemField(\'accounts\',' + a + ',\'privilege_level\',this.value)"></div>' +
                    '  <div class="staging-mini-field"><label>Context</label><input value="' + esc(ac.context) + '" oninput="updatePreviewItemField(\'accounts\',' + a + ',\'context\',this.value)"></div>' +
                    '</div></div>';
            }
            html += '</div>';
        }

        // 4. Malware / Files
        if (_stagedPreview.malware.length > 0) {
            html += '<div class="staging-group-card"><div class="staging-group-header">' +
                '<span>4. Malware / Files <span class="hig-pill hig-pill-red">' + _stagedPreview.malware.length + '</span></span>' +
                '<span style="font-size:11.5px;color:var(--text-tertiary);">Routes → Malware/Tools Grid</span></div>';
            for (var m = 0; m < _stagedPreview.malware.length; m++) {
                var ml = _stagedPreview.malware[m];
                var bestHash = ml.sha256 || ml.sha1 || ml.md5 || ml.primary_hash || '';
                html += '<div class="staging-item-row">' +
                    '<input type="checkbox" ' + (ml._checked ? 'checked' : '') + ' onchange="togglePreviewItemCheck(\'malware\',' + m + ',this.checked)" style="margin-top:18px;">' +
                    '<div class="staging-inline-grid">' +
                    '  <div class="staging-mini-field"><label>Filename</label><input class="mono" value="' + esc(ml.filename) + '" oninput="updatePreviewItemField(\'malware\',' + m + ',\'filename\',this.value)"></div>' +
                    '  <div class="staging-mini-field"><label>Path</label><input class="mono" value="' + esc(ml.path) + '" oninput="updatePreviewItemField(\'malware\',' + m + ',\'path\',this.value)"></div>' +
                    '  <div class="staging-mini-field"><label>Hash (SHA256/SHA1/MD5)</label><input class="mono" value="' + esc(bestHash) + '" oninput="updatePreviewItemField(\'malware\',' + m + ',\'primary_hash\',this.value)"></div>' +
                    '  <div class="staging-mini-field"><label>Host</label><input class="mono" value="' + esc(ml.host) + '" oninput="updatePreviewItemField(\'malware\',' + m + ',\'host\',this.value)"></div>' +
                    '  <div class="staging-mini-field"><label>Signed Status</label><input value="' + esc(ml.signed_status) + '" oninput="updatePreviewItemField(\'malware\',' + m + ',\'signed_status\',this.value)"></div>' +
                    '</div></div>';
            }
            html += '</div>';
        }

        // 5. Network Indicators
        if (_stagedPreview.network_indicators.length > 0) {
            html += '<div class="staging-group-card"><div class="staging-group-header">' +
                '<span>5. Network Indicators <span class="hig-pill hig-pill-purple">' + _stagedPreview.network_indicators.length + '</span></span>' +
                '<span style="font-size:11.5px;color:var(--text-tertiary);">Routes → Network Indicators Grid</span></div>';
            for (var n = 0; n < _stagedPreview.network_indicators.length; n++) {
                var ni = _stagedPreview.network_indicators[n];
                html += '<div class="staging-item-row">' +
                    '<input type="checkbox" ' + (ni._checked ? 'checked' : '') + ' onchange="togglePreviewItemCheck(\'network_indicators\',' + n + ',this.checked)" style="margin-top:18px;">' +
                    '<div class="staging-inline-grid">' +
                    '  <div class="staging-mini-field"><label>IP Address</label><input class="mono" value="' + esc(ni.ip) + '" oninput="updatePreviewItemField(\'network_indicators\',' + n + ',\'ip\',this.value)"></div>' +
                    '  <div class="staging-mini-field"><label>Domain</label><input class="mono" value="' + esc(ni.domain) + '" oninput="updatePreviewItemField(\'network_indicators\',' + n + ',\'domain\',this.value)"></div>' +
                    '  <div class="staging-mini-field"><label>Port</label><input class="mono" value="' + esc(ni.port) + '" oninput="updatePreviewItemField(\'network_indicators\',' + n + ',\'port\',this.value)"></div>' +
                    '  <div class="staging-mini-field"><label>Direction</label><input value="' + esc(ni.direction) + '" oninput="updatePreviewItemField(\'network_indicators\',' + n + ',\'direction\',this.value)"></div>' +
                    '  <div class="staging-mini-field"><label>Context / URL</label><input class="mono" value="' + esc(ni.context || ni.url) + '" oninput="updatePreviewItemField(\'network_indicators\',' + n + ',\'context\',this.value)"></div>' +
                    '</div></div>';
            }
            html += '</div>';
        }

        if (!html) {
            html = '<div style="padding:24px;text-align:center;color:var(--text-tertiary);">No structured forensic entities matched in payload.</div>';
        }

        container.innerHTML = html;
        updateAddToWorkspaceButtonCount();
    }

    /**
     * Stage all checked preview entities into the active Analyst Workspace (auto-creating one if on locked Master)
     */
    window.commitPayloadPreviewToWorkspace = function () {
        if (!_stagedPreview) return;
        syncAllChanges();

        // Ensure we stage into a personal analyst workspace if Master is in safe reference mode
        if (active_workspace_id === 'master' && !master_direct_edit) {
            var existingIds = Object.keys(analyst_shards || {});
            if (existingIds.length > 0) {
                switchWorkspaceTab(existingIds[0]);
            } else {
                registerAnalystWorkspace('Lead Responder', 'LEAD', '#007AFF', 'Incident Lead');
            }
        }

        var profile = getActiveAnalystProfile();
        var addedTotal = 0;

        // 1. Systems -> grd_systems + grd_investigated_systems
        var sysArr = _stagedPreview.systems || [];
        for (var s = 0; s < sysArr.length; s++) {
            var sh = sysArr[s];
            if (!sh._checked) continue;
            w2ui.grd_systems.add(createStampedRecord(w2ui.grd_systems, {
                text: sh.hostname,
                ip: sh.ip,
                system_type: sh.role || 'Server',
                os: sh.os || '',
                owner: profile.callsign,
                description: sh.summary || 'AI Payload Extracted Host',
                pin: true
            }));
            w2ui.grd_investigated_systems.add(createStampedRecord(w2ui.grd_investigated_systems, {
                date_added: Date.now(),
                date_updated: Date.now(),
                hostname: sh.hostname,
                verdict: sh.compromised_status || 'Infected',
                summary: sh.summary || ('Extracted host (' + (sh.ip || 'no IP') + ')'),
                analysis_required: true,
                analysis_status: 'In Progress',
                analyst: profile.callsign
            }));
            addedTotal++;
        }

        // 2. Accounts -> grd_accounts
        var accArr = _stagedPreview.accounts || [];
        for (var a = 0; a < accArr.length; a++) {
            var ac = accArr[a];
            if (!ac._checked) continue;
            w2ui.grd_accounts.add(createStampedRecord(w2ui.grd_accounts, {
                date_added: Date.now(),
                account_name: ac.username,
                domain: ac.domain,
                sid: ac.sid,
                privileges: ac.privilege_level,
                last_activity: ac.last_activity || '',
                context: ac.context || 'AI Payload Extracted',
                attribution: profile.callsign
            }));
            addedTotal++;
        }

        // 3. Malware -> grd_malware
        var malArr = _stagedPreview.malware || [];
        for (var m = 0; m < malArr.length; m++) {
            var ml = malArr[m];
            if (!ml._checked) continue;
            var bestHash = ml.primary_hash || ml.sha256 || ml.sha1 || ml.md5 || '';
            var noteParts = [];
            if (ml.signed_status) noteParts.push('Signed: ' + ml.signed_status);
            if (ml.notes) noteParts.push(ml.notes);
            w2ui.grd_malware.add(createStampedRecord(w2ui.grd_malware, {
                date_added: Date.now(),
                text: ml.filename,
                path_on_disk: ml.path,
                creation_date: ml.creation_date || '',
                hostname: ml.host,
                md5: bestHash,
                attribution: profile.callsign,
                notes: noteParts.join(' | ')
            }));
            addedTotal++;
        }

        // 4. Network Indicators -> grd_network
        var netArr = _stagedPreview.network_indicators || [];
        for (var n = 0; n < netArr.length; n++) {
            var ni = netArr[n];
            if (!ni._checked) continue;
            var ctxStr = [ni.direction, ni.url ? ('URL: ' + ni.url) : '', ni.context].filter(Boolean).join(' • ');
            w2ui.grd_network.add(createStampedRecord(w2ui.grd_network, {
                date_added: Date.now(),
                ip: ni.ip,
                domainname: ni.domain,
                port: ni.port ? Number(ni.port) : '',
                last_activity: ni.last_activity || '',
                context: ctxStr,
                attribution: profile.callsign
            }));
            addedTotal++;
        }

        // 5. Timeline Events -> grd_timeline
        var tlArr = _stagedPreview.timeline_events || [];
        for (var t = 0; t < tlArr.length; t++) {
            var ev = tlArr[t];
            if (!ev._checked) continue;
            var notesCombined = [ev.mitre_attack, ev.user ? ('User: ' + ev.user) : ''].filter(Boolean).join(' • ');
            w2ui.grd_timeline.add(createStampedRecord(w2ui.grd_timeline, {
                date_time: ev.timestamp_utc || new Date().toISOString().slice(0, 19).replace('T', ' '),
                event_type: ev.event_type || 'EventLog',
                event_host: ev.host || '',
                direction: ev.direction || (ev.remote_host ? '->' : ''),
                event_source_host: ev.remote_host || '',
                killchain: ev.killchain || 'Exploitation',
                event_data: ev.summary || ev.process_command_line || 'Extracted Timeline Event',
                notes: notesCombined,
                visual: false,
                followup: true,
                attribution: profile.callsign,
                owner: profile.callsign
            }));
            addedTotal++;
        }

        syncAllChanges();
        if (currentfile && active_workspace_id !== 'master' && analyst_shards[active_workspace_id]) {
            try {
                persistenceEngine.saveAnalystShardToDisk(currentfile, analyst_shards[active_workspace_id], 'ai_payload_staged');
            } catch (_) {}
        }

        _stagedPreview = null;
        document.getElementById('payload-staging-preview').innerHTML = '';
        document.getElementById('btn-commit-payload-preview').style.display = 'none';
        closePastePayloadModal();
        loadActiveWorkspaceIntoGrids();
        showAuroraToast('Staged ' + addedTotal + ' extracted artifact(s) into ' + profile.name + ' workspace');
    };
})();
