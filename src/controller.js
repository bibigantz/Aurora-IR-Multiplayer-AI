/**
 * Aurora IR — Main UI Event Controller, Sidebar Navigation, Segmented Controls & Shortcuts
 */

window.applyAuroraTheme = function (theme, silent) {
    var mode = (theme === 'dark' || theme === 'pink' || theme === 'green') ? theme : 'light';
    try {
        if (document.documentElement && typeof document.documentElement.setAttribute === 'function') {
            document.documentElement.setAttribute('data-theme', mode);
        }
        localStorage.setItem('aurora_theme', mode);
    } catch (_) {}

    var icon = document.getElementById('theme-toggle-icon');
    if (icon) {
        if (mode === 'dark') {
            icon.className = 'fa fa-sun';
            icon.style.color = '#FFB84D';
        } else if (mode === 'pink') {
            icon.className = 'fa fa-heart';
            icon.style.color = '#E12D7B';
        } else if (mode === 'green') {
            icon.className = 'fa fa-leaf';
            icon.style.color = '#1E9E5A';
        } else {
            icon.className = 'fa fa-moon';
            icon.style.color = '';
        }
    }
    var btn = document.getElementById('btn-theme-toggle');
    if (btn) {
        btn.title = 'Theme: ' + mode.charAt(0).toUpperCase() + mode.slice(1) + ' (click to cycle Light → Dark → Pink → Green)';
    }

    var segIds = ['light', 'dark', 'pink', 'green'];
    for (var s = 0; s < segIds.length; s++) {
        var segBtn = document.getElementById('pref-theme-' + segIds[s]);
        if (segBtn) segBtn.classList.toggle('active', segIds[s] === mode);
    }

    // Refresh theme-aware canvas charts if currently viewing them
    if (typeof active_module_id !== 'undefined') {
        if (active_module_id === 'lateral' && typeof showLateralMovement === 'function') {
            showLateralMovement(true);
        } else if (active_module_id === 'activity' && typeof showActivityPlot === 'function') {
            showActivityPlot(true);
        }
    }

    if (!silent && typeof showAuroraToast === 'function') {
        var names = { light: 'Light Mode', dark: 'Dark Mode', pink: 'Apple Pink Mode', green: 'Apple Green Mode' };
        showAuroraToast('Switched to ' + (names[mode] || 'Light Mode'));
    }
};

window.toggleAuroraTheme = function () {
    var cur = 'light';
    try {
        cur = (document.documentElement && document.documentElement.getAttribute('data-theme')) || localStorage.getItem('aurora_theme') || 'light';
    } catch (_) {}
    var order = ['light', 'dark', 'pink', 'green'];
    var idx = order.indexOf(cur);
    var next = order[(idx + 1) % order.length];
    window.applyAuroraTheme(next);
};

var _loadingBarTimer = null;

window.auroraShowLoadingBar = function () {
    var bar = document.getElementById('aurora-loading-bar');
    if (!bar) return;
    if (_loadingBarTimer) {
        clearTimeout(_loadingBarTimer);
        _loadingBarTimer = null;
    }
    bar.classList.remove('done');
    bar.classList.add('active');
};

window.auroraHideLoadingBar = function () {
    var bar = document.getElementById('aurora-loading-bar');
    if (!bar) return;
    bar.classList.add('done');
    if (_loadingBarTimer) clearTimeout(_loadingBarTimer);
    _loadingBarTimer = setTimeout(function () {
        bar.classList.remove('active');
        bar.classList.remove('done');
        _loadingBarTimer = null;
    }, 260);
};

var MODULE_TO_GRID = {
    timeline: 'grd_timeline',
    investigated_systems: 'grd_investigated_systems',
    malware: 'grd_malware',
    accounts: 'grd_accounts',
    network: 'grd_network',
    exfiltration: 'grd_exfiltration',
    osint: 'grd_osint',
    systems: 'grd_systems',
    investigators: 'grd_investigators',
    evidence: 'grd_evidence',
    actions: 'grd_actions',
    casenotes: 'grd_casenotes'
};

function selectModule(moduleId) {
    if (!moduleId) return;
    if (moduleId === 'studio_settings' && typeof requireCaseOwner === 'function') {
        if (!requireCaseOwner('open Customization Studio & Templates', function () { selectModule('studio_settings'); })) {
            return;
        }
    }
    auroraShowLoadingBar();

    var prevWasGrid = ['overview', 'help_guide', 'studio_settings', 'vis_timeline', 'lateral', 'activity'].indexOf(active_module_id) === -1;
    if (prevWasGrid) {
        try {
            syncAllChanges();
        } catch (syncErr) {
            console.warn('syncAllChanges warning during navigation:', syncErr);
        }
    }
    active_module_id = moduleId;

    // Highlight sidebar item
    var sbItems = document.querySelectorAll('.sidebar-item');
    for (var i = 0; i < sbItems.length; i++) {
        sbItems[i].classList.toggle('active', sbItems[i].getAttribute('data-module') === moduleId);
    }

    var helpBtn = document.getElementById('btn-help-top');
    if (helpBtn) helpBtn.classList.toggle('active', moduleId === 'help_guide');

    var mainEl = document.getElementById('main');
    var customHost = document.getElementById('custom-view-host');
    var qaBar = document.getElementById('quick-add-bar');

    if (moduleId === 'overview' || moduleId === 'help_guide' || moduleId === 'studio_settings') {
        if (qaBar) qaBar.style.display = 'none';
        if (mainEl) mainEl.style.display = 'none';
        if (customHost) {
            customHost.style.display = 'block';
            customHost.scrollTop = 0;
            if (moduleId === 'overview' && typeof renderCaseOverviewDashboard === 'function') {
                renderCaseOverviewDashboard(customHost);
            } else if (moduleId === 'studio_settings' && typeof renderCustomizationStudio === 'function') {
                renderCustomizationStudio(customHost);
            } else if (moduleId === 'help_guide' && typeof renderBuiltInHelpPage === 'function') {
                renderBuiltInHelpPage(customHost);
            }
        }
        auroraHideLoadingBar();
        return;
    }

    if (customHost) customHost.style.display = 'none';
    if (mainEl) mainEl.style.display = 'block';
    if (typeof renderQuickAddBar === 'function') {
        renderQuickAddBar();
    }

    try {
        propagateDropdownLookups();
    } catch (ddErr) {
        console.warn('propagateDropdownLookups warning:', ddErr);
    }

    var targetGridName = MODULE_TO_GRID[moduleId];
    var targetGrid = targetGridName ? w2ui[targetGridName] : null;

    if (targetGrid) {
        w2ui.main_layout.content('main', targetGrid);
        // Immediate resize + refresh so rows render without blank flash even when returning from Overview / Visual views
        try {
            if (w2ui.main_layout) w2ui.main_layout.resize();
            if (typeof targetGrid.resize === 'function') targetGrid.resize();
            targetGrid.refresh();
        } catch (_) {}
    } else if (moduleId === 'vis_timeline') {
        showTimelineView();
    } else if (moduleId === 'lateral') {
        showLateralMovement();
    } else if (moduleId === 'activity') {
        showActivityPlot();
    }

    setTimeout(function () {
        if (w2ui.main_layout) w2ui.main_layout.resize();
        if (targetGrid) {
            try {
                if (typeof targetGrid.resize === 'function') targetGrid.resize();
                targetGrid.refresh();
            } catch (_) {}
        }
        if (typeof applyWorkspaceFilterPill === 'function') {
            applyWorkspaceFilterPill(active_filter_mode, true);
        }
        if (typeof bindGridColumnTooltips === 'function') {
            bindGridColumnTooltips();
        }
        auroraHideLoadingBar();
    }, 30);
}

function toggleSidebar() {
    var sb = document.getElementById('aurora-sidebar');
    if (!sb) return;
    sb.classList.toggle('collapsed');
    setTimeout(function () {
        if (w2ui.main_layout) w2ui.main_layout.resize();
    }, 170);
}

function wireStandardGridToolbar(gridObj, extraDefaultsFn) {
    // Inject compact clickable "Imgs" column + "Images" toolbar button onto every grid
    if (gridObj && Array.isArray(gridObj.columns)) {
        var hasImgCol = gridObj.columns.some(function (c) { return c.field === '_imgs'; });
        if (!hasImgCol) {
            gridObj.columns.push({
                field: '_imgs',
                caption: 'Imgs',
                size: '60px',
                attr: 'align=center',
                render: function (record) {
                    return typeof renderAttachmentsCell === 'function' ? renderAttachmentsCell(gridObj.name, record) : '';
                }
            });
        }
    }
    if (gridObj && gridObj.toolbar && Array.isArray(gridObj.toolbar.items)) {
        var hasImgBtn = gridObj.toolbar.items.some(function (it) { return it.id === 'images'; });
        if (!hasImgBtn) {
            gridObj.toolbar.items.push({ type: 'break' });
            gridObj.toolbar.items.push({ id: 'images', type: 'button', caption: 'Images', icon: 'fa fa-image' });
        }
    }
    if (gridObj) {
        if (!Array.isArray(gridObj.menu)) gridObj.menu = [];
        var hasImgMenu = gridObj.menu.some(function (m) { return m.id === 'images'; });
        if (!hasImgMenu) {
            gridObj.menu.push({ id: 'images', text: 'Attach / View Images (Ctrl+V)', icon: 'fa fa-image' });
        }
    }

    gridObj.toolbar.onClick = function (event) {
        switch (event.target) {
            case 'add':
                if (!isCurrentWorkspaceEditable()) {
                    showAuroraToast('Select or add an Analyst Tab to stage new records');
                    return;
                }
                var defaults = extraDefaultsFn ? extraDefaultsFn() : {};
                var rec = createStampedRecord(gridObj, defaults);
                gridObj.add(rec);
                gridObj.refresh();
                if (typeof gridObj.scrollIntoView === 'function' && gridObj.records.length > 0) {
                    try { gridObj.scrollIntoView(gridObj.records.length - 1); } catch (_) {}
                }
                syncAllChanges();
                break;
            case 'remove':
                if (!isCurrentWorkspaceEditable()) {
                    showAuroraToast('Unlock Master or switch to an Analyst Tab to remove rows');
                    return;
                }
                if (typeof hasUserPermission === 'function' && !hasUserPermission('canDeleteRows')) {
                    showAuroraToast('Your permission profile does not allow deleting rows');
                    return;
                }
                var sel = gridObj.getSelection();
                if (!sel || sel.length === 0) {
                    showAuroraToast('Select one or more rows in the table first');
                    return;
                }
                gridObj.remove.apply(gridObj, sel);
                syncAllChanges();
                break;
            case 'images':
                if (typeof openRowAttachmentsModal === 'function') {
                    openRowAttachmentsModal(gridObj.name);
                }
                break;
            case 'import':
                show_import_dialog(gridObj);
                break;
            case 'export':
                export_csv(gridObj);
                break;
        }
    };

    // Whenever an inline edit completes, auto-link hosts into Systems Inventory & sync delta
    var origOnChange = gridObj.onChange;
    gridObj.onChange = function (event) {
        if (origOnChange) origOnChange(event);
        event.onComplete = function () {
            try {
                if (gridObj.records && gridObj.records[event.index] && typeof persistenceEngine === 'object' && persistenceEngine.nowISO) {
                    gridObj.records[event.index].updated_at = persistenceEngine.nowISO();
                }
                var colObj = gridObj.columns[event.column];
                if (colObj && (colObj.field === 'event_host' || colObj.field === 'hostname') && event.value_new && typeof ensureHostInSystemsInventory === 'function') {
                    ensureHostInSystemsInventory(event.value_new);
                }
            } catch (_) {}
            syncAllChanges();
            gridObj.refresh();
        };
    };

    gridObj.onDelete = function (event) {
        event.onComplete = function () {
            syncAllChanges();
        };
    };
}

registerComponents = function () {

    // Wire standard toolbars across all 12 Aurora grids
    wireStandardGridToolbar(w2ui.grd_timeline, function () {
        return { date_time: new Date().toISOString().slice(0, 19).replace('T', ' '), visual: false };
    });
    wireStandardGridToolbar(w2ui.grd_investigated_systems, function () {
        return { date_added: Date.now(), date_updated: Date.now(), verdict: 'Infected', analysis_status: 'In Progress' };
    });
    wireStandardGridToolbar(w2ui.grd_malware, function () {
        return { date_added: Date.now() };
    });
    wireStandardGridToolbar(w2ui.grd_accounts, function () {
        return { date_added: Date.now() };
    });
    wireStandardGridToolbar(w2ui.grd_network, function () {
        return { date_added: Date.now() };
    });
    wireStandardGridToolbar(w2ui.grd_exfiltration, function () {
        return {};
    });
    wireStandardGridToolbar(w2ui.grd_osint, function () {
        return {};
    });
    wireStandardGridToolbar(w2ui.grd_systems, function () {
        return { pin: true };
    });
    wireStandardGridToolbar(w2ui.grd_investigators, function () {
        return {};
    });
    wireStandardGridToolbar(w2ui.grd_evidence, function () {
        return { date_acquired: new Date().toISOString().slice(0, 19).replace('T', ' ') };
    });
    wireStandardGridToolbar(w2ui.grd_actions, function () {
        return { date_added: Date.now(), date_due: Date.now(), status: 'Assigned' };
    });
    wireStandardGridToolbar(w2ui.grd_casenotes, function () {
        return { date_added: Date.now(), owner: getActiveAnalystProfile().callsign };
    });

    w2ui.grd_systems.onChange = function (event) {
        updateSystems(event);
        event.onComplete = function () { syncAllChanges(); };
    };

    w2ui.grd_investigated_systems.onChange = function (event) {
        if (w2ui.grd_investigated_systems.records[event.index]) {
            w2ui.grd_investigated_systems.records[event.index].date_updated = Date.now();
        }
        event.onComplete = function () { syncAllChanges(); };
    };

    // Context Menus
    w2ui.grd_timeline.onMenuClick = function (event) {
        w2ui.grd_timeline.save();
        var src = w2ui.grd_timeline.get(event.recid);
        if (!src) return;
        if (event.menuItem.id === 'dossier') {
            openEntityDossier(src.event_host || src.event_source_host);
        } else if (event.menuItem.id === 'duplicate') {
            w2ui.grd_timeline.add(createStampedRecord(w2ui.grd_timeline, {
                date_time: src.date_time,
                event_host: src.event_host,
                event_type: src.event_type,
                direction: src.direction,
                event_source_host: src.event_source_host,
                killchain: src.killchain,
                event_data: src.event_data,
                notes: src.notes,
                visual: src.visual
            }));
            syncAllChanges();
        }
    };

    w2ui.grd_investigated_systems.onMenuClick = function (event) {
        w2ui.grd_investigated_systems.save();
        var src = w2ui.grd_investigated_systems.get(event.recid);
        if (!src) return;
        if (event.menuItem.id === 'dossier') {
            openEntityDossier(src.hostname);
        } else if (event.menuItem.id === 'to_tl') {
            w2ui.grd_timeline.add(createStampedRecord(w2ui.grd_timeline, {
                event_host: src.hostname,
                event_data: src.summary,
                followup: true,
                visual: true,
                date_time: src.first_compromise
            }));
            syncAllChanges();
            showAuroraToast('Added first compromise timestamp to Timeline');
        } else if (event.menuItem.id === 'duplicate') {
            w2ui.grd_investigated_systems.add(createStampedRecord(w2ui.grd_investigated_systems, {
                hostname: src.hostname,
                verdict: src.verdict,
                summary: src.summary,
                analysis_required: src.analysis_required,
                date_added: Date.now()
            }));
            syncAllChanges();
        }
    };

    w2ui.grd_malware.onMenuClick = function (event) {
        w2ui.grd_malware.save();
        var src = w2ui.grd_malware.get(event.recid);
        if (!src) return;
        switch (event.menuItem.id) {
            case 'dossier':
                openEntityDossier(src.hostname || src.text);
                break;
            case 'duplicate':
                w2ui.grd_malware.add(createStampedRecord(w2ui.grd_malware, {
                    hostname: src.hostname,
                    text: src.text,
                    path_on_disk: src.path_on_disk,
                    md5: src.md5,
                    notes: src.notes,
                    date_added: Date.now()
                }));
                syncAllChanges();
                break;
            case 'to_hosts':
                for (var i = 0; i < w2ui.grd_investigated_systems.records.length; i++) {
                    if (src.hostname && src.hostname == w2ui.grd_investigated_systems.records[i].hostname) {
                        w2alert('Host is already listed in Investigated Systems.');
                        return;
                    }
                }
                w2ui.grd_investigated_systems.add(createStampedRecord(w2ui.grd_investigated_systems, {
                    hostname: src.hostname,
                    summary: 'Malware artifact (' + (src.path_on_disk || '') + (src.text || '') + '). ' + (src.notes || ''),
                    first_compromise: src.creation_date,
                    verdict: 'Infected',
                    date_added: Date.now()
                }));
                syncAllChanges();
                showAuroraToast('Promoted host to Investigated Systems');
                break;
            case 'to_tl':
                w2ui.grd_timeline.add(createStampedRecord(w2ui.grd_timeline, {
                    event_host: src.hostname,
                    event_type: 'Malware',
                    event_data: 'Malware created (' + (src.path_on_disk || '') + (src.text || '') + '). ' + (src.notes || ''),
                    followup: true,
                    visual: true,
                    date_time: src.creation_date
                }));
                syncAllChanges();
                showAuroraToast('Sent malware creation event to Timeline');
                break;
            case 'misp':
                openMispAddMalwarePopup(event.recid);
                break;
            case 'vt':
                check_vt(w2ui.grd_malware, event.recid);
                break;
        }
    };

    w2ui.grd_accounts.onMenuClick = function (event) {
        w2ui.grd_accounts.save();
        var src = w2ui.grd_accounts.get(event.recid);
        if (!src) return;
        if (event.menuItem.id === 'dossier') {
            openEntityDossier(src.account_name || src.sid);
        } else if (event.menuItem.id === 'duplicate') {
            w2ui.grd_accounts.add(createStampedRecord(w2ui.grd_accounts, {
                account_name: src.account_name,
                domain: src.domain,
                sid: src.sid,
                privileges: src.privileges,
                context: src.context,
                date_added: Date.now()
            }));
            syncAllChanges();
        }
    };

    w2ui.grd_systems.onMenuClick = function (event) {
        w2ui.grd_systems.save();
        var src = w2ui.grd_systems.get(event.recid);
        if (!src) return;
        if (event.menuItem.id === 'dossier') {
            openEntityDossier(src.text || src.ip);
        } else if (event.menuItem.id === 'duplicate') {
            w2ui.grd_systems.add(createStampedRecord(w2ui.grd_systems, {
                text: src.text,
                ip: src.ip,
                system_type: src.system_type,
                os: src.os,
                owner: src.owner,
                description: src.description
            }));
            syncAllChanges();
        }
    };

    w2ui.grd_network.onMenuClick = function (event) {
        w2ui.grd_network.save();
        var src = w2ui.grd_network.get(event.recid);
        if (!src) return;
        if (event.menuItem.id === 'dossier') {
            openEntityDossier(src.ip || src.domainname);
        } else if (event.menuItem.id === 'misp') {
            openMispAddNetworkPopup(event.recid);
        } else if (event.menuItem.id === 'duplicate') {
            w2ui.grd_network.add(createStampedRecord(w2ui.grd_network, {
                ip: src.ip,
                domainname: src.domainname,
                port: src.port,
                malware: src.malware,
                context: src.context,
                date_added: Date.now()
            }));
            syncAllChanges();
        }
    };

    w2ui.grd_exfiltration.onMenuClick = function (event) {
        w2ui.grd_exfiltration.save();
        var src = w2ui.grd_exfiltration.get(event.recid);
        if (!src) return;
        if (event.menuItem.id === 'to_tl') {
            w2ui.grd_timeline.add(createStampedRecord(w2ui.grd_timeline, {
                event_host: src.stagingsystem,
                event_source_host: src.exfil_to,
                event_data: (src.filename || 'Archive') + ' exfiltrated.',
                followup: true,
                visual: true,
                event_type: 'Exfil',
                notes: src.notes || '',
                direction: '->',
                date_time: src.exfiltime
            }));
            syncAllChanges();
            showAuroraToast('Added exfiltration event to Timeline');
        } else if (event.menuItem.id === 'duplicate') {
            w2ui.grd_exfiltration.add(createStampedRecord(w2ui.grd_exfiltration, {
                created: src.created,
                exfiltime: src.exfiltime,
                stagingsystem: src.stagingsystem,
                original: src.original,
                exfil_to: src.exfil_to,
                filename: src.filename,
                size: src.size,
                contents: src.contents,
                notes: src.notes
            }));
            syncAllChanges();
        }
    };

    w2ui.grd_evidence.onMenuClick = function (event) {
        w2ui.grd_evidence.save();
        var src = w2ui.grd_evidence.get(event.recid);
        if (!src) return;
        if (event.menuItem.id === 'dossier') {
            openEntityDossier(src.name || src.hash);
        } else if (event.menuItem.id === 'duplicate') {
            w2ui.grd_evidence.add(createStampedRecord(w2ui.grd_evidence, {
                date_acquired: src.date_acquired,
                type: src.type,
                name: src.name,
                description: src.description,
                size: src.size,
                hash: src.hash,
                provider: src.provider,
                location: src.location
            }));
            syncAllChanges();
        }
    };

    // Wire right-click "Attach / View Images" across all 12 grids
    var allGridNames = Object.keys(MODULE_TO_GRID).map(function (k) { return MODULE_TO_GRID[k]; });
    for (var gi = 0; gi < allGridNames.length; gi++) {
        (function (gName) {
            var g = w2ui[gName];
            if (!g) return;
            var prevMenuFn = g.onMenuClick;
            g.onMenuClick = function (event) {
                if (event && event.menuItem && event.menuItem.id === 'images') {
                    if (typeof openRowAttachmentsModal === 'function') openRowAttachmentsModal(gName, event.recid);
                    return;
                }
                if (prevMenuFn) prevMenuFn.call(this, event);
            };
        })(allGridNames[gi]);
    }

    // Apply saved inline image thumbnail height/width preference & saved Dark/Light theme
    if (typeof applyInlineImageThumbnailPref === 'function') {
        applyInlineImageThumbnailPref();
    }
    try {
        var savedTheme = localStorage.getItem('aurora_theme') || 'light';
        window.applyAuroraTheme(savedTheme, true);
    } catch (_) {}

    // MISP & CSV Import popups
    w2ui.grd_add_misp.toolbar.onClick = function (event) {
        if (event.target === 'send') {
            add_attributes_misp(w2ui.grd_add_misp, w2ui.grd_add_misp.getSelection());
        }
    };

    w2ui.grd_import_mapping.toolbar.onClick = function (event) {
        if (event.target === 'import') {
            import_data();
            syncAllChanges();
        }
    };

    // Case Configuration Form
    w2ui.case_form.actions.save = function () {
        master_case_data.case_id = w2ui.case_form.record['caseid'];
        master_case_data.client = w2ui.case_form.record['client'];
        master_case_data.start_date = w2ui.case_form.record['start_date'];
        master_case_data.summary = w2ui.case_form.record['summary'];
        master_case_data.mispserver = w2ui.case_form.record['mispserver'];
        master_case_data.mispapikey = w2ui.case_form.record['mispapikey'];
        master_case_data.mispeventid = w2ui.case_form.record['mispeventid'];
        master_case_data.vtapikey = w2ui.case_form.record['vtapikey'];
        case_data.case_id = master_case_data.case_id;
        case_data.mispserver = master_case_data.mispserver;
        case_data.mispapikey = master_case_data.mispapikey;
        case_data.mispeventid = master_case_data.mispeventid;
        case_data.vtapikey = master_case_data.vtapikey;
        w2popup.close();
        if (typeof updateMultiplayerChrome === 'function') updateMultiplayerChrome();
        showAuroraToast('Updated Case Configuration');
    };

    w2ui.case_form.actions.testmispconnection = function () { misp_connection_test(); };
    w2ui.case_form.actions.testvtconnection = function () { vt_connection_test(); };

    // Electron Menu Accelerators & Renderer Keyboard Shortcuts
    try {
        var ipcRenderer = require('electron').ipcRenderer;
        ipcRenderer.on('aurora:shortcut', function (_ev, cmd) {
            handleGlobalShortcutCommand(cmd);
        });
    } catch (_) {}

    document.addEventListener('keydown', function (e) {
        var mod = e.metaKey || e.ctrlKey;
        if (mod && e.key && e.key.toLowerCase() === 'k') {
            e.preventDefault();
            handleGlobalShortcutCommand('global_search');
        } else if (mod && e.shiftKey && e.key && e.key.toLowerCase() === 'v') {
            e.preventDefault();
            handleGlobalShortcutCommand('paste_payload');
        } else if (mod && !e.shiftKey && e.key && e.key.toLowerCase() === 'm') {
            e.preventDefault();
            handleGlobalShortcutCommand('merge_work');
        } else if (mod && !e.shiftKey && e.key && e.key.toLowerCase() === 'b') {
            e.preventDefault();
            handleGlobalShortcutCommand('toggle_sidebar');
        } else if ((mod && !e.shiftKey && e.key === '/') || e.key === 'F1') {
            e.preventDefault();
            handleGlobalShortcutCommand('open_help');
        } else if (e.key === 'Escape') {
            var pop = document.getElementById('global-search-results');
            if (pop) pop.classList.remove('open');
            if (typeof closeAllPopovers === 'function') closeAllPopovers();
        }
    });

    document.addEventListener('click', function (e) {
        var inMenu = e.target.closest && (e.target.closest('.hig-dropdown-menu') || e.target.closest('#btn-file-menu') || e.target.closest('#btn-prefs-menu'));
        if (!inMenu && typeof closeAllPopovers === 'function') {
            closeAllPopovers();
        }
        var searchPop = document.getElementById('global-search-results');
        var searchInput = document.getElementById('global-search-input');
        if (searchPop && searchPop.classList.contains('open') && !searchPop.contains(e.target) && e.target !== searchInput) {
            searchPop.classList.remove('open');
        }
    });
};

function handleGlobalShortcutCommand(cmd) {
    switch (cmd) {
        case 'new_case': newSOD(); break;
        case 'open_case': openSOD(); break;
        case 'save_case': saveSOD(false); break;
        case 'ai_settings': if (typeof openAISettingsModal === 'function') openAISettingsModal(); break;
        case 'paste_payload': if (typeof openPastePayloadModal === 'function') openPastePayloadModal(); break;
        case 'merge_work': if (typeof openMergeReviewModal === 'function') openMergeReviewModal(); break;
        case 'add_analyst': if (typeof openAddAnalystModal === 'function') openAddAnalystModal(); break;
        case 'wal_sync': updateSOD(); showAuroraToast('Synced latest WAL / shard state from disk'); break;
        case 'toggle_sidebar': toggleSidebar(); break;
        case 'toggle_hints': if (typeof toggleHintsEnabled === 'function') toggleHintsEnabled(); break;
        case 'open_help': selectModule('help_guide'); break;
        case 'global_search':
            var s = document.getElementById('global-search-input');
            if (s) { s.focus(); s.select(); }
            break;
    }
}
