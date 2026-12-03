/**
 * Aurora IR — Data & Multiplayer State Coordinator
 *
 * Bridges w2ui grids & visualizations with `backend/persistence_engine.js`:
 * - Non-locking Master Case (`master_case_data`) + Per-Analyst Delta Shards (`analyst_shards`)
 * - Seamless `.fox`, `.aur`, `.json`, and SQLite WAL (`.sqlite` / `.db`) file handling
 * - Live external file change detection across shared network drives / synced folders
 */

var persistenceEngine = require('./backend/persistence_engine');

currentfile = "";
currentmethod = "file";

// Authoritative committed Master Case
master_case_data = persistenceEngine.migrateCaseData(data_template, data_template);

// Map of analyst_id -> shard object
analyst_shards = {};

// Active workspace: 'master' or analyst.id
active_workspace_id = "master";

// Solo-friendly default: Master is directly editable out of the box (can be locked in Preferences for strict review)
master_direct_edit = true;

// Legacy compatibility flag: true whenever current workspace permits editing
lockedByMe = true;

// Active composite view data bound to grids & visualizations
case_data = persistenceEngine.deepClone(master_case_data);

// Active module id in sidebar
active_module_id = "timeline";

// Active filter pill ('all' | 'draft' | 'merged' | 'followup')
active_filter_mode = "all";

// Track last known file mtime to detect external analyst merges without clobbering local work
var _lastMasterMtimeMs = 0;
var _pollWatcherInterval = null;

var GRID_TO_COLLECTION = [
    { grid: 'grd_timeline', col: 'timeline' },
    { grid: 'grd_investigated_systems', col: 'investigated_systems' },
    { grid: 'grd_malware', col: 'malware' },
    { grid: 'grd_accounts', col: 'compromised_accounts' },
    { grid: 'grd_network', col: 'network_indicators' },
    { grid: 'grd_exfiltration', col: 'exfiltration' },
    { grid: 'grd_osint', col: 'osint' },
    { grid: 'grd_systems', col: 'systems' },
    { grid: 'grd_actions', col: 'actions' },
    { grid: 'grd_casenotes', col: 'casenotes' },
    { grid: 'grd_investigators', col: 'investigators' },
    { grid: 'grd_evidence', col: 'evidence' }
];

function normalizeDialogPath(selected) {
    if (!selected) return "";
    if (Array.isArray(selected)) return selected[0] || "";
    if (typeof selected === 'object' && selected.filePath) return selected.filePath;
    if (typeof selected === 'object' && Array.isArray(selected.filePaths)) return selected.filePaths[0] || "";
    return String(selected);
}

function getActiveAnalystProfile() {
    if (active_workspace_id === 'master') {
        return { id: 'master', name: 'Master Case', callsign: 'MASTER', color: '#007AFF', role: 'Master Feed' };
    }
    var shard = analyst_shards[active_workspace_id];
    if (shard && shard.analyst) return shard.analyst;
    var found = (master_case_data.analysts || []).find(function (a) { return a && a.id === active_workspace_id; });
    return found || { id: active_workspace_id, name: active_workspace_id, callsign: active_workspace_id.slice(0, 4).toUpperCase(), color: '#007AFF' };
}

function isCurrentWorkspaceEditable() {
    if (active_workspace_id === 'master') {
        var ownerAllowed = typeof isOwnerSessionActive === 'function' ? isOwnerSessionActive() : true;
        // Admin / Case Owner ALWAYS has full edit, add, delete & visualize control on Master
        if (ownerAllowed) {
            master_direct_edit = true;
            return true;
        }
        return false;
    }
    if (typeof isActiveWorkspaceViewerOnly === 'function' && isActiveWorkspaceViewerOnly()) {
        return false;
    }
    return true;
}

/**
 * Flush inline edits from all w2ui grids into either:
 * - Active analyst's non-locking staging shard (`analyst_shards[active_workspace_id]`), OR
 * - `master_case_data` (only when `active_workspace_id === 'master'` and `master_direct_edit === true`).
 */
var _isSyncingChanges = false;

function flushActiveGridInlineEditor() {
    try {
        var ae = document.activeElement;
        var mainEl = document.getElementById('main');
        if (ae && mainEl && mainEl.contains(ae)) {
            var tag = (ae.tagName || '').toUpperCase();
            if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') {
                if (typeof $ === 'function') {
                    try { $(ae).trigger('change').trigger('blur'); } catch (_) {}
                }
                if (typeof ae.blur === 'function') ae.blur();
            }
        }
    } catch (_) {}
}

function normalizeW2uiListFields(rec) {
    if (!rec || typeof rec !== 'object') return;
    var keys = Object.keys(rec);
    for (var k = 0; k < keys.length; k++) {
        var key = keys[k];
        if (key === 'created_by' || key === 'w2ui') continue;
        var v = rec[key];
        if (v && typeof v === 'object' && !Array.isArray(v) && Object.prototype.hasOwnProperty.call(v, 'text')) {
            rec[key] = v.text;
        }
    }
}

function syncAllChanges() {
    if (_isSyncingChanges) return;
    _isSyncingChanges = true;
    try {
        flushActiveGridInlineEditor();
        var liveCollections = {};
        for (var i = 0; i < GRID_TO_COLLECTION.length; i++) {
            var map = GRID_TO_COLLECTION[i];
            var g = w2ui[map.grid];
            if (!g) continue;
            if (typeof g.mergeChanges === 'function') {
                try { g.mergeChanges(); } catch (_) {}
            }
            if (typeof g.save === 'function') {
                try { g.save(); } catch (_) {}
            }
            var clonedList = persistenceEngine.deepClone(g.records || []);
            for (var rIdx = 0; rIdx < clonedList.length; rIdx++) {
                normalizeW2uiListFields(clonedList[rIdx]);
                if (clonedList[rIdx].w2ui && clonedList[rIdx].w2ui.changes) {
                    delete clonedList[rIdx].w2ui.changes;
                }
            }
            liveCollections[map.col] = clonedList;
        }

        if (active_workspace_id === 'master') {
            if (isCurrentWorkspaceEditable()) {
                var masterAuthor = { id: 'master', name: 'Master Direct', callsign: 'LEAD', color: '#007AFF' };
                for (var m = 0; m < GRID_TO_COLLECTION.length; m++) {
                    var colName = GRID_TO_COLLECTION[m].col;
                    var list = liveCollections[colName] || [];
                    for (var r = 0; r < list.length; r++) {
                        persistenceEngine.ensureRecordMetadata(list[r], masterAuthor, 'merged');
                        list[r].sync_status = 'merged';
                        list[r]._workspace_op = 'master';
                        list[r].recid = r + 1;
                    }
                    master_case_data[colName] = list;
                }
            }
            case_data = persistenceEngine.deepClone(master_case_data);
        } else {
            var profile = getActiveAnalystProfile();
            var updatedShard = persistenceEngine.extractAnalystDeltaFromComposite(
                master_case_data,
                liveCollections,
                profile,
                analyst_shards[active_workspace_id]
            );
            analyst_shards[active_workspace_id] = updatedShard;

            var composite = persistenceEngine.buildCompositeViewForAnalyst(master_case_data, updatedShard);
            case_data = persistenceEngine.deepClone(master_case_data);
            for (var c = 0; c < GRID_TO_COLLECTION.length; c++) {
                var cname = GRID_TO_COLLECTION[c].col;
                case_data[cname] = composite[cname];
            }
        }

        if (typeof updateMultiplayerChrome === 'function') {
            updateMultiplayerChrome();
        }
        if (typeof pushUndoSnapshotIfChanged === 'function') {
            pushUndoSnapshotIfChanged();
        }
        scheduleCrashRecoverySave();
    } finally {
        _isSyncingChanges = false;
    }
}

var _recoverySaveTimer = null;

function getCrashRecoveryFilePath() {
    try {
        var remote = require('electron').remote;
        return require('path').join(remote.app.getPath('userData'), 'aurora_session_recovery.json');
    } catch (_) {
        return null;
    }
}

function scheduleCrashRecoverySave() {
    if (_recoverySaveTimer) clearTimeout(_recoverySaveTimer);
    _recoverySaveTimer = setTimeout(saveCrashRecoverySnapshot, 650);
}

function saveCrashRecoverySnapshot() {
    try {
        var payload = JSON.stringify({
            savedAt: new Date().toISOString(),
            currentfile: currentfile || '',
            active_workspace_id: active_workspace_id || 'master',
            master_direct_edit: !!master_direct_edit,
            master_case_data: master_case_data,
            analyst_shards: analyst_shards
        });
        var fpath = getCrashRecoveryFilePath();
        if (fpath) {
            require('fs').writeFileSync(fpath, payload, 'utf8');
        } else {
            localStorage.setItem('aurora_session_recovery', payload);
        }
    } catch (_) {}
}

function restoreCrashRecoverySnapshot() {
    try {
        var raw = null;
        var fpath = getCrashRecoveryFilePath();
        var fs = fpath ? require('fs') : null;
        if (fpath && fs.existsSync(fpath)) {
            raw = fs.readFileSync(fpath, 'utf8');
        } else {
            raw = localStorage.getItem('aurora_session_recovery');
        }
        if (!raw) return false;
        var snap = JSON.parse(raw);
        if (!snap || !snap.master_case_data) return false;

        master_case_data = persistenceEngine.migrateCaseData(snap.master_case_data, data_template);
        if (typeof applyStudioDictionariesToCase === 'function') applyStudioDictionariesToCase();
        analyst_shards = snap.analyst_shards || {};
        active_workspace_id = snap.active_workspace_id || 'master';
        master_direct_edit = snap.master_direct_edit !== undefined ? snap.master_direct_edit : true;
        if (snap.currentfile && fs && fs.existsSync(snap.currentfile)) {
            currentfile = snap.currentfile;
            updateMasterMtimeTracker();
        }
        return true;
    } catch (_) {
        return false;
    }
}

/**
 * Push `case_data` for the active workspace (`master` or `analyst_id`) into all 12 w2ui grids
 */
function loadActiveWorkspaceIntoGrids() {
    lockedByMe = isCurrentWorkspaceEditable();

    if (active_workspace_id === 'master') {
        case_data = persistenceEngine.deepClone(master_case_data);
        for (var m = 0; m < GRID_TO_COLLECTION.length; m++) {
            var mc = GRID_TO_COLLECTION[m].col;
            var arr = case_data[mc] || [];
            for (var idx = 0; idx < arr.length; idx++) {
                arr[idx].recid = idx + 1;
                arr[idx].sync_status = 'merged';
                arr[idx]._workspace_op = 'master';
            }
        }
    } else {
        var profile = getActiveAnalystProfile();
        if (!analyst_shards[active_workspace_id]) {
            analyst_shards[active_workspace_id] = persistenceEngine.createEmptyAnalystShard(profile, master_case_data.case_id);
        }
        var composite = persistenceEngine.buildCompositeViewForAnalyst(master_case_data, analyst_shards[active_workspace_id]);
        case_data = persistenceEngine.deepClone(master_case_data);
        for (var c = 0; c < GRID_TO_COLLECTION.length; c++) {
            var col = GRID_TO_COLLECTION[c].col;
            case_data[col] = composite[col];
        }
    }

    for (var i = 0; i < GRID_TO_COLLECTION.length; i++) {
        var item = GRID_TO_COLLECTION[i];
        var grid = w2ui[item.grid];
        if (!grid) continue;
        grid.records = persistenceEngine.deepClone(case_data[item.col] || []);
    }

    if (lockedByMe) {
        deactivateReadOnly();
    } else {
        activateReadOnly();
    }

    if (typeof applyWorkspaceFilterPill === 'function') {
        applyWorkspaceFilterPill(active_filter_mode, true);
    }

    // Re-render active custom or visual views on workspace reload
    if (active_module_id === 'overview' && typeof renderCaseOverviewDashboard === 'function') {
        var ovHost = document.getElementById('custom-view-host');
        if (ovHost) renderCaseOverviewDashboard(ovHost);
    } else if (active_module_id === 'vis_timeline') {
        showTimelineView(true);
    } else if (active_module_id === 'lateral') {
        showLateralMovement(true);
    } else if (active_module_id === 'activity') {
        showActivityPlot(true);
    }

    if (typeof updateMultiplayerChrome === 'function') {
        updateMultiplayerChrome();
    }
    if (typeof pushUndoSnapshotIfChanged === 'function') {
        pushUndoSnapshotIfChanged();
    }
    if (typeof updateUndoRedoButtons === 'function') {
        updateUndoRedoButtons();
    }
    scheduleCrashRecoverySave();
}

/**
 * Switch between `[Master Case]` and `[Analyst: <Name>]` tabs cleanly
 */
function switchWorkspaceTab(targetWorkspaceId) {
    if (!targetWorkspaceId) return;
    syncAllChanges();
    // Auto-persist outgoing analyst shard if file is backed on disk
    if (currentfile && active_workspace_id !== 'master' && analyst_shards[active_workspace_id]) {
        try {
            persistenceEngine.saveAnalystShardToDisk(currentfile, analyst_shards[active_workspace_id], 'tab_switch_autosave');
        } catch (e) {
            console.warn('Autosave shard warning:', e);
        }
    }
    active_workspace_id = targetWorkspaceId;
    loadActiveWorkspaceIntoGrids();
}

/**
 * Register a new analyst profile & open their conflict-free personal workspace tab
 */
function registerAnalystWorkspace(name, callsign, colorHex, role, privilege) {
    syncAllChanges();
    var cleanName = String(name || '').trim();
    if (!cleanName) return null;

    var baseId = cleanName.toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '') || ('analyst_' + Date.now());
    var id = baseId;
    var suffix = 2;
    while (analyst_shards[id] && analyst_shards[id].analyst && analyst_shards[id].analyst.name.toLowerCase() !== cleanName.toLowerCase()) {
        id = baseId + '_' + suffix++;
    }

    var priv = String(privilege || 'analyst');
    var profile = persistenceEngine.normalizeAuthor({
        id: id,
        name: cleanName,
        callsign: (callsign || cleanName.slice(0, 4)).toUpperCase(),
        color: colorHex || '#007AFF',
        role: role || 'Incident Responder'
    });
    profile.privilege = priv;

    if (!Array.isArray(master_case_data.analysts)) master_case_data.analysts = [];
    var existingIdx = master_case_data.analysts.findIndex(function (a) { return a && a.id === profile.id; });
    if (existingIdx >= 0) {
        master_case_data.analysts[existingIdx] = profile;
    } else {
        master_case_data.analysts.push(profile);
    }

    // Also add to Investigators lookup if not already present so Owner dropdowns work seamlessly
    if (!Array.isArray(master_case_data.investigators)) master_case_data.investigators = [];
    var hasInv = master_case_data.investigators.some(function (inv) {
        return inv && String(inv.text || '').toUpperCase() === profile.callsign;
    });
    if (!hasInv) {
        var invRec = persistenceEngine.ensureRecordMetadata({
            recid: master_case_data.investigators.length + 1,
            text: profile.callsign,
            full_name: profile.name,
            affiliation: 'IR Team',
            role: profile.role,
            contact_email: '',
            contact_phone: '',
            contact_other: 'Workspace Color: ' + profile.color
        }, profile, 'merged');
        master_case_data.investigators.push(invRec);
    }

    if (!analyst_shards[profile.id]) {
        analyst_shards[profile.id] = persistenceEngine.createEmptyAnalystShard(profile, master_case_data.case_id);
    } else {
        analyst_shards[profile.id].analyst = profile;
    }

    if (currentfile) {
        try {
            persistenceEngine.saveAnalystShardToDisk(currentfile, analyst_shards[profile.id], 'analyst_joined');
            persistenceEngine.atomicWriteJSONSync(currentfile, master_case_data, 5000);
            updateMasterMtimeTracker();
        } catch (err) {
            console.warn('Could not persist new analyst immediately:', err);
        }
    }

    active_workspace_id = profile.id;
    loadActiveWorkspaceIntoGrids();
    return profile;
}

function updateMasterMtimeTracker() {
    if (!currentfile) {
        _lastMasterMtimeMs = 0;
        return;
    }
    try {
        var fs = require('fs');
        if (fs.existsSync(currentfile)) {
            _lastMasterMtimeMs = fs.statSync(currentfile).mtimeMs;
        }
    } catch (_) {}
}

/**
 * Reloads Master Case & peer analyst shards from disk without overwriting local unmerged edits
 */
function updateSOD() {
    if (!currentfile) return true;
    return updateSODFile(true);
}

function readCaseFromPath(filePath) {
    var fs = require('fs');
    var lower = filePath.toLowerCase();
    if (lower.endsWith('.sqlite') || lower.endsWith('.db')) {
        return persistenceEngine.loadCaseFromSqliteWAL(filePath, data_template);
    }
    // Check SQLite magic header on `.aur` just in case it's a SQLite file vs JSON
    var rawBuf = fs.readFileSync(filePath);
    if (rawBuf.length >= 16 && rawBuf.slice(0, 15).toString('ascii') === 'SQLite format 3') {
        return persistenceEngine.loadCaseFromSqliteWAL(filePath, data_template);
    }
    var parsed = JSON.parse(rawBuf.toString('utf8'));
    return persistenceEngine.migrateCaseData(parsed, data_template);
}

function writeMasterCaseToPath(filePath, masterObj, shardsMap) {
    var lower = filePath.toLowerCase();
    masterObj.locked = false;
    masterObj.storage_format_version = storage_format_version;
    if (lower.endsWith('.sqlite') || lower.endsWith('.db')) {
        persistenceEngine.syncCaseToSqliteWAL(filePath, masterObj, shardsMap);
    } else {
        persistenceEngine.atomicWriteJSONSync(filePath, masterObj, 5000);
        // Also maintain optional SQLite WAL mirror in `case_data/<slug>.wal.sqlite` when runtime supports it
        var wsPaths = persistenceEngine.getCaseWorkspacePaths(filePath, null);
        if (wsPaths && wsPaths.sqliteWalMirror) {
            try {
                persistenceEngine.syncCaseToSqliteWAL(wsPaths.sqliteWalMirror, masterObj, shardsMap);
            } catch (_) {}
        }
    }
}

function updateSODFile(preserveCurrentDrafts) {
    var fs = require('fs');
    if (!currentfile || !fs.existsSync(currentfile)) return false;

    if (preserveCurrentDrafts) {
        syncAllChanges();
    }

    var localActiveShardBackup = (preserveCurrentDrafts && active_workspace_id !== 'master' && analyst_shards[active_workspace_id])
        ? persistenceEngine.deepClone(analyst_shards[active_workspace_id])
        : null;

    var loadedMaster = readCaseFromPath(currentfile);
    master_case_data = loadedMaster;
    updateMasterMtimeTracker();

    var diskShards = persistenceEngine.loadAnalystShardsForCase(currentfile);
    var diskIds = Object.keys(diskShards);
    for (var i = 0; i < diskIds.length; i++) {
        var aid = diskIds[i];
        analyst_shards[aid] = diskShards[aid];
        var prof = diskShards[aid].analyst;
        if (prof && !master_case_data.analysts.some(function (a) { return a && a.id === prof.id; })) {
            master_case_data.analysts.push(prof);
        }
    }

    if (localActiveShardBackup) {
        analyst_shards[active_workspace_id] = localActiveShardBackup;
    }

    loadActiveWorkspaceIntoGrids();
    return true;
}

/**
 * Opens New Case modal with customizable IR Playbook Scenario Templates
 */
function newSOD() {
    if (typeof openNewCaseModal === 'function') {
        openNewCaseModal();
        return;
    }
}

function saveSOD(forceSaveAs) {
    return saveSODFile(forceSaveAs);
}

/**
 * Non-locking Save:
 * - If `currentfile` is unset (or `forceSaveAs`), prompts for path and writes Master + all Analyst Shards.
 * - If inside an Analyst Workspace tab, saves ONLY that analyst's delta shard (`case_data/analysts/...`)
 *   atomically without locking or overwriting Master!
 * - If inside Master tab, atomically saves Master Case (`busy_timeout = 5000ms`).
 */
function saveSODFile(forceSaveAs) {
    syncAllChanges();

    var isInitialSave = !currentfile || forceSaveAs;
    if (isInitialSave) {
        const { remote } = require('electron');
        const { dialog } = remote;
        var selected = dialog.showSaveDialog({
            title: 'Save SOC Incident Response (SIR) Case File',
            defaultPath: (master_case_data.case_id || 'SIR_Case') + '.fox',
            filters: [
                { name: 'SOC Incident Response (SIR) Case (.fox / .aur)', extensions: ['fox', 'aur'] },
                { name: 'SQLite WAL Case (.sqlite)', extensions: ['sqlite'] }
            ]
        });
        var chosenPath = normalizeDialogPath(selected);
        if (!chosenPath) {
            return false;
        }
        currentfile = chosenPath;
    }

    try {
        if (isInitialSave || active_workspace_id === 'master') {
            writeMasterCaseToPath(currentfile, master_case_data, analyst_shards);
            updateMasterMtimeTracker();
        }

        // Persist all analyst shards alongside the case file
        var shardIds = Object.keys(analyst_shards);
        for (var i = 0; i < shardIds.length; i++) {
            var sid = shardIds[i];
            if (sid === active_workspace_id || isInitialSave) {
                persistenceEngine.saveAnalystShardToDisk(currentfile, analyst_shards[sid], 'manual_save');
            }
        }

        if (typeof updateMultiplayerChrome === 'function') {
            updateMultiplayerChrome();
        }
        if (typeof showAuroraToast === 'function') {
            if (active_workspace_id !== 'master' && !isInitialSave) {
                showAuroraToast('Saved ' + getActiveAnalystProfile().name + ' draft workspace shard (Master untouched)');
            } else {
                showAuroraToast('Saved Case (' + require('path').basename(currentfile) + ') via WAL atomic sync');
            }
        }
        return true;
    } catch (err) {
        w2alert('Save failed: ' + (err && err.message ? err.message : String(err)));
        return false;
    }
}

/**
 * Open an existing `.fox`, `.aur`, or `.sqlite` case file and automatically migrate v1–v7 -> v8
 */
function openSOD() {
    openSODFile();
}

function openSODFile() {
    const { remote } = require('electron');
    const { dialog } = remote;
    var selected = dialog.showOpenDialog({
        title: 'Open SOC Incident Response (SIR) Case File',
        filters: [
            { name: 'SOC Incident Response (SIR) Case Files (.fox, .aur, .sqlite, .json)', extensions: ['fox', 'aur', 'sqlite', 'db', 'json'] },
            { name: 'All Files', extensions: ['*'] }
        ]
    });
    var chosenPath = normalizeDialogPath(selected);
    if (!chosenPath) return;

    try {
        currentfile = chosenPath;
        analyst_shards = {};
        active_workspace_id = 'master';

        var migratedFrom = null;
        var fs = require('fs');
        var rawPreview = fs.readFileSync(chosenPath);
        if (!(rawPreview.length >= 16 && rawPreview.slice(0, 15).toString('ascii') === 'SQLite format 3')) {
            try {
                var parsedPreview = JSON.parse(rawPreview.toString('utf8'));
                migratedFrom = parsedPreview.storage_format_version;
            } catch (_) {}
        }

        updateSODFile(false);
        if (typeof syncOwnerLockStateOnCaseLoad === 'function') {
            syncOwnerLockStateOnCaseLoad();
        }
        // Ensure any previously registered analysts on the case have loaded or initialized tabs
        var analystsList = master_case_data.analysts || [];
        for (var i = 0; i < analystsList.length; i++) {
            var a = analystsList[i];
            if (a && a.id && !analyst_shards[a.id]) {
                analyst_shards[a.id] = persistenceEngine.createEmptyAnalystShard(a, master_case_data.case_id);
            }
        }

        selectModule('overview');
        if (typeof updateMultiplayerChrome === 'function') {
            updateMultiplayerChrome();
        }
        if (typeof openChooseUserModal === 'function') {
            setTimeout(function () { openChooseUserModal(); }, 60);
        }
        if (typeof showAuroraToast === 'function') {
            var msg = 'Opened ' + require('path').basename(chosenPath) + ' in conflict-free WAL mode';
            if (migratedFrom && migratedFrom < storage_format_version) {
                msg += ' (Migrated v' + migratedFrom + ' → v' + storage_format_version + ')';
            }
            showAuroraToast(msg);
        }
    } catch (err) {
        w2alert('Failed to open case file: ' + (err && err.message ? err.message : String(err)));
    }
}

/**
 * Legacy helper retained for backward compatibility; now non-locking
 */
function releaseLock() {
    master_direct_edit = false;
    loadActiveWorkspaceIntoGrids();
}

function requestLock() {
    master_direct_edit = true;
    loadActiveWorkspaceIntoGrids();
}

function forceUnLock() {
    master_direct_edit = true;
    loadActiveWorkspaceIntoGrids();
}

/**
 * Returns next sequential `recid` for w2ui grid rendering
 */
function getNextRECID(grid) {
    grid.save();
    if (!grid.records || grid.records.length < 1) return 1;
    var highest = 1;
    for (var i = 0; i < grid.records.length; i++) {
        var recid = parseInt(grid.records[i].recid, 10) || 0;
        if (recid > highest) highest = recid;
    }
    return highest + 1;
}

/**
 * Create a new record object stamped with UUIDv7, active analyst attribution, and draft sync_status
 */
function createStampedRecord(grid, extraFields) {
    var author = getActiveAnalystProfile();
    var status = active_workspace_id === 'master' ? 'merged' : 'draft';
    var base = Object.assign({
        recid: getNextRECID(grid),
        record_id: persistenceEngine.generateUUIDv7(),
        created_by: author,
        updated_at: persistenceEngine.nowISO(),
        sync_status: status,
        _workspace_op: status === 'draft' ? 'added' : 'master'
    }, extraFields || {});

    if (active_workspace_id !== 'master' && !base.attribution) {
        base.attribution = author.callsign;
    }
    return base;
}

/////////////////////////
///// Timer Control /////
/////////////////////////

autosave_interval = null;
autoupdate_interval = null;

function startAutoSave() {
    stopAutoSave();
    autosave_interval = setInterval(function () {
        if (!currentfile) return;
        syncAllChanges();
        if (active_workspace_id !== 'master' && analyst_shards[active_workspace_id]) {
            try {
                persistenceEngine.saveAnalystShardToDisk(currentfile, analyst_shards[active_workspace_id], 'periodic_autosave');
            } catch (_) {}
        }
    }, 60 * 1000);

    if (_pollWatcherInterval) clearInterval(_pollWatcherInterval);
    _pollWatcherInterval = setInterval(pollExternalCaseChanges, 4000);
}

function stopAutoSave() {
    if (autosave_interval) clearInterval(autosave_interval);
}

function startAutoUpdate() {}
function stopAutoUpdate() {}

function pollExternalCaseChanges() {
    if (!currentfile) return;
    try {
        var fs = require('fs');
        if (!fs.existsSync(currentfile)) return;
        var stat = fs.statSync(currentfile);
        if (_lastMasterMtimeMs && stat.mtimeMs > _lastMasterMtimeMs + 50) {
            updateSODFile(true);
            if (typeof showAuroraToast === 'function') {
                showAuroraToast('Synced peer updates from Master Case');
            }
        }
    } catch (_) {}
}

/////////////////////////////
///// Systems Management ////
/////////////////////////////

function updateSystems(event) {
    var old_system = event.value_original;
    var new_system = event.value_new;
    if (!old_system) return;

    var records = w2ui.grd_timeline.records;
    for (var i = 0; i < records.length; i++) {
        if (records[i].event_host == old_system) records[i].event_host = new_system;
        if (records[i].event_source_host == old_system) records[i].event_source_host = new_system;
    }
    records = w2ui.grd_investigated_systems.records;
    for (var j = 0; j < records.length; j++) {
        if (records[j].hostname == old_system) records[j].hostname = new_system;
    }
    records = w2ui.grd_malware.records;
    for (var k = 0; k < records.length; k++) {
        if (records[k].hostname == old_system) records[k].hostname = new_system;
    }
    records = w2ui.grd_exfiltration.records;
    for (var x = 0; x < records.length; x++) {
        if (records[x].stagingsystem == old_system) records[x].stagingsystem = new_system;
        if (records[x].original == old_system) records[x].original = new_system;
        if (records[x].exfil_to == old_system) records[x].exfil_to = new_system;
    }
}

///////////////
///// IPC /////
///////////////

function cleanup() {
    try {
        syncAllChanges();
        saveCrashRecoverySnapshot();
        if (currentfile && active_workspace_id !== 'master' && analyst_shards[active_workspace_id]) {
            persistenceEngine.saveAnalystShardToDisk(currentfile, analyst_shards[active_workspace_id], 'app_exit');
        }
    } catch (_) {}
    const remote = require('electron').remote;
    remote.getGlobal('Dirty').is_dirty = false;
    let w = remote.getCurrentWindow();
    w.close();
}
