/**
 * Aurora IR — Multi-Step Undo / Redo History Engine (`Ctrl+Z` / `Ctrl+Y` / `Ctrl+Shift+Z`)
 *
 * Automatically tracks snapshots of the active workspace (Master or Analyst Shard)
 * across all 12 grids so accidental deletions, bulk pastes, inline edits, or
 * image attachments can be undone/redone instantly with zero data loss.
 */

(function () {
    'use strict';

    var MAX_HISTORY_STEPS = 40;
    var _historyByWorkspace = {};
    var _isRestoringHistory = false;

    function getWsKey() {
        return (typeof active_workspace_id === 'string' && active_workspace_id) ? active_workspace_id : 'master';
    }

    function ensureWsBucket(wsKey) {
        if (!_historyByWorkspace[wsKey]) {
            _historyByWorkspace[wsKey] = { undo: [], redo: [] };
        }
        return _historyByWorkspace[wsKey];
    }

    function captureCollectionsSnapshot() {
        var snap = {};
        if (typeof GRID_TO_COLLECTION === 'undefined') return null;
        for (var i = 0; i < GRID_TO_COLLECTION.length; i++) {
            var col = GRID_TO_COLLECTION[i].col;
            var arr = (typeof case_data !== 'undefined' && case_data && Array.isArray(case_data[col]))
                ? case_data[col]
                : [];
            snap[col] = arr;
        }
        var serialized = JSON.stringify(snap);
        return { json: serialized, timestamp: Date.now() };
    }

    window.updateUndoRedoButtons = function () {
        var b = ensureWsBucket(getWsKey());
        var canUndo = b.undo.length > 1;
        var canRedo = b.redo.length > 0;

        var btnUndo = document.getElementById('btn-undo-top');
        var btnRedo = document.getElementById('btn-redo-top');
        if (btnUndo) {
            btnUndo.disabled = !canUndo;
            btnUndo.style.opacity = canUndo ? '1' : '0.38';
            btnUndo.title = canUndo
                ? ('Undo last change (Ctrl+Z) — ' + (b.undo.length - 1) + ' step(s)')
                : 'Nothing to Undo (Ctrl+Z)';
        }
        if (btnRedo) {
            btnRedo.disabled = !canRedo;
            btnRedo.style.opacity = canRedo ? '1' : '0.38';
            btnRedo.title = canRedo
                ? ('Redo change (Ctrl+Y) — ' + b.redo.length + ' step(s)')
                : 'Nothing to Redo (Ctrl+Y)';
        }
    };

    /**
     * Record initial baseline when a case is opened or workspace tab is loaded
     */
    window.resetUndoHistoryForWorkspace = function (wsKey) {
        if (_isRestoringHistory) return;
        var key = wsKey || getWsKey();
        var snap = captureCollectionsSnapshot();
        _historyByWorkspace[key] = {
            undo: snap ? [snap] : [],
            redo: []
        };
        window.updateUndoRedoButtons();
    };

    /**
     * Push a new state if the active workspace collections actually changed
     */
    window.pushUndoSnapshotIfChanged = function () {
        if (_isRestoringHistory) return;
        var key = getWsKey();
        var bucket = ensureWsBucket(key);
        var snap = captureCollectionsSnapshot();
        if (!snap) return;

        if (bucket.undo.length === 0) {
            bucket.undo.push(snap);
            window.updateUndoRedoButtons();
            return;
        }

        var prev = bucket.undo[bucket.undo.length - 1];
        if (prev && prev.json === snap.json) {
            return; // Identical state — skip duplicate entry
        }

        bucket.undo.push(snap);
        if (bucket.undo.length > MAX_HISTORY_STEPS + 1) {
            bucket.undo.shift();
        }
        bucket.redo = [];
        window.updateUndoRedoButtons();
    };

    function applyHistorySnapshot(snap) {
        if (!snap || !snap.json) return;
        var parsed = null;
        try {
            parsed = JSON.parse(snap.json);
        } catch (err) {
            console.error('Undo snapshot parse error:', err);
            return;
        }

        _isRestoringHistory = true;
        try {
            // 1. Push restored collections back into all 12 w2ui grids
            for (var i = 0; i < GRID_TO_COLLECTION.length; i++) {
                var item = GRID_TO_COLLECTION[i];
                var g = w2ui[item.grid];
                var restoredList = parsed[item.col] || [];
                if (g) {
                    g.records = persistenceEngine.deepClone(restoredList);
                    if (typeof g.refresh === 'function') {
                        try { g.refresh(); } catch (_) {}
                    }
                }
            }

            // 2. Sync grids back into master_case_data / active analyst shard cleanly
            syncAllChanges();

            // 3. Re-render active custom/visual view if currently open
            if (active_module_id === 'overview' && typeof renderCaseOverviewDashboard === 'function') {
                var ovHost = document.getElementById('custom-view-host');
                if (ovHost) renderCaseOverviewDashboard(ovHost);
            } else if (active_module_id === 'vis_timeline' && typeof showTimelineView === 'function') {
                showTimelineView(true);
            } else if (active_module_id === 'lateral' && typeof showLateralMovement === 'function') {
                showLateralMovement(true);
            } else if (active_module_id === 'activity' && typeof showActivityPlot === 'function') {
                showActivityPlot(true);
            }
        } finally {
            _isRestoringHistory = false;
            window.updateUndoRedoButtons();
        }
    }

    window.auroraUndo = function () {
        if (!isCurrentWorkspaceEditable()) {
            showAuroraToast('Switch to an editable workspace to Undo');
            return false;
        }
        var bucket = ensureWsBucket(getWsKey());
        if (bucket.undo.length <= 1) {
            showAuroraToast('Nothing to Undo');
            window.updateUndoRedoButtons();
            return false;
        }
        var current = bucket.undo.pop();
        bucket.redo.push(current);
        var target = bucket.undo[bucket.undo.length - 1];
        applyHistorySnapshot(target);
        var remaining = bucket.undo.length - 1;
        showAuroraToast('Undid last change' + (remaining > 0 ? (' (' + remaining + ' more undo available)') : ''));
        return true;
    };

    window.auroraRedo = function () {
        if (!isCurrentWorkspaceEditable()) {
            showAuroraToast('Switch to an editable workspace to Redo');
            return false;
        }
        var bucket = ensureWsBucket(getWsKey());
        if (bucket.redo.length === 0) {
            showAuroraToast('Nothing to Redo');
            window.updateUndoRedoButtons();
            return false;
        }
        var nextState = bucket.redo.pop();
        bucket.undo.push(nextState);
        applyHistorySnapshot(nextState);
        showAuroraToast('Redid change');
        return true;
    };

    // Keyboard shortcuts: Ctrl+Z (Undo), Ctrl+Y / Ctrl+Shift+Z (Redo)
    // Respects native browser text undo when user is actively typing inside an input/textarea!
    document.addEventListener('keydown', function (ev) {
        if (!(ev.ctrlKey || ev.metaKey) || ev.altKey) return;
        var key = (ev.key || '').toLowerCase();
        if (key !== 'z' && key !== 'y') return;

        var ae = document.activeElement;
        var tag = ae ? (ae.tagName || '').toUpperCase() : '';
        if (tag === 'INPUT' || tag === 'TEXTAREA' || (ae && ae.isContentEditable)) {
            return; // Keep native text-box undo/redo intact while typing
        }

        // Ignore if a modal is open
        var openModal = document.querySelector('.hig-backdrop.open');
        if (openModal) return;

        if (key === 'z' && !ev.shiftKey) {
            ev.preventDefault();
            window.auroraUndo();
        } else if (key === 'y' || (key === 'z' && ev.shiftKey)) {
            ev.preventDefault();
            window.auroraRedo();
        }
    });
})();
