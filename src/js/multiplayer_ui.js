/**
 * Aurora IR — Multiplayer Workspace UI, Analyst Profile Modal, Merge Review Engine & Global Search
 */

(function () {
    'use strict';

    var _selectedSwatchHex = '#007AFF';
    var _currentMergePlan = null;
    var _mergeResolutions = {};

    function esc(str) {
        if (str === null || str === undefined) return '';
        return String(str)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;');
    }

    window.showAuroraToast = function (message) {
        var stack = document.getElementById('aurora-toast-stack');
        if (!stack) return;
        var el = document.createElement('div');
        el.className = 'aurora-toast';
        el.innerHTML = '<span style="color:#34C759;">●</span><span>' + esc(message) + '</span>';
        stack.appendChild(el);
        setTimeout(function () {
            el.style.opacity = '0';
            el.style.transition = 'opacity 200ms ease';
            setTimeout(function () {
                if (el.parentNode) el.parentNode.removeChild(el);
            }, 220);
        }, 3200);
    };

    window.closeAllPopovers = function () {
        var menus = document.querySelectorAll('.hig-dropdown-menu');
        for (var i = 0; i < menus.length; i++) menus[i].classList.remove('open');
    };

    window.toggleTopPopover = function (menuId, ev) {
        if (ev) ev.stopPropagation();
        var target = document.getElementById(menuId);
        if (!target) return;
        var wasOpen = target.classList.contains('open');
        closeAllPopovers();
        if (!wasOpen) {
            if (typeof syncPrefsPopoverUI === 'function') syncPrefsPopoverUI();
            target.classList.add('open');
        }
    };

    window.syncPrefsPopoverUI = function () {
        var mPill = document.getElementById('prefs-master-edit-pill');
        if (mPill) {
            mPill.textContent = master_direct_edit ? 'Editable' : 'Locked';
            mPill.className = 'hig-pill ' + (master_direct_edit ? 'hig-pill-green' : 'hig-pill-neutral');
        }
        var heBtn = document.getElementById('pref-lang-he');
        var enBtn = document.getElementById('pref-lang-en');
        var isHe = window.auroraDocLang !== 'en';
        if (heBtn) heBtn.classList.toggle('active', isHe);
        if (enBtn) enBtn.classList.toggle('active', !isHe);
    };

    /**
     * Refresh single unified top toolbar, inline Analyst Workspace tabs, and non-zero sidebar badges
     */
    window.updateMultiplayerChrome = function () {
        var cid = (master_case_data && master_case_data.case_id) || 'Untitled Case';
        var caseLabelEl = document.getElementById('case-pill-label');
        if (caseLabelEl) {
            caseLabelEl.textContent = cid;
        }
        var subEl = document.getElementById('file-menu-case-subtitle');
        if (subEl) {
            subEl.textContent = currentfile
                ? (cid + ' • ' + require('path').basename(currentfile))
                : (cid + ' • Unsaved Case');
        }

        // Collect all known analysts
        var seen = {};
        var allAnalysts = [];
        var mAnalysts = (master_case_data && master_case_data.analysts) || [];
        for (var i = 0; i < mAnalysts.length; i++) {
            if (mAnalysts[i] && mAnalysts[i].id && !seen[mAnalysts[i].id]) {
                seen[mAnalysts[i].id] = true;
                allAnalysts.push(mAnalysts[i]);
            }
        }
        var sKeys = Object.keys(analyst_shards || {});
        for (var k = 0; k < sKeys.length; k++) {
            var sh = analyst_shards[sKeys[k]];
            if (sh && sh.analyst && sh.analyst.id && !seen[sh.analyst.id]) {
                seen[sh.analyst.id] = true;
                allAnalysts.push(sh.analyst);
            }
        }

        // Render compact inline Workspace Tabs inside the single top bar
        var tabsEl = document.getElementById('analyst-tabs-container');
        var _btnL = typeof getStudioButtonLabel === 'function' ? getStudioButtonLabel : function (_k, fb) { return fb; };
        if (tabsEl) {
            var html = '';
            if (allAnalysts.length > 0) {
                var isMasterActive = active_workspace_id === 'master';
                var lockMark = !master_direct_edit ? '<i class="fa fa-lock" style="font-size:9.5px;opacity:0.55;"></i>' : '';
                html += '<button class="workspace-tab ' + (isMasterActive ? 'active' : '') + '" data-tooltip-key="tab_master" onclick="switchWorkspaceTab(\'master\')">' +
                    '<span>' + esc(_btnL('master_tab', 'Master')) + '</span>' + lockMark +
                    '</button>';

                var canDeleteUsers = typeof isOwnerSessionActive === 'function' ? isOwnerSessionActive() : true;
                for (var a = 0; a < allAnalysts.length; a++) {
                    var prof = allAnalysts[a];
                    var shard = analyst_shards[prof.id];
                    var draftCount = shard ? persistenceEngine.countStagedChanges(shard) : 0;
                    var isActive = active_workspace_id === prof.id;
                    var isViewer = prof.privilege === 'viewer';
                    var roleIcon = isViewer ? '<i class="fa fa-eye" style="font-size:10px;opacity:0.65;margin-right:3px;" title="Read-Only Viewer"></i>' : '';
                    var delBtn = canDeleteUsers
                        ? '<span style="opacity:0.45;font-size:11px;margin-left:4px;" title="Delete user (Owner only)" onclick="event.stopPropagation(); removeAnalystWorkspaceTab(\'' + esc(prof.id) + '\')">×</span>'
                        : '';
                    html += '<button class="workspace-tab ' + (isActive ? 'active' : '') + '" data-tooltip-key="tab_analyst" onclick="switchWorkspaceTab(\'' + esc(prof.id) + '\')">' +
                        '<span class="workspace-tab-dot" style="background:' + esc(prof.color || '#34C759') + '"></span>' +
                        roleIcon +
                        '<span>' + esc(prof.name) + '</span>' +
                        (draftCount > 0 ? '<span class="workspace-tab-count">' + draftCount + '</span>' : '') +
                        delBtn +
                        '</button>';
                }
            }

            html += '<button class="workspace-add-btn" id="btn-add-analyst" data-tooltip-key="btn_add_analyst" onclick="openAddAnalystModal()">' + esc(_btnL('add_analyst', '+ Analyst')) + '</button>';
            tabsEl.innerHTML = html;
        }
        if (typeof updateOwnerChromeBadge === 'function') updateOwnerChromeBadge();

        // Only display Merge & Drafts Filter when analysts actually exist
        var activeDraftCount = 0;
        if (active_workspace_id !== 'master' && analyst_shards[active_workspace_id]) {
            activeDraftCount = persistenceEngine.countStagedChanges(analyst_shards[active_workspace_id]);
        } else {
            var ids = Object.keys(analyst_shards || {});
            for (var x = 0; x < ids.length; x++) {
                activeDraftCount += persistenceEngine.countStagedChanges(analyst_shards[ids[x]]);
            }
        }

        var mergeBtn = document.getElementById('btn-merge-work');
        var mergeBadge = document.getElementById('merge-count-badge');
        if (mergeBtn) {
            mergeBtn.style.display = allAnalysts.length > 0 ? 'inline-flex' : 'none';
            mergeBtn.classList.toggle('hig-btn-primary', activeDraftCount > 0);
        }
        if (mergeBadge) {
            mergeBadge.style.display = activeDraftCount > 0 ? 'inline-flex' : 'none';
            mergeBadge.textContent = String(activeDraftCount);
        }

        var draftFilterBtn = document.getElementById('btn-draft-filter');
        if (draftFilterBtn) {
            var showDraftToggle = active_workspace_id !== 'master' && activeDraftCount > 0;
            var draftsLabel = _btnL('drafts_only', 'Drafts Only');
            draftFilterBtn.style.display = showDraftToggle ? 'inline-flex' : 'none';
            draftFilterBtn.classList.toggle('hig-btn-tinted', active_filter_mode === 'draft');
            draftFilterBtn.innerHTML = active_filter_mode === 'draft' ? '<span>' + esc(draftsLabel) + ' ✕</span>' : '<span>' + esc(draftsLabel) + '</span>';
        }

        syncPrefsPopoverUI();

        window.updateSidebarNonZeroCounts();
        if (typeof renderQuickAddBar === 'function') {
            renderQuickAddBar();
        }
    };

    window.updateSidebarNonZeroCounts = function () {
        var countMap = {
            timeline: (case_data.timeline || []).length,
            investigated_systems: (case_data.investigated_systems || []).length,
            malware: (case_data.malware || []).length,
            accounts: (case_data.compromised_accounts || []).length,
            network: (case_data.network_indicators || []).length,
            exfiltration: (case_data.exfiltration || []).length,
            osint: (case_data.osint || []).length,
            systems: (case_data.systems || []).length,
            investigators: (case_data.investigators || []).length,
            evidence: (case_data.evidence || []).length,
            actions: (case_data.actions || []).length,
            casenotes: (case_data.casenotes || []).length
        };
        var cKeys = Object.keys(countMap);
        for (var ci = 0; ci < cKeys.length; ci++) {
            var badge = document.getElementById('sb-count-' + cKeys[ci]);
            if (badge) {
                var val = countMap[cKeys[ci]];
                badge.textContent = String(val);
                badge.style.display = val > 0 ? 'inline-block' : 'none';
            }
        }
    };

    window.toggleMasterDirectEdit = function () {
        if (typeof requireCaseOwner === 'function' && !requireCaseOwner('lock or unlock Master direct editing', window.toggleMasterDirectEdit)) {
            return;
        }
        syncAllChanges();
        master_direct_edit = !master_direct_edit;
        loadActiveWorkspaceIntoGrids();
    };

    window.removeAnalystWorkspaceTab = function (analystId) {
        if (!analystId || analystId === 'master') return;
        if (typeof requireCaseOwner === 'function' && !requireCaseOwner('delete a user from this case', function () { window.removeAnalystWorkspaceTab(analystId); })) {
            return;
        }
        var shard = analyst_shards[analystId];
        var drafts = shard ? persistenceEngine.countStagedChanges(shard) : 0;
        var doRemove = function () {
            delete analyst_shards[analystId];
            if (Array.isArray(master_case_data.analysts)) {
                master_case_data.analysts = master_case_data.analysts.filter(function (a) { return a && a.id !== analystId; });
            }
            if (active_workspace_id === analystId) {
                active_workspace_id = 'master';
            }
            active_filter_mode = 'all';
            loadActiveWorkspaceIntoGrids();
            showAuroraToast('Removed analyst workspace tab');
        };
        if (drafts > 0) {
            w2confirm('This workspace has ' + drafts + ' unmerged draft item(s). Remove tab and discard unmerged drafts?', function (ans) {
                if (ans === 'Yes') doRemove();
            });
        } else {
            doRemove();
        }
    };

    /**
     * Filter Pills (`all` | `draft` | `merged` | `followup`) using native w2ui `searchData` + `searchIds`
     */
    window.applyWorkspaceFilterPill = function (mode, silent) {
        active_filter_mode = mode || 'all';
        var draftBtn = document.getElementById('btn-draft-filter');
        if (draftBtn) {
            var dLbl = typeof getStudioButtonLabel === 'function' ? getStudioButtonLabel('drafts_only', 'Drafts Only') : 'Drafts Only';
            draftBtn.classList.toggle('hig-btn-tinted', active_filter_mode === 'draft');
            draftBtn.innerHTML = active_filter_mode === 'draft' ? '<span>' + esc(dLbl) + ' ✕</span>' : '<span>' + esc(dLbl) + '</span>';
        }

        var gridMap = {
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
        var gName = gridMap[active_module_id];
        var g = gName && w2ui[gName];
        if (!g) return;

        if (active_filter_mode === 'all') {
            g.searchData = [];
            g.last.searchIds = [];
            g.last.search = '';
            g.total = g.records.length;
            if (!silent) g.refresh();
            return;
        }

        var matchIndexes = [];
        for (var idx = 0; idx < g.records.length; idx++) {
            var rec = g.records[idx];
            if (!rec) continue;
            if (active_filter_mode === 'draft' && rec.sync_status === 'draft') matchIndexes.push(idx);
            else if (active_filter_mode === 'merged' && rec.sync_status !== 'draft') matchIndexes.push(idx);
            else if (active_filter_mode === 'followup' && (rec.followup || rec.analysis_required)) matchIndexes.push(idx);
        }
        g.searchData = [{ field: 'recid', value: active_filter_mode, operator: 'is' }];
        g.last.searchIds = matchIndexes;
        g.last.search = active_filter_mode;
        g.total = matchIndexes.length;
        g.refresh();
    };

    /* ======================================================================
       "+ Add Analyst" Profile Modal
       ====================================================================== */

    window.openAddAnalystModal = function () {
        var modal = document.getElementById('modal-add-analyst');
        if (!modal) return;

        var swatchesContainer = document.getElementById('analyst-color-swatches');
        if (swatchesContainer) {
            var palette = persistenceEngine.ANALYST_PALETTE;
            var usedCount = Object.keys(analyst_shards || {}).length;
            _selectedSwatchHex = palette[usedCount % palette.length].hex;
            var sHtml = '';
            for (var i = 0; i < palette.length; i++) {
                var p = palette[i];
                sHtml += '<button type="button" class="color-swatch ' + (p.hex === _selectedSwatchHex ? 'selected' : '') + '" ' +
                    'style="background:' + p.hex + '" title="' + esc(p.name) + '" ' +
                    'onclick="selectAnalystSwatch(\'' + p.hex + '\', this)"></button>';
            }
            swatchesContainer.innerHTML = sHtml;
        }

        document.getElementById('analyst-name-input').value = '';
        document.getElementById('analyst-callsign-input').value = '';

        // Populate customizable Investigation Roles & Permission Profiles from Customization Studio
        var roleSel = document.getElementById('analyst-role-select');
        if (roleSel && window.auroraStudioConfig && Array.isArray(window.auroraStudioConfig.investigationRoles)) {
            roleSel.innerHTML = window.auroraStudioConfig.investigationRoles.map(function (r) {
                return '<option value="' + esc(r) + '">' + esc(r) + '</option>';
            }).join('');
        }
        var privSel = document.getElementById('analyst-privilege-select');
        if (privSel && typeof getPermissionProfilesList === 'function') {
            privSel.innerHTML = getPermissionProfilesList().map(function (pr) {
                return '<option value="' + esc(pr.id) + '">' + esc(pr.name) + '</option>';
            }).join('');
        }

        modal.classList.add('open');
        setTimeout(function () {
            document.getElementById('analyst-name-input').focus();
        }, 60);
    };

    window.closeAddAnalystModal = function () {
        var modal = document.getElementById('modal-add-analyst');
        if (modal) modal.classList.remove('open');
    };

    window.selectAnalystSwatch = function (hex, btnEl) {
        _selectedSwatchHex = hex;
        var all = document.querySelectorAll('#analyst-color-swatches .color-swatch');
        for (var i = 0; i < all.length; i++) all[i].classList.remove('selected');
        if (btnEl) btnEl.classList.add('selected');
    };

    window.autoFillCallsign = function (nameVal) {
        var csInput = document.getElementById('analyst-callsign-input');
        if (!csInput || csInput.dataset.manual === 'true') return;
        var clean = String(nameVal || '').trim();
        if (!clean) { csInput.value = ''; return; }
        var parts = clean.split(/\s+/);
        if (parts.length >= 2) {
            csInput.value = (parts[0].slice(0, 2) + parts[1].slice(0, 2)).toUpperCase();
        } else {
            csInput.value = clean.slice(0, 4).toUpperCase();
        }
    };

    window.submitAddAnalystModal = function () {
        var name = document.getElementById('analyst-name-input').value.trim();
        var callsign = document.getElementById('analyst-callsign-input').value.trim();
        var role = document.getElementById('analyst-role-select').value;
        var privEl = document.getElementById('analyst-privilege-select');
        var privilege = privEl ? privEl.value : 'analyst';
        if (!name) {
            document.getElementById('analyst-name-input').focus();
            return;
        }
        var profile = registerAnalystWorkspace(name, callsign, _selectedSwatchHex, role, privilege);
        closeAddAnalystModal();
        if (profile) {
            var pTag = privilege === 'viewer' ? ' [Read-Only Viewer]' : ' [SOC Analyst]';
            showAuroraToast('Workspace ready for ' + profile.name + ' (' + profile.callsign + ')' + pTag);
        }
    };

    /* ======================================================================
       "Merge Work to Master" Diff & Conflict Resolution Drawer
       ====================================================================== */

    window.openMergeReviewModal = function () {
        var canMerge = typeof hasUserPermission === 'function' ? hasUserPermission('canMergeToMaster') : true;
        if (!canMerge && typeof requireCaseOwner === 'function' && !requireCaseOwner('merge analyst work into Master', window.openMergeReviewModal)) {
            return;
        }
        syncAllChanges();

        var targetAnalystId = active_workspace_id;
        if (targetAnalystId === 'master') {
            // Find first analyst with staged changes
            var sIds = Object.keys(analyst_shards || {});
            for (var i = 0; i < sIds.length; i++) {
                if (persistenceEngine.countStagedChanges(analyst_shards[sIds[i]]) > 0) {
                    targetAnalystId = sIds[i];
                    break;
                }
            }
        }

        var modal = document.getElementById('modal-merge-review');
        if (!modal) return;

        if (targetAnalystId === 'master' || !analyst_shards[targetAnalystId]) {
            document.getElementById('merge-review-body').innerHTML =
                '<div style="text-align:center;padding:36px 20px;">' +
                '  <div style="font-size:32px;margin-bottom:8px;">✓</div>' +
                '  <h3 style="margin:0 0 6px;font-size:16px;">All Analyst Workspaces Are Clean</h3>' +
                '  <p style="color:var(--text-secondary);max-width:440px;margin:0 auto 16px;">There are no unmerged draft findings waiting to be committed. Add or switch to an Analyst Workspace tab to stage new forensic artifacts.</p>' +
                '  <button class="hig-btn hig-btn-primary" onclick="closeMergeReviewModal(); openAddAnalystModal();">+ Add Analyst Workspace</button>' +
                '</div>';
            document.getElementById('btn-confirm-merge').style.display = 'none';
            modal.classList.add('open');
            return;
        }

        var shard = analyst_shards[targetAnalystId];
        _currentMergePlan = persistenceEngine.computeMergePlan(master_case_data, shard);
        _currentMergePlan.targetAnalystId = targetAnalystId;
        _mergeResolutions = {};

        for (var idx = 0; idx < _currentMergePlan.items.length; idx++) {
            var it = _currentMergePlan.items[idx];
            _mergeResolutions[it.item_key] = it.default_resolution;
        }

        renderMergeReviewBody();
        modal.classList.add('open');
    };

    function renderMergeReviewBody() {
        var bodyEl = document.getElementById('merge-review-body');
        var confirmBtn = document.getElementById('btn-confirm-merge');
        if (!bodyEl || !_currentMergePlan) return;

        var plan = _currentMergePlan;
        var prof = plan.analyst || { name: 'Analyst', callsign: 'ANA', color: '#007AFF' };

        if (plan.items.length === 0) {
            bodyEl.innerHTML =
                '<div style="text-align:center;padding:36px 20px;">' +
                '  <div style="font-size:32px;margin-bottom:8px;">✓</div>' +
                '  <h3 style="margin:0 0 6px;">No Unmerged Changes for ' + esc(prof.name) + '</h3>' +
                '  <p style="color:var(--text-secondary);">Everything in ' + esc(prof.name) + '\'s workspace is already synced with Master Case.</p>' +
                '</div>';
            confirmBtn.style.display = 'none';
            return;
        }

        confirmBtn.style.display = 'inline-flex';
        confirmBtn.textContent = 'Commit Merge to Master (' + plan.items.length + ')';

        var html = '';
        html += '<div class="summary-stat-strip">' +
            '<div class="stat-card"><div class="stat-card-value">' + plan.counts.total + '</div><div class="stat-card-label">Total Staged Items</div></div>' +
            '<div class="stat-card"><div class="stat-card-value" style="color:var(--accent-green-text)">+' + plan.counts.added + '</div><div class="stat-card-label">New Findings</div></div>' +
            '<div class="stat-card"><div class="stat-card-value" style="color:var(--accent-blue)">' + plan.counts.modified + '</div><div class="stat-card-label">Modified Records</div></div>' +
            '<div class="stat-card"><div class="stat-card-value" style="color:' + (plan.counts.conflicts > 0 ? 'var(--accent-amber-text)' : 'var(--text-tertiary)') + '">' + plan.counts.conflicts + '</div><div class="stat-card-label">Duplicate / Conflict Flags</div></div>' +
            '</div>';

        for (var i = 0; i < plan.items.length; i++) {
            var item = plan.items[i];
            var hasConflict = !!item.conflict;
            var resChoice = _mergeResolutions[item.item_key] || item.default_resolution;
            var opBadge = item.op === 'added'
                ? '<span class="hig-pill hig-pill-green">+ New Record</span>'
                : '<span class="hig-pill hig-pill-blue">✎ Modified</span>';
            var conflictBadge = hasConflict
                ? '<span class="hig-pill hig-pill-amber">⚠ ' + esc(item.conflict.reason) + '</span>'
                : '';

            html += '<div class="diff-card ' + (hasConflict ? 'has-conflict' : '') + '">' +
                '<div style="display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;">' +
                '  <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">' +
                '    <span class="hig-pill hig-pill-neutral">' + esc(item.collection_label) + '</span>' +
                '    ' + opBadge + ' ' + conflictBadge +
                '    <span style="font-weight:600;color:var(--text-primary);">' + esc(item.summary) + '</span>' +
                '  </div>';

            // Resolution segmented control
            if (hasConflict || item.op === 'modified') {
                html += '<div class="hig-segmented" data-item-key="' + esc(item.item_key) + '">' +
                    '<button type="button" class="hig-seg-btn ' + (resChoice === 'update_existing' ? 'active' : '') + '" onclick="setMergeItemResolution(\'' + esc(item.item_key) + '\', \'update_existing\')">Update Existing</button>' +
                    '<button type="button" class="hig-seg-btn ' + (resChoice === 'keep_both' ? 'active' : '') + '" onclick="setMergeItemResolution(\'' + esc(item.item_key) + '\', \'keep_both\')">Keep Both</button>' +
                    '<button type="button" class="hig-seg-btn ' + (resChoice === 'skip' ? 'active' : '') + '" onclick="setMergeItemResolution(\'' + esc(item.item_key) + '\', \'skip\')">Skip</button>' +
                    '</div>';
            } else {
                html += '<div class="hig-segmented" data-item-key="' + esc(item.item_key) + '">' +
                    '<button type="button" class="hig-seg-btn ' + (resChoice === 'commit' ? 'active' : '') + '" onclick="setMergeItemResolution(\'' + esc(item.item_key) + '\', \'commit\')">Include</button>' +
                    '<button type="button" class="hig-seg-btn ' + (resChoice === 'skip' ? 'active' : '') + '" onclick="setMergeItemResolution(\'' + esc(item.item_key) + '\', \'skip\')">Skip</button>' +
                    '</div>';
            }
            html += '</div>';

            // Side-by-side comparison for conflicts or modified records
            if (hasConflict && item.master_record) {
                var compDiffs = item.conflict.comparison_diffs || [];
                html += '<div class="diff-side-by-side">' +
                    '<div class="diff-pane"><div class="diff-pane-title">Existing Master Record</div>' +
                    '<div class="mono-cell">' + esc(item.conflict.master_summary) + '</div>' +
                    '<div style="margin-top:4px;font-size:11px;color:var(--text-tertiary);">UUID: <span class="mono-cell">' + esc(item.conflict.master_record_id) + '</span></div>' +
                    '</div>' +
                    '<div class="diff-pane" style="border-color:rgba(0,122,255,0.28);background:rgba(0,122,255,0.03);"><div class="diff-pane-title">Staged by ' + esc(prof.name) + '</div>' +
                    '<div class="mono-cell">' + esc(item.summary) + '</div>';
                if (compDiffs.length > 0) {
                    html += '<div style="margin-top:6px;font-size:11px;">';
                    for (var cd = 0; cd < Math.min(compDiffs.length, 4); cd++) {
                        html += '<div><strong>' + esc(compDiffs[cd].field) + ':</strong> <span style="color:var(--accent-red-text);text-decoration:line-through;">' + esc(compDiffs[cd].before || '∅') + '</span> → <span style="color:var(--accent-green-text);font-weight:600;">' + esc(compDiffs[cd].after || '∅') + '</span></div>';
                    }
                    html += '</div>';
                }
                html += '</div></div>';
            } else if (item.field_diffs && item.field_diffs.length > 0) {
                html += '<div style="margin-top:8px;display:flex;flex-wrap:wrap;gap:6px;">';
                for (var fd = 0; fd < Math.min(item.field_diffs.length, 6); fd++) {
                    var d = item.field_diffs[fd];
                    if (!d.after && item.op === 'added') continue;
                    html += '<span style="font-size:11.5px;padding:2px 8px;border-radius:6px;background:var(--bg-window);border:var(--border-subtle);">' +
                        '<strong>' + esc(d.field) + ':</strong> ' +
                        (item.op === 'modified' ? '<span style="color:var(--text-tertiary);text-decoration:line-through;">' + esc(d.before || '∅') + '</span> → ' : '') +
                        '<span class="mono-cell">' + esc(String(d.after).slice(0, 80)) + '</span></span>';
                }
                html += '</div>';
            }

            html += '</div>';
        }

        bodyEl.innerHTML = html;
    }

    window.setMergeItemResolution = function (itemKey, resolution) {
        _mergeResolutions[itemKey] = resolution;
        renderMergeReviewBody();
    };

    window.closeMergeReviewModal = function () {
        var modal = document.getElementById('modal-merge-review');
        if (modal) modal.classList.remove('open');
    };

    window.confirmExecuteMerge = function () {
        if (!_currentMergePlan || !_currentMergePlan.targetAnalystId) return;
        var aid = _currentMergePlan.targetAnalystId;
        var shard = analyst_shards[aid];
        if (!shard) return;

        var outcome = persistenceEngine.executeMerge(master_case_data, shard, _mergeResolutions, { keepSkippedInDraft: true });
        master_case_data = outcome.masterData;
        analyst_shards[aid] = outcome.analystShard;

        if (currentfile) {
            try {
                writeMasterCaseToPath(currentfile, master_case_data, analyst_shards);
                persistenceEngine.saveAnalystShardToDisk(currentfile, analyst_shards[aid], 'merged_to_master');
                updateMasterMtimeTracker();
            } catch (err) {
                w2alert('Merged in memory, but failed writing Master file: ' + err.message);
            }
        }

        closeMergeReviewModal();
        loadActiveWorkspaceIntoGrids();
        var totalCommitted = outcome.mergedCount + outcome.updatedCount;
        showAuroraToast('Merged ' + totalCommitted + ' finding(s) to Master Case (Added by ' + shard.analyst.name + ')');
    };

    /* ======================================================================
       Global Spotlight Search (`Cmd/Ctrl + K`) across all 12 Aurora Tables
       ====================================================================== */

    window.runGlobalSpotlightSearch = function (query) {
        var pop = document.getElementById('global-search-results');
        if (!pop) return;
        var q = String(query || '').trim().toLowerCase();
        if (!q) {
            pop.classList.remove('open');
            return;
        }

        syncAllChanges();
        var moduleRoute = {
            timeline: 'timeline',
            investigated_systems: 'investigated_systems',
            malware: 'malware',
            compromised_accounts: 'accounts',
            network_indicators: 'network',
            exfiltration: 'exfiltration',
            osint: 'osint',
            systems: 'systems',
            investigators: 'investigators',
            evidence: 'evidence',
            actions: 'actions',
            casenotes: 'casenotes'
        };

        var hits = [];
        var cols = persistenceEngine.RECORD_COLLECTIONS;
        for (var c = 0; c < cols.length && hits.length < 30; c++) {
            var col = cols[c];
            var list = case_data[col] || [];
            for (var r = 0; r < list.length && hits.length < 30; r++) {
                var rec = list[r];
                var hay = JSON.stringify(rec).toLowerCase();
                if (hay.indexOf(q) !== -1) {
                    hits.push({
                        module: moduleRoute[col] || 'timeline',
                        label: persistenceEngine.COLLECTION_LABELS[col] || col,
                        recid: rec.recid,
                        summary: persistenceEngine.summarizeRecord(col, rec)
                    });
                }
            }
        }

        if (hits.length === 0) {
            pop.innerHTML = '<div style="padding:14px;text-align:center;color:var(--text-tertiary);font-size:12.5px;">No matching artifacts across Case for "' + esc(query) + '"</div>';
        } else {
            var html = '<div style="padding:4px 8px 6px;font-size:11px;font-weight:600;color:var(--text-tertiary);text-transform:uppercase;">Matching Case Artifacts (' + hits.length + ')</div>';
            for (var i = 0; i < hits.length; i++) {
                var h = hits[i];
                html += '<div class="search-hit-item" onclick="jumpToSearchHit(\'' + esc(h.module) + '\', ' + Number(h.recid) + ')">' +
                    '<div style="min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:12.5px;">' + esc(h.summary) + '</div>' +
                    '<span class="hig-pill hig-pill-blue">' + esc(h.label) + '</span>' +
                    '</div>';
            }
            pop.innerHTML = html;
        }
        pop.classList.add('open');
    };

    window.jumpToSearchHit = function (moduleId, recid) {
        var pop = document.getElementById('global-search-results');
        if (pop) pop.classList.remove('open');
        selectModule(moduleId);
        var gridMap = {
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
        var g = w2ui[gridMap[moduleId]];
        if (g && recid) {
            setTimeout(function () {
                g.selectNone();
                g.select(recid);
                g.scrollIntoView(g.get(recid, true));
            }, 80);
        }
    };
})();
