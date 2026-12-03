/**
 * Aurora IR — Case Owner & Role-Based Access Control (RBAC)
 *
 * Roles:
 *  - 'owner'   : Single Case Owner / Admin (PIN-protected). Only the Owner can modify
 *                Case Details / MISP / VT, delete users, change privileges, lock/unlock Master,
 *                merge analyst work into Master, configure AI/LLM, or modify Customization Studio.
 *  - 'analyst' : SOC Analyst / Contributor. Full editing inside their own Analyst Workspace tab.
 *  - 'viewer'  : Read-Only Viewer (Management / CISO / Audit). View dashboards, grids,
 *                dossiers, Lateral Movement, SitRep & Blocklists without editing.
 */

(function () {
    'use strict';

    var _ownerSessionUnlocked = true; // True until a Case Owner with a PIN is configured & locked
    var _pendingOwnerCallback = null;

    function esc(str) {
        if (str === null || str === undefined) return '';
        return String(str)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;');
    }

    function hashPinSync(pin, salt) {
        var raw = String(salt || 'aurora_rbac_v1') + '::' + String(pin || '');
        try {
            var crypto = require('crypto');
            if (crypto && typeof crypto.createHash === 'function') {
                return crypto.createHash('sha256').update(raw).digest('hex');
            }
        } catch (_) {}
        // Pure-JS deterministic fallback hash (browser/Playwright environments)
        var h1 = 0x811c9dc5;
        for (var i = 0; i < raw.length; i++) {
            h1 ^= raw.charCodeAt(i);
            h1 = (h1 + ((h1 << 1) + (h1 << 4) + (h1 << 7) + (h1 << 8) + (h1 << 24))) >>> 0;
        }
        return 'js_' + h1.toString(16) + '_' + raw.length;
    }

    window.getCaseOwner = function () {
        if (typeof master_case_data !== 'undefined' && master_case_data && master_case_data.case_owner && master_case_data.case_owner.name) {
            return master_case_data.case_owner;
        }
        return null;
    };

    window.isOwnerSessionActive = function () {
        var owner = window.getCaseOwner();
        if (!owner) return true; // No owner assigned yet -> open setup mode
        return !!_ownerSessionUnlocked;
    };

    /**
     * Called when opening a saved case from disk: if it has a Case Owner with a PIN,
     * start in locked non-owner mode until the Owner unlocks with their PIN.
     */
    window.syncOwnerLockStateOnCaseLoad = function () {
        var owner = window.getCaseOwner();
        if (owner && owner.pin_hash) {
            _ownerSessionUnlocked = false;
            // Automatically protect Master direct edits when opening an owner-controlled case
            if (typeof master_direct_edit !== 'undefined') {
                master_direct_edit = false;
            }
        } else {
            _ownerSessionUnlocked = true;
        }
        window.updateOwnerChromeBadge();
    };

    /**
     * Get privilege ('owner' | 'analyst' | 'viewer') for a given workspace ID
     */
    window.getWorkspacePrivilege = function (wsId) {
        var targetId = wsId || (typeof active_workspace_id !== 'undefined' ? active_workspace_id : 'master');
        if (targetId === 'master') {
            return window.isOwnerSessionActive() ? 'owner' : 'viewer';
        }
        var owner = window.getCaseOwner();
        if (owner && owner.id === targetId) return 'owner';

        var list = (typeof master_case_data !== 'undefined' && master_case_data && Array.isArray(master_case_data.analysts))
            ? master_case_data.analysts
            : [];
        for (var i = 0; i < list.length; i++) {
            if (list[i] && list[i].id === targetId) {
                return list[i].privilege || 'analyst';
            }
        }
        var shard = (typeof analyst_shards !== 'undefined' && analyst_shards) ? analyst_shards[targetId] : null;
        if (shard && shard.analyst && shard.analyst.privilege) return shard.analyst.privilege;
        return 'analyst';
    };

    window.getPermissionProfilesList = function () {
        if (window.auroraStudioConfig && Array.isArray(window.auroraStudioConfig.permissionProfiles) && window.auroraStudioConfig.permissionProfiles.length > 0) {
            return window.auroraStudioConfig.permissionProfiles;
        }
        return [
            { id: 'analyst', name: '⚡ SOC Analyst (Standard)', canEditOwnWorkspace: true, canDeleteRows: true, canUseAIExtract: true, canExportReports: true, canMergeToMaster: false, canEditCaseSettings: false },
            { id: 'viewer', name: '👁 Read-Only Viewer', canEditOwnWorkspace: false, canDeleteRows: false, canUseAIExtract: false, canExportReports: true, canMergeToMaster: false, canEditCaseSettings: false }
        ];
    };

    window.getPermissionProfileById = function (privId) {
        var list = window.getPermissionProfilesList();
        for (var i = 0; i < list.length; i++) {
            if (list[i].id === privId) return list[i];
        }
        if (privId === 'viewer') {
            return { id: 'viewer', name: '👁 Read-Only Viewer', canEditOwnWorkspace: false, canDeleteRows: false, canUseAIExtract: false, canExportReports: true, canMergeToMaster: false, canEditCaseSettings: false };
        }
        return list[0];
    };

    window.getActiveUserPermissions = function () {
        if (window.isOwnerSessionActive()) {
            return { id: 'owner', name: '👑 Case Owner', canEditOwnWorkspace: true, canDeleteRows: true, canUseAIExtract: true, canExportReports: true, canMergeToMaster: true, canEditCaseSettings: true };
        }
        var wsId = typeof active_workspace_id !== 'undefined' ? active_workspace_id : 'master';
        if (wsId === 'master') {
            return { id: 'viewer', name: 'Read-Only Master', canEditOwnWorkspace: false, canDeleteRows: false, canUseAIExtract: false, canExportReports: true, canMergeToMaster: false, canEditCaseSettings: false };
        }
        var privId = window.getWorkspacePrivilege(wsId);
        return window.getPermissionProfileById(privId);
    };

    window.hasUserPermission = function (capKey) {
        if (window.isOwnerSessionActive()) return true;
        var perms = window.getActiveUserPermissions();
        return !!(perms && perms[capKey]);
    };

    window.isActiveWorkspaceViewerOnly = function () {
        if (typeof active_workspace_id === 'undefined' || active_workspace_id === 'master') return false;
        return !window.hasUserPermission('canEditOwnWorkspace');
    };

    /**
     * Enforce Case Owner privilege for admin-only operations.
     * Returns true if allowed; otherwise opens Owner PIN unlock prompt (or shows error toast).
     */
    window.requireCaseOwner = function (actionLabel, onUnlockedCallback) {
        if (window.isOwnerSessionActive()) {
            return true;
        }
        var owner = window.getCaseOwner();
        _pendingOwnerCallback = typeof onUnlockedCallback === 'function' ? onUnlockedCallback : null;
        window.openOwnerUnlockModal(actionLabel || 'perform this admin action', owner);
        return false;
    };

    window.updateOwnerChromeBadge = function () {
        var btn = document.getElementById('btn-owner-badge');
        var label = document.getElementById('owner-badge-text');
        var owner = window.getCaseOwner();
        var _btnL = typeof getStudioButtonLabel === 'function' ? getStudioButtonLabel : function (_k, fb) { return fb; };
        if (btn && label) {
            if (!owner) {
                label.textContent = _btnL('set_owner', 'Set Owner');
                btn.className = 'hig-btn';
                btn.title = 'Assign a Case Owner & Admin PIN for this case';
            } else if (_ownerSessionUnlocked) {
                label.textContent = owner.callsign || owner.name;
                btn.className = 'hig-btn hig-btn-tinted';
                btn.title = 'Case Owner Unlocked (' + owner.name + ') — Click to manage users or lock Admin Mode';
            } else {
                label.textContent = _btnL('owner_locked', 'Locked');
                btn.className = 'hig-btn';
                btn.title = 'Case Owner: ' + owner.name + ' (Admin Mode Locked) — Click to unlock with Owner PIN';
            }
        }
        var prefsPill = document.getElementById('prefs-owner-pill');
        if (prefsPill) {
            if (!owner) {
                prefsPill.textContent = 'Unassigned';
                prefsPill.className = 'hig-pill hig-pill-neutral';
            } else if (_ownerSessionUnlocked) {
                prefsPill.textContent = 'Owner: ' + (owner.callsign || owner.name);
                prefsPill.className = 'hig-pill hig-pill-amber';
            } else {
                prefsPill.textContent = 'Locked (' + (owner.callsign || owner.name) + ')';
                prefsPill.className = 'hig-pill hig-pill-red';
            }
        }
    };

    /* ======================================================================
       Owner & User Privileges Management Modal (`#modal-owner-rbac`)
       ====================================================================== */

    window.openOwnerRbacModal = function () {
        var modal = document.getElementById('modal-owner-rbac');
        if (!modal) return;
        renderOwnerRbacModalBody();
        modal.classList.add('open');
    };

    window.closeOwnerRbacModal = function () {
        var modal = document.getElementById('modal-owner-rbac');
        if (modal) modal.classList.remove('open');
    };

    function renderOwnerRbacModalBody() {
        var host = document.getElementById('owner-rbac-body');
        if (!host) return;
        var owner = window.getCaseOwner();
        var unlocked = window.isOwnerSessionActive();
        var analysts = (master_case_data && Array.isArray(master_case_data.analysts)) ? master_case_data.analysts : [];

        var html = '';

        // Section 1: Case Owner Card
        if (!owner) {
            html +=
                '<div class="rbac-owner-card">' +
                '  <div style="font-weight:700;font-size:14px;margin-bottom:4px;"><i class="fa fa-crown" style="color:#FF9500;margin-right:6px;"></i>Assign Case Owner (Single Admin)</div>' +
                '  <p style="margin:0 0 12px;font-size:12px;color:var(--text-secondary);">Only the Case Owner can modify Case Settings / APIs, delete users, change user privileges, lock/unlock Master, merge analyst work, or edit Customization Studio.</p>' +
                '  <div class="hig-field-grid">' +
                '    <div class="hig-field" style="margin-bottom:8px;"><label class="hig-label">Owner Full Name</label><input id="rbac-set-owner-name" class="hig-input" placeholder="e.g. Noa Barak (IR Lead)"></div>' +
                '    <div class="hig-field" style="margin-bottom:8px;"><label class="hig-label">Callsign</label><input id="rbac-set-owner-cs" class="hig-input mono" maxlength="10" placeholder="NOAB"></div>' +
                '  </div>' +
                '  <div class="hig-field" style="margin-bottom:12px;"><label class="hig-label">Owner Admin PIN / Passphrase <span style="font-weight:400;color:var(--text-tertiary);">(stored as SHA-256 hash)</span></label><input id="rbac-set-owner-pin" type="password" class="hig-input mono" placeholder="Enter PIN or passphrase (min 4 chars)"></div>' +
                '  <button type="button" class="hig-btn hig-btn-primary" onclick="assignCaseOwnerFromModal()"><i class="fa fa-crown"></i> Set Case Owner &amp; Enable Admin Protection</button>' +
                '</div>';
        } else {
            html +=
                '<div class="rbac-owner-card">' +
                '  <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;">' +
                '    <div>' +
                '      <div style="display:flex;align-items:center;">' +
                '        <i class="fa fa-crown" style="color:#FF9500;margin-right:7px;font-size:15px;"></i>' +
                '        <strong style="font-size:14.5px;">' + esc(owner.name) + '</strong>' +
                '        <span class="hig-pill hig-pill-amber mono-cell" style="margin-left:8px;">' + esc(owner.callsign || 'OWNER') + '</span>' +
                '        <span class="hig-pill ' + (unlocked ? 'hig-pill-green' : 'hig-pill-red') + '" style="margin-left:6px;">' + (unlocked ? 'Admin Unlocked' : 'Admin Locked') + '</span>' +
                '      </div>' +
                '      <div style="font-size:11.5px;color:var(--text-secondary);margin-top:4px;">Exclusive control over Case Settings, User Deletion, Privilege Assignment, Master Merge, AI Settings &amp; Studio.</div>' +
                '    </div>' +
                '    <div style="margin-top:6px;">' +
                (unlocked
                    ? '<button type="button" class="hig-btn" onclick="lockOwnerAdminSession()"><i class="fa fa-lock"></i> Lock Admin Mode</button>'
                    : '<button type="button" class="hig-btn hig-btn-primary" onclick="openOwnerUnlockModal(\'manage case owner & user privileges\')"><i class="fa fa-unlock"></i> Unlock as Owner…</button>') +
                '    </div>' +
                '  </div>' +
                '</div>';
        }

        // Section 2: Users & Privileges Table
        html +=
            '<div style="margin-top:16px;">' +
            '  <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:8px;">' +
            '    <strong style="font-size:13px;">Case Users &amp; Privileges (' + analysts.length + ')</strong>' +
            (unlocked
                ? '<button type="button" class="hig-btn hig-btn-tinted" style="height:26px;font-size:11.5px;" onclick="closeOwnerRbacModal(); openAddAnalystModal();">+ Add User with Privilege</button>'
                : '<span style="font-size:11.5px;color:var(--text-tertiary);">Unlock as Owner to edit privileges or delete users</span>') +
            '  </div>';

        if (analysts.length === 0) {
            html += '<div style="padding:18px;text-align:center;border:var(--border-hairline);border-radius:10px;color:var(--text-tertiary);font-size:12px;">No analyst users added to this case yet. Click <strong>+ Analyst</strong> in the top bar to add SOC analysts or read-only viewers.</div>';
        } else {
            html += '<table class="glossary-table" style="width:100%;"><thead><tr><th>User</th><th>Callsign</th><th>Privilege</th><th style="text-align:right;">Actions</th></tr></thead><tbody>';
            var allProfiles = window.getPermissionProfilesList();
            for (var i = 0; i < analysts.length; i++) {
                var u = analysts[i];
                var priv = u.privilege || 'analyst';
                var pObj = window.getPermissionProfileById(priv);
                var privLabel = pObj ? pObj.name : priv;
                var optsHtml = allProfiles.map(function (pr) {
                    return '<option value="' + esc(pr.id) + '" ' + (priv === pr.id ? 'selected' : '') + '>' + esc(pr.name) + '</option>';
                }).join('');
                html += '<tr>' +
                    '<td><span class="tab-color-dot" style="display:inline-block;margin-right:6px;background:' + esc(u.color || '#007AFF') + ';"></span><strong>' + esc(u.name) + '</strong> <span style="font-size:11px;color:var(--text-tertiary);">' + esc(u.role || '') + '</span></td>' +
                    '<td class="mono-cell">' + esc(u.callsign || '') + '</td>' +
                    '<td>' +
                    (unlocked
                        ? '<select class="hig-select" style="height:26px;font-size:11.5px;padding:1px 6px;width:185px;" onchange="changeUserPrivilege(\'' + esc(u.id) + '\', this.value)">' + optsHtml + '</select>'
                        : '<span class="hig-pill ' + (!pObj.canEditOwnWorkspace ? 'hig-pill-neutral' : 'hig-pill-blue') + '">' + esc(privLabel) + '</span>') +
                    '</td>' +
                    '<td style="text-align:right;">' +
                    (unlocked
                        ? '<button type="button" class="hig-btn hig-btn-subtle" style="height:24px;font-size:11px;color:var(--accent-red-text);" onclick="ownerDeleteUserFromModal(\'' + esc(u.id) + '\')"><i class="fa fa-trash"></i> Delete</button>'
                        : '<span style="font-size:11px;color:var(--text-tertiary);">Owner only</span>') +
                    '</td>' +
                    '</tr>';
            }
            html += '</tbody></table>';
        }
        html += '</div>';

        // Section 3: Owner-only Admin Actions (Change PIN)
        if (owner && unlocked) {
            html +=
                '<div style="margin-top:16px;padding-top:12px;border-top:var(--border-hairline);display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;">' +
                '  <div style="display:flex;align-items:center;">' +
                '    <input id="rbac-new-pin-input" type="password" class="hig-input mono" style="height:28px;width:210px;margin-right:8px;" placeholder="New Owner PIN (min 4 chars)">' +
                '    <button type="button" class="hig-btn" style="height:28px;font-size:11.5px;" onclick="updateOwnerPinFromModal()">Update Owner PIN</button>' +
                '  </div>' +
                '  <button type="button" class="hig-btn hig-btn-subtle" style="font-size:11.5px;color:var(--accent-red-text);" onclick="clearCaseOwnerFromModal()">Remove Owner Lock</button>' +
                '</div>';
        }

        host.innerHTML = html;
    }

    window.assignCaseOwnerFromModal = function () {
        var nameEl = document.getElementById('rbac-set-owner-name');
        var csEl = document.getElementById('rbac-set-owner-cs');
        var pinEl = document.getElementById('rbac-set-owner-pin');
        var name = nameEl ? nameEl.value.trim() : '';
        var pin = pinEl ? pinEl.value.trim() : '';
        if (!name) {
            showAuroraToast('Enter the Case Owner name');
            if (nameEl) nameEl.focus();
            return;
        }
        if (pin.length < 4) {
            showAuroraToast('Owner PIN must be at least 4 characters');
            if (pinEl) pinEl.focus();
            return;
        }
        var cs = (csEl && csEl.value.trim()) ? csEl.value.trim().toUpperCase() : name.slice(0, 4).toUpperCase();
        var salt = 'own_' + Date.now();
        master_case_data.case_owner = {
            id: 'owner_' + Date.now(),
            name: name,
            callsign: cs,
            salt: salt,
            pin_hash: hashPinSync(pin, salt),
            created_at: new Date().toISOString()
        };
        case_data.case_owner = master_case_data.case_owner;
        _ownerSessionUnlocked = true;
        if (typeof master_direct_edit !== 'undefined') master_direct_edit = true;
        window.updateOwnerChromeBadge();
        if (typeof loadActiveWorkspaceIntoGrids === 'function') loadActiveWorkspaceIntoGrids();
        if (typeof updateMultiplayerChrome === 'function') updateMultiplayerChrome();
        if (typeof scheduleCrashRecoverySave === 'function') scheduleCrashRecoverySave();
        renderOwnerRbacModalBody();
        showAuroraToast('Case Owner set to ' + name + ' (' + cs + ')');
    };

    window.lockOwnerAdminSession = function () {
        var owner = window.getCaseOwner();
        if (!owner) return;
        _ownerSessionUnlocked = false;
        master_direct_edit = false;
        if (typeof loadActiveWorkspaceIntoGrids === 'function') loadActiveWorkspaceIntoGrids();
        window.updateOwnerChromeBadge();
        renderOwnerRbacModalBody();
        showAuroraToast('Admin Mode Locked — Owner PIN required for admin actions');
    };

    window.updateOwnerPinFromModal = function () {
        if (!window.requireCaseOwner('update Owner PIN')) return;
        var pinEl = document.getElementById('rbac-new-pin-input');
        var pin = pinEl ? pinEl.value.trim() : '';
        if (pin.length < 4) {
            showAuroraToast('New PIN must be at least 4 characters');
            return;
        }
        var owner = window.getCaseOwner();
        owner.salt = 'own_' + Date.now();
        owner.pin_hash = hashPinSync(pin, owner.salt);
        if (typeof scheduleCrashRecoverySave === 'function') scheduleCrashRecoverySave();
        if (pinEl) pinEl.value = '';
        showAuroraToast('Owner PIN updated');
    };

    window.clearCaseOwnerFromModal = function () {
        if (!window.requireCaseOwner('remove Case Owner')) return;
        w2confirm('Remove Case Owner protection from this case?', function (ans) {
            if (ans !== 'Yes') return;
            delete master_case_data.case_owner;
            delete case_data.case_owner;
            _ownerSessionUnlocked = true;
            window.updateOwnerChromeBadge();
            if (typeof updateMultiplayerChrome === 'function') updateMultiplayerChrome();
            if (typeof scheduleCrashRecoverySave === 'function') scheduleCrashRecoverySave();
            renderOwnerRbacModalBody();
            showAuroraToast('Case Owner protection removed');
        });
    };

    window.changeUserPrivilege = function (analystId, newPrivilege) {
        if (!window.requireCaseOwner('change user privileges')) return;
        var priv = String(newPrivilege || 'analyst');
        var list = (master_case_data && Array.isArray(master_case_data.analysts)) ? master_case_data.analysts : [];
        for (var i = 0; i < list.length; i++) {
            if (list[i] && list[i].id === analystId) {
                list[i].privilege = priv;
            }
        }
        if (analyst_shards && analyst_shards[analystId] && analyst_shards[analystId].analyst) {
            analyst_shards[analystId].analyst.privilege = priv;
        }
        if (active_workspace_id === analystId && typeof loadActiveWorkspaceIntoGrids === 'function') {
            loadActiveWorkspaceIntoGrids();
        }
        if (typeof updateMultiplayerChrome === 'function') updateMultiplayerChrome();
        if (typeof scheduleCrashRecoverySave === 'function') scheduleCrashRecoverySave();
        var pObj = window.getPermissionProfileById(priv);
        showAuroraToast('Updated user privilege to ' + (pObj ? pObj.name : priv));
    };

    window.ownerDeleteUserFromModal = function (analystId) {
        if (!window.requireCaseOwner('delete a user')) return;
        if (typeof removeAnalystWorkspaceTab === 'function') {
            removeAnalystWorkspaceTab(analystId);
            setTimeout(renderOwnerRbacModalBody, 80);
        }
    };

    /* ======================================================================
       Owner PIN Unlock Modal (`#modal-owner-unlock`)
       ====================================================================== */

    window.openOwnerUnlockModal = function (actionLabel, ownerObj) {
        var modal = document.getElementById('modal-owner-unlock');
        if (!modal) return;
        var owner = ownerObj || window.getCaseOwner();
        var msgEl = document.getElementById('owner-unlock-reason');
        if (msgEl) {
            msgEl.textContent = 'Only Case Owner ' + (owner ? ('"' + owner.name + '"') : '') + ' can ' + (actionLabel || 'perform this admin action') + '. Enter Owner PIN to unlock Admin Mode.';
        }
        var inp = document.getElementById('owner-unlock-pin-input');
        if (inp) inp.value = '';
        var errEl = document.getElementById('owner-unlock-error');
        if (errEl) errEl.textContent = '';
        modal.classList.add('open');
        setTimeout(function () { if (inp) inp.focus(); }, 60);
    };

    window.closeOwnerUnlockModal = function () {
        var modal = document.getElementById('modal-owner-unlock');
        if (modal) modal.classList.remove('open');
        _pendingOwnerCallback = null;
    };

    window.submitOwnerUnlockPin = function () {
        var owner = window.getCaseOwner();
        if (!owner) {
            _ownerSessionUnlocked = true;
            window.closeOwnerUnlockModal();
            return;
        }
        var inp = document.getElementById('owner-unlock-pin-input');
        var errEl = document.getElementById('owner-unlock-error');
        var entered = inp ? inp.value.trim() : '';
        var checkHash = hashPinSync(entered, owner.salt);
        if (checkHash !== owner.pin_hash) {
            if (errEl) errEl.textContent = 'Incorrect Owner PIN. Access denied.';
            if (inp) { inp.value = ''; inp.focus(); }
            return;
        }
        _ownerSessionUnlocked = true;
        // Grant Admin full direct editing on Master (add, edit, delete, visualize, images, AI extract)
        if (typeof master_direct_edit !== 'undefined') {
            master_direct_edit = true;
        }
        var cb = _pendingOwnerCallback;
        _pendingOwnerCallback = null;
        window.closeOwnerUnlockModal();
        window.updateOwnerChromeBadge();
        if (typeof loadActiveWorkspaceIntoGrids === 'function') loadActiveWorkspaceIntoGrids();
        if (typeof updateMultiplayerChrome === 'function') updateMultiplayerChrome();
        showAuroraToast('Admin Mode unlocked for Case Owner ' + owner.name + ' — Full Master Edit Enabled');
        if (typeof cb === 'function') {
            try { cb(); } catch (_) {}
        }
        var rbacModal = document.getElementById('modal-owner-rbac');
        if (rbacModal && rbacModal.classList.contains('open')) {
            renderOwnerRbacModalBody();
        }
    };

    /* ======================================================================
       "Choose Your User Profile" Modal — Opens Automatically on Case Open
       (Everyone can select their profile or Add a New User; only Owner can Delete)
       ====================================================================== */

    window.openChooseUserModal = function () {
        var modal = document.getElementById('modal-choose-user');
        var host = document.getElementById('choose-user-body');
        if (!modal || !host) return;

        var owner = window.getCaseOwner();
        var analysts = (typeof master_case_data !== 'undefined' && master_case_data && Array.isArray(master_case_data.analysts))
            ? master_case_data.analysts
            : [];
        var cid = (master_case_data && master_case_data.case_id) || 'Active Case';
        var client = (master_case_data && master_case_data.client) ? (' • ' + master_case_data.client) : '';
        var sub = document.getElementById('choose-user-case-subtitle');
        if (sub) sub.textContent = cid + client + ' — Select your workspace tab or add yourself as a new user.';

        var html = '<div style="display:flex;flex-direction:column;">';

        if (owner) {
            html +=
                '<button type="button" class="choose-user-card owner-card" onclick="selectCaseOwnerFromChooser()">' +
                '  <div style="display:flex;align-items:center;">' +
                '    <span class="choose-user-avatar" style="background:#FF9500;"><i class="fa fa-crown"></i></span>' +
                '    <div style="text-align:left;">' +
                '      <div style="font-weight:700;font-size:13.5px;color:var(--text-primary);">' + esc(owner.name) + ' <span class="hig-pill hig-pill-amber mono-cell" style="margin-left:5px;">' + esc(owner.callsign || 'OWNER') + '</span></div>' +
                '      <div style="font-size:11.5px;color:var(--text-secondary);">Case Owner (Admin) — Requires Owner PIN to unlock admin actions</div>' +
                '    </div>' +
                '  </div>' +
                '  <i class="fa fa-lock" style="color:#FF9500;opacity:0.85;"></i>' +
                '</button>';
        }

        for (var i = 0; i < analysts.length; i++) {
            var u = analysts[i];
            if (!u || !u.id) continue;
            var isViewer = u.privilege === 'viewer';
            var privPill = isViewer
                ? '<span class="hig-pill hig-pill-neutral" style="margin-left:6px;"><i class="fa fa-eye"></i> Read-Only Viewer</span>'
                : '<span class="hig-pill hig-pill-blue" style="margin-left:6px;">⚡ SOC Analyst</span>';
            html +=
                '<button type="button" class="choose-user-card" onclick="selectAnalystFromChooser(\'' + esc(u.id) + '\')">' +
                '  <div style="display:flex;align-items:center;">' +
                '    <span class="choose-user-avatar" style="background:' + esc(u.color || '#007AFF') + ';">' + esc((u.callsign || u.name || 'U').slice(0, 2).toUpperCase()) + '</span>' +
                '    <div style="text-align:left;">' +
                '      <div style="font-weight:600;font-size:13.5px;color:var(--text-primary);">' + esc(u.name) + privPill + '</div>' +
                '      <div style="font-size:11.5px;color:var(--text-secondary);">' + esc(u.role || 'Incident Responder') + ' • ' + esc(u.callsign || '') + '</div>' +
                '    </div>' +
                '  </div>' +
                '  <i class="fa fa-chevron-right" style="color:var(--text-tertiary);font-size:12px;"></i>' +
                '</button>';
        }

        if (!owner && analysts.length === 0) {
            html +=
                '<div style="padding:20px;text-align:center;color:var(--text-secondary);font-size:12.5px;">' +
                '  No personal user workspaces exist in this case yet. Click <strong>+ Add New User</strong> below to create your analyst or viewer tab.' +
                '</div>';
        }

        html += '</div>';
        host.innerHTML = html;
        modal.classList.add('open');
    };

    window.closeChooseUserModal = function () {
        var modal = document.getElementById('modal-choose-user');
        if (modal) modal.classList.remove('open');
    };

    window.selectAnalystFromChooser = function (analystId) {
        window.closeChooseUserModal();
        if (typeof switchWorkspaceTab === 'function') {
            switchWorkspaceTab(analystId);
        }
    };

    window.selectCaseOwnerFromChooser = function () {
        window.closeChooseUserModal();
        if (window.isOwnerSessionActive()) {
            if (typeof master_direct_edit !== 'undefined') master_direct_edit = true;
            if (typeof switchWorkspaceTab === 'function') switchWorkspaceTab('master');
            return;
        }
        window.openOwnerUnlockModal('sign in as Case Owner', window.getCaseOwner());
        _pendingOwnerCallback = function () {
            if (typeof master_direct_edit !== 'undefined') master_direct_edit = true;
            if (typeof switchWorkspaceTab === 'function') switchWorkspaceTab('master');
        };
    };
})();
