/**
 * Aurora IR — Management & Customization Studio (`customization_studio.js`)
 *
 * Allows IR leads and teams to customize everything in one clean studio:
 *   1. Sidebar Tabs (show/hide, custom Hebrew/English labels, display order, default startup view)
 *   2. IR Playbook Scenario Templates (Ransomware, BEC, AD Intrusion, Web Exploit + custom templates)
 *   3. Forensic Dropdown Taxonomies (Event Types, System Roles, Verdicts, Kill Chain, Task Types/Statuses)
 *   4. SitRep & Organization Branding + Export/Import Team Config JSON
 *
 * Persists in Electron `userData/aurora_studio_config.json` + `localStorage` fallback.
 * Strictly ES2018 compatible for Electron 4 (Chromium 69 / Node 10) and Node 24+.
 */

(function () {
    'use strict';

    var STORAGE_KEY = 'aurora_studio_config_v1';
    var _studioTab = 'tabs';
    var _selectedTemplateIdx = 0;
    var _selectedDictKey = 'event_types';

    var DEFAULT_TABS_CONFIG = [
        { id: 'overview', section: 'investigation', icon: 'fa-compass', labelEn: 'Case Overview', labelHe: 'תמונת מצב (Overview)', visible: true },
        { id: 'timeline', section: 'investigation', icon: 'fa-clock', labelEn: 'Timeline', labelHe: 'ציר זמן (Timeline)', visible: true, countId: 'sb-count-timeline' },
        { id: 'investigated_systems', section: 'investigation', icon: 'fa-crosshairs', labelEn: 'Investigated Systems', labelHe: 'מערכות נחקרות', visible: true, countId: 'sb-count-investigated_systems' },
        { id: 'malware', section: 'investigation', icon: 'fa-bug', labelEn: 'Malware / Tools', labelHe: 'נוזקות וכלים', visible: true, countId: 'sb-count-malware' },
        { id: 'accounts', section: 'investigation', icon: 'fa-user-shield', labelEn: 'Compromised Accounts', labelHe: 'חשבונות שנפרצו', visible: true, countId: 'sb-count-accounts' },
        { id: 'network', section: 'investigation', icon: 'fa-network-wired', labelEn: 'Network Indicators', labelHe: 'אינדיקטורים רשתיים', visible: true, countId: 'sb-count-network' },
        { id: 'exfiltration', section: 'investigation', icon: 'fa-cloud-upload-alt', labelEn: 'Exfiltration', labelHe: 'זליגת מידע', visible: true, countId: 'sb-count-exfiltration' },
        { id: 'osint', section: 'investigation', icon: 'fa-globe', labelEn: 'OSINT', labelHe: 'מודיעין גלוי (OSINT)', visible: true, countId: 'sb-count-osint' },
        { id: 'systems', section: 'investigation', icon: 'fa-server', labelEn: 'Systems Inventory', labelHe: 'מצאי מערכות', visible: true, countId: 'sb-count-systems' },
        { id: 'vis_timeline', section: 'reporting', icon: 'fa-stream', labelEn: 'Visual Timeline', labelHe: 'ציר זמן ויזואלי', visible: true },
        { id: 'lateral', section: 'reporting', icon: 'fa-project-diagram', labelEn: 'Lateral Movement', labelHe: 'גרף תנועה רוחבית', visible: true },
        { id: 'activity', section: 'reporting', icon: 'fa-chart-bar', labelEn: 'Activity Plot', labelHe: 'התפלגות שעות פעילות', visible: true },
        { id: 'actions', section: 'management', icon: 'fa-tasks', labelEn: 'Action Items', labelHe: 'משימות (Action Items)', visible: true, countId: 'sb-count-actions' },
        { id: 'casenotes', section: 'management', icon: 'fa-sticky-note', labelEn: 'Case Notes', labelHe: 'יומן חקירה והערות', visible: true, countId: 'sb-count-casenotes' },
        { id: 'evidence', section: 'management', icon: 'fa-box-open', labelEn: 'Evidence Locker', labelHe: 'ארון ראיות', visible: true, countId: 'sb-count-evidence' },
        { id: 'investigators', section: 'management', icon: 'fa-id-badge', labelEn: 'Investigators', labelHe: 'צוות חוקרים', visible: true, countId: 'sb-count-investigators' },
        { id: 'help_guide', section: 'docs', icon: 'fa-book-open', labelEn: 'Help & Playbook', labelHe: 'עזרה ופק"ל IR', visible: true }
    ];

    var DEFAULT_BUTTON_LABELS = [
        // Topbar primary buttons
        { key: 'sitrep', group: 'Top Bar', labelEn: 'SitRep', labelHe: 'תמונת מצב' },
        { key: 'ai_extract', group: 'Top Bar', labelEn: 'AI Extract', labelHe: 'חילוץ AI' },
        { key: 'merge', group: 'Top Bar', labelEn: 'Merge', labelHe: 'מיזוג לראשי' },
        { key: 'add_analyst', group: 'Top Bar', labelEn: '+ Analyst', labelHe: '+ הוסף משתמש' },
        { key: 'master_tab', group: 'Top Bar', labelEn: 'Master', labelHe: 'תיק ראשי' },
        { key: 'drafts_only', group: 'Top Bar', labelEn: 'Drafts Only', labelHe: 'טיוטות בלבד' },
        { key: 'set_owner', group: 'Top Bar', labelEn: 'Set Owner', labelHe: 'הגדר מנהל תיק' },
        { key: 'owner_locked', group: 'Top Bar', labelEn: 'Locked', labelHe: 'נעול' },
        { key: 'search_placeholder', group: 'Top Bar', labelEn: 'Search case…', labelHe: 'חיפוש בתיק…' },
        // Overview Dashboard & Quick-Add
        { key: 'ov_new_case', group: 'Dashboard & Quick-Add', labelEn: 'Load Playbook / New Case', labelHe: 'טען פק"ל / תיק חדש' },
        { key: 'ov_blocklists', group: 'Dashboard & Quick-Add', labelEn: 'Blocklists (FW / EDR)', labelHe: 'רשימות חסימה (FW / EDR)' },
        { key: 'ov_sitrep', group: 'Dashboard & Quick-Add', labelEn: 'Generate SitRep', labelHe: 'הפקת תמונת מצב' },
        { key: 'qa_label', group: 'Dashboard & Quick-Add', labelEn: '⚡ Quick Add', labelHe: '⚡ הוספה מהירה' },
        { key: 'qa_add', group: 'Dashboard & Quick-Add', labelEn: '+ Add', labelHe: '+ הוסף' },
        { key: 'qa_paste', group: 'Dashboard & Quick-Add', labelEn: 'Paste Rows', labelHe: 'הדבק שורות' },
        // Table Toolbar Buttons
        { key: 'grid_add', group: 'Table Toolbars', labelEn: 'Add', labelHe: 'הוסף שורה' },
        { key: 'grid_remove', group: 'Table Toolbars', labelEn: 'Remove', labelHe: 'מחק' },
        { key: 'grid_import', group: 'Table Toolbars', labelEn: 'Import CSV', labelHe: 'ייבוא CSV' },
        { key: 'grid_export', group: 'Table Toolbars', labelEn: 'Export CSV', labelHe: 'ייצוא CSV' },
        { key: 'grid_images', group: 'Table Toolbars', labelEn: 'Images', labelHe: 'תמונות' },
        // Case & Preferences Menus
        { key: 'menu_new_case', group: 'Menus', labelEn: 'New Case / IR Playbook…', labelHe: 'תיק חדש / תבנית פק"ל…' },
        { key: 'menu_open_case', group: 'Menus', labelEn: 'Open Case…', labelHe: 'פתח תיק…' },
        { key: 'menu_save', group: 'Menus', labelEn: 'Save', labelHe: 'שמור' },
        { key: 'menu_save_as', group: 'Menus', labelEn: 'Save As…', labelHe: 'שמור בשם…' },
        { key: 'menu_sitrep', group: 'Menus', labelEn: 'Generate SitRep Briefing…', labelHe: 'הפקת דוח תמונת מצב…' },
        { key: 'menu_blocklists', group: 'Menus', labelEn: 'Export Blocklists (FW / EDR / AD)…', labelHe: 'ייצוא רשימות חסימה (FW/EDR/AD)…' },
        { key: 'menu_case_details', group: 'Menus', labelEn: 'Case Details, MISP & VT…', labelHe: 'פרטי תיק, MISP ו-VT…' },
        { key: 'menu_reload', group: 'Menus', labelEn: 'Reload from Disk', labelHe: 'טען מחדש מהדיסק' },
        { key: 'menu_owner_rbac', group: 'Menus', labelEn: 'Case Owner & User Privileges…', labelHe: 'מנהל תיק והרשאות משתמשים…' },
        { key: 'menu_customize', group: 'Menus', labelEn: 'Customize Tabs, Buttons & Lists…', labelHe: 'התאמה אישית של לשוניות וכפתורים…' },
        { key: 'menu_llm_settings', group: 'Menus', labelEn: 'LLM Connection Settings…', labelHe: 'הגדרות חיבור AI מקומי…' },
        { key: 'menu_misp_vt', group: 'Menus', labelEn: 'MISP & VirusTotal Keys…', labelHe: 'מפתחות MISP ו-VirusTotal…' }
    ];

    var DEFAULT_TEMPLATES = [
        {
            id: 'tpl_ransomware',
            name: 'אירוע כופרה / Ransomware Outbreak',
            color: '#FF3B30',
            summaryPrefix: 'חקירת התפרצות כופרה — זיהוי מקור החדירה (Patient Zero), בלימת תנועה רוחבית והערכת היקף הצפנה וזליגה.',
            tasks: [
                { task_type: 'Checkpoint', task: 'בידוד מיידי (Network Containment) ב-EDR לשרתים ותחנות נגועות', status: 'In Progress' },
                { task_type: 'Analysis', task: 'איסוף זיכרון (RAM) וטריאז\' KAPE לפני כיבוי מערכות קריטיות', status: 'Assigned' },
                { task_type: 'Analysis', task: 'איתור Patient Zero ווקטור חדירה ראשוני (VPN / RDP / Exploit / Phishing)', status: 'Assigned' },
                { task_type: 'Checkpoint', task: 'חסימת כתובות C2, כלי שליטה מרחוק (AnyDesk/ScreenConnect) וכלי העלאה (Rclone/WinSCP) ב-FW', status: 'Assigned' },
                { task_type: 'Checkpoint', task: 'בדיקת שלמות גיבויים (Immutable Backups) ואיפוס כפול לחשבון KRBTGT במידת הצורך', status: 'Assigned' },
                { task_type: 'Deliverable', task: 'הפקת דוח תמונת מצב (SitRep) ראשוני להנהלה ולגורמי IT', status: 'Assigned' }
            ]
        },
        {
            id: 'tpl_bec',
            name: 'פריצת דוא"ל וענן / BEC & M365 Compromise',
            color: '#FF9500',
            summaryPrefix: 'חשד להשתלטות על תיבות דוא"ל / זהות ארגונית בענן (M365 / Entra ID).',
            tasks: [
                { task_type: 'Checkpoint', task: 'איפוס סיסמה וביטול כלל הסשנים הפעילים (Revoke Refresh Tokens) למשתמשים שנפגעו', status: 'In Progress' },
                { task_type: 'Analysis', task: 'בדיקת חוקי העברה אוטומטיים בתיבה (Inbox Forwarding / RSS Rules) והסרתם', status: 'Assigned' },
                { task_type: 'Analysis', task: 'בדיקת אפליקציות OAuth / Enterprise Apps חשודות ומכשירי MFA חדשים שנרשמו', status: 'Assigned' },
                { task_type: 'Analysis', task: 'ניתוח Unified Audit Logs ולוגי התחברות (Sign-in Logs / Impossible Travel)', status: 'Assigned' },
                { task_type: 'Deliverable', task: 'בדיקת חשיפת מידע רגיש או ניסיונות הונאת תשלומים מול לקוחות/ספקים', status: 'Assigned' }
            ]
        },
        {
            id: 'tpl_ad_lateral',
            name: 'תנועה רוחבית והסלמת הרשאות ב-Active Directory',
            color: '#AF52DE',
            summaryPrefix: 'זיהוי פעילות חשודה בבקרי דומיין (DC), חשד ל-Credential Dumping ותנועה רוחבית.',
            tasks: [
                { task_type: 'Analysis', task: 'איסוף לוגי Security ו-Sysmon מבקרי הדומיין (EventID 4624, 4672, 4688, 4698, 4768, 4769, 7045)', status: 'In Progress' },
                { task_type: 'Analysis', task: 'חיפוש עדויות ל-LSASS Dump, DCSync או שימוש ב-PsExec / WMI / WinRM', status: 'Assigned' },
                { task_type: 'Checkpoint', task: 'סקירת כל החשבונות שנוספו לקבוצות Domain Admins / Enterprise Admins / Backup Operators', status: 'Assigned' },
                { task_type: 'Checkpoint', task: 'הקשחת חשבונות שירות (Service Accounts) ובדיקת Kerberoasting', status: 'Assigned' }
            ]
        },
        {
            id: 'tpl_web_exploit',
            name: 'חדירה לשרת חשוף לאינטרנט / Webshell & Edge Exploit',
            color: '#007AFF',
            summaryPrefix: 'ניצול חולשה בשרת חיצוני / DMZ והתקנת Webshell או תהליך זדוני.',
            tasks: [
                { task_type: 'Checkpoint', task: 'הגבלת גישה חיצונית / הפעלת חוק WAF לחסימת וקטור התקיפה', status: 'In Progress' },
                { task_type: 'Analysis', task: 'סריקת תיקיות Webroot לאיתור קובצי Webshell (aspx/php/jsp) ובדיקת חותמות זמן', status: 'Assigned' },
                { task_type: 'Analysis', task: 'ניתוח תהליכי משנה של שרת ה-Web (כגון w3wp.exe -> cmd.exe / powershell.exe)', status: 'Assigned' },
                { task_type: 'Analysis', task: 'בדיקת לוגי Access של השרת לזיהוי כתובות IP תוקפות ונפח תגובות יוצאות', status: 'Assigned' }
            ]
        }
    ];

    function getDefaultStudioConfig() {
        return {
            version: 1,
            uiLabelLang: 'en', // 'en' or 'he' for sidebar navigation labels
            startupModule: 'overview',
            quickAddVisible: true,
            inlineImageThumbnails: false,
            orgName: 'IR & Cyber Defense Team',
            sitrepClassification: 'TLP:AMBER+STRICT',
            sitrepDefaultLang: 'he',
            sitrepSections: {
                summary: true,
                hosts: true,
                accounts: true,
                malware: true,
                network: true,
                timeline: true,
                actions: true
            },
            tabs: JSON.parse(JSON.stringify(DEFAULT_TABS_CONFIG)),
            buttonLabels: {},
            templates: JSON.parse(JSON.stringify(DEFAULT_TEMPLATES)),
            dictionaries: {
                event_types: (data_template.event_types || []).map(function (x) { return x.text; }),
                system_types: (data_template.system_types || []).map(function (x) { return x.text; }),
                verdicts: (data_template.verdicts || []).map(function (x) { return x.text; }),
                killchain: (data_template.killchain || []).map(function (x) { return x.text; }),
                task_types: (data_template.task_types || []).map(function (x) { return x.text; }),
                status: (data_template.status || []).map(function (x) { return x.text; })
            },
            investigationRoles: [
                'Lead Incident Responder',
                'Host Forensics Analyst',
                'Malware & Reverse Engineering',
                'Network & Threat Intelligence',
                'SOC Tier 1 / Triage',
                'Management / Observer'
            ],
            permissionProfiles: [
                {
                    id: 'analyst',
                    name: '⚡ SOC Analyst (Standard)',
                    canEditOwnWorkspace: true,
                    canDeleteRows: true,
                    canUseAIExtract: true,
                    canExportReports: true,
                    canMergeToMaster: false,
                    canEditCaseSettings: false
                },
                {
                    id: 'senior_ir',
                    name: '🛡 Senior IR Responder',
                    canEditOwnWorkspace: true,
                    canDeleteRows: true,
                    canUseAIExtract: true,
                    canExportReports: true,
                    canMergeToMaster: true,
                    canEditCaseSettings: false
                },
                {
                    id: 'viewer',
                    name: '👁 Read-Only Viewer',
                    canEditOwnWorkspace: false,
                    canDeleteRows: false,
                    canUseAIExtract: false,
                    canExportReports: true,
                    canMergeToMaster: false,
                    canEditCaseSettings: false
                }
            ]
        };
    }

    function getDiskConfigPath() {
        try {
            var remote = require('electron').remote;
            var path = require('path');
            return path.join(remote.app.getPath('userData'), 'aurora_studio_config.json');
        } catch (_) {
            return null;
        }
    }

    window.auroraStudioConfig = getDefaultStudioConfig();

    function esc(str) {
        if (str === null || str === undefined) return '';
        return String(str)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;');
    }

    window.loadStudioConfig = function () {
        var defaults = getDefaultStudioConfig();
        var loaded = null;
        try {
            var diskPath = getDiskConfigPath();
            if (diskPath) {
                var fs = require('fs');
                if (fs.existsSync(diskPath)) {
                    loaded = JSON.parse(fs.readFileSync(diskPath, 'utf8'));
                }
            }
            if (!loaded) {
                var raw = localStorage.getItem(STORAGE_KEY);
                if (raw) loaded = JSON.parse(raw);
            }
        } catch (_) {}

        if (loaded && typeof loaded === 'object') {
            window.auroraStudioConfig = Object.assign({}, defaults, loaded);
            window.auroraStudioConfig.sitrepSections = Object.assign({}, defaults.sitrepSections, loaded.sitrepSections || {});
            window.auroraStudioConfig.dictionaries = Object.assign({}, defaults.dictionaries, loaded.dictionaries || {});
            // Ensure any new default tabs exist in saved config
            if (Array.isArray(loaded.tabs)) {
                var existingIds = {};
                for (var i = 0; i < loaded.tabs.length; i++) existingIds[loaded.tabs[i].id] = true;
                for (var d = 0; d < DEFAULT_TABS_CONFIG.length; d++) {
                    if (!existingIds[DEFAULT_TABS_CONFIG[d].id]) {
                        window.auroraStudioConfig.tabs.unshift(JSON.parse(JSON.stringify(DEFAULT_TABS_CONFIG[d])));
                    }
                }
            } else {
                window.auroraStudioConfig.tabs = defaults.tabs;
            }
            if (!Array.isArray(window.auroraStudioConfig.templates) || window.auroraStudioConfig.templates.length === 0) {
                window.auroraStudioConfig.templates = defaults.templates;
            }
            if (!Array.isArray(window.auroraStudioConfig.investigationRoles) || window.auroraStudioConfig.investigationRoles.length === 0) {
                window.auroraStudioConfig.investigationRoles = defaults.investigationRoles;
            }
            if (!Array.isArray(window.auroraStudioConfig.permissionProfiles) || window.auroraStudioConfig.permissionProfiles.length === 0) {
                window.auroraStudioConfig.permissionProfiles = defaults.permissionProfiles;
            }
            if (!window.auroraStudioConfig.buttonLabels || typeof window.auroraStudioConfig.buttonLabels !== 'object') {
                window.auroraStudioConfig.buttonLabels = {};
            }
        } else {
            window.auroraStudioConfig = defaults;
        }

        applyStudioDictionariesToCase();
        renderCustomizableSidebar();
        applyCustomButtonLabels();
    };

    window.saveStudioConfig = function (silent) {
        try {
            var str = JSON.stringify(window.auroraStudioConfig, null, 2);
            localStorage.setItem(STORAGE_KEY, str);
            var diskPath = getDiskConfigPath();
            if (diskPath) {
                require('fs').writeFileSync(diskPath, str, 'utf8');
            }
        } catch (_) {}
        applyStudioDictionariesToCase();
        renderCustomizableSidebar();
        applyCustomButtonLabels();
        if (!silent && typeof showAuroraToast === 'function') {
            showAuroraToast('Saved customization settings');
        }
    };

    window.getStudioButtonLabel = function (key, fallbackEn) {
        var cfg = window.auroraStudioConfig || {};
        var overrides = cfg.buttonLabels || {};
        if (overrides[key] && String(overrides[key]).trim()) {
            return String(overrides[key]).trim();
        }
        var useHe = cfg.uiLabelLang === 'he';
        // If the user renamed "sitrep", automatically propagate to all SitRep-related buttons unless separately overridden
        if (overrides.sitrep && String(overrides.sitrep).trim()) {
            var customSitrep = String(overrides.sitrep).trim();
            if (key === 'ov_sitrep') {
                return (useHe ? 'הפקת ' : 'Generate ') + customSitrep;
            }
            if (key === 'menu_sitrep') {
                return (useHe ? 'הפקת ' : 'Generate ') + customSitrep + '…';
            }
        }
        for (var i = 0; i < DEFAULT_BUTTON_LABELS.length; i++) {
            if (DEFAULT_BUTTON_LABELS[i].key === key) {
                return useHe ? DEFAULT_BUTTON_LABELS[i].labelHe : DEFAULT_BUTTON_LABELS[i].labelEn;
            }
        }
        return fallbackEn || key;
    };

    window.applyCustomButtonLabels = function () {
        var L = window.getStudioButtonLabel;

        // Topbar buttons
        if (typeof document !== 'undefined' && typeof document.querySelector === 'function') {
            var sitrepSpan = document.querySelector('#btn-sitrep-top span');
            if (sitrepSpan) sitrepSpan.textContent = L('sitrep', 'SitRep');

            var aiSpan = document.querySelector('#btn-paste-payload span');
            if (aiSpan) aiSpan.textContent = L('ai_extract', 'AI Extract');

            var mergeSpan = document.querySelector('#btn-merge-work .btn-label-text') || document.querySelector('#btn-merge-work span:not(#merge-count-badge)');
            if (mergeSpan) mergeSpan.textContent = L('merge', 'Merge');
        }

        if (typeof document !== 'undefined' && typeof document.getElementById === 'function') {
            var searchInput = document.getElementById('global-search-input');
            if (searchInput) searchInput.placeholder = L('search_placeholder', 'Search case…');

            // Propagate SitRep custom/translated label into the SitRep modal header & buttons
            var cfgNow = window.auroraStudioConfig || {};
            var useHeNow = cfgNow.uiLabelLang === 'he';
            var sitrepName = L('sitrep', 'SitRep');
            var sitrepTitle = document.getElementById('sitrep-modal-title');
            if (sitrepTitle) sitrepTitle.textContent = useHeNow ? ('הפקת ' + sitrepName) : ('1-Click ' + sitrepName + ' Briefing');
            var sitrepCust = document.getElementById('btn-sitrep-customize');
            if (sitrepCust) sitrepCust.textContent = useHeNow ? ('התאמת תבנית ' + sitrepName + '…') : ('Customize ' + sitrepName + ' Template…');
            var sitrepCopy = document.querySelector && document.querySelector('#btn-sitrep-copy span');
            if (sitrepCopy) sitrepCopy.textContent = useHeNow ? ('העתק ' + sitrepName + ' ללוח') : ('Copy ' + sitrepName + ' to Clipboard');
            var sitrepExp = document.querySelector && document.querySelector('#btn-sitrep-export span');
            if (sitrepExp) sitrepExp.textContent = useHeNow ? ('ייצוא ' + sitrepName + ' ל-HTML') : ('Export ' + sitrepName + ' HTML');
        }

        // Any menu item / button tagged with data-btn-key
        if (typeof document !== 'undefined' && typeof document.querySelectorAll === 'function') {
            var tagged = document.querySelectorAll('[data-btn-key]');
            for (var t = 0; t < tagged.length; t++) {
                var key = tagged[t].getAttribute('data-btn-key');
                if (key) tagged[t].textContent = L(key, tagged[t].textContent);
            }
        }

        // Refresh dynamic workspace chrome, owner badge, quick-add bar, and overview if active
        if (typeof updateMultiplayerChrome === 'function') {
            try { updateMultiplayerChrome(); } catch (_) {}
        }
        if (typeof updateOwnerChromeBadge === 'function') {
            try { updateOwnerChromeBadge(); } catch (_) {}
        }
        if (typeof renderQuickAddBar === 'function') {
            try { renderQuickAddBar(); } catch (_) {}
        }
        if (typeof active_module_id !== 'undefined' && active_module_id === 'overview' && typeof renderCaseOverviewDashboard === 'function') {
            var ovHost = document.getElementById('custom-view-host');
            if (ovHost) renderCaseOverviewDashboard(ovHost);
        }

        // Update all 12 w2ui grid toolbars (Add, Remove, Import CSV, Export CSV, Images)
        if (typeof w2ui === 'object' && w2ui) {
            var gridKeys = Object.keys(w2ui);
            var tbMap = {
                add: L('grid_add', 'Add'),
                remove: L('grid_remove', 'Remove'),
                import: L('grid_import', 'Import CSV'),
                export: L('grid_export', 'Export CSV'),
                images: L('grid_images', 'Images')
            };
            for (var gi = 0; gi < gridKeys.length; gi++) {
                var gk = gridKeys[gi];
                if (gk.indexOf('grd_') !== 0 || gk === 'grd_add_misp' || gk === 'grd_import_mapping') continue;
                var g = w2ui[gk];
                if (!g || !g.toolbar || !Array.isArray(g.toolbar.items)) continue;
                var changed = false;
                for (var bi = 0; bi < g.toolbar.items.length; bi++) {
                    var item = g.toolbar.items[bi];
                    if (item && item.id && tbMap[item.id] !== undefined) {
                        item.caption = tbMap[item.id];
                        changed = true;
                    }
                }
                if (changed && typeof g.toolbar.refresh === 'function') {
                    try { g.toolbar.refresh(); } catch (_) {}
                }
            }
        }
    };

    /**
     * Push customized taxonomy dictionaries into `data_template`, `master_case_data`, `case_data`, and live w2ui grids
     */
    window.applyStudioDictionariesToCase = function () {
        var dicts = (window.auroraStudioConfig && window.auroraStudioConfig.dictionaries) || {};
        var keys = ['event_types', 'system_types', 'verdicts', 'killchain', 'task_types', 'status'];
        for (var k = 0; k < keys.length; k++) {
            var key = keys[k];
            var arr = dicts[key];
            if (!Array.isArray(arr) || arr.length === 0) continue;
            var formatted = arr.map(function (txt, idx) { return { id: idx + 1, text: String(txt) }; });
            data_template[key] = formatted;
            if (typeof master_case_data === 'object' && master_case_data) master_case_data[key] = formatted;
            if (typeof case_data === 'object' && case_data) case_data[key] = formatted;
        }

        // Update live grid editable dropdowns safely by column field name
        if (typeof w2ui === 'object' && w2ui.grd_timeline) {
            try {
                var setColItems = function (gridKey, fieldName, itemsList) {
                    var cfgCols = (config[gridKey] && config[gridKey].columns) || [];
                    for (var ci = 0; ci < cfgCols.length; ci++) {
                        if (cfgCols[ci].field === fieldName && cfgCols[ci].editable) {
                            cfgCols[ci].editable.items = itemsList;
                        }
                    }
                    if (w2ui[gridKey]) {
                        var liveCol = w2ui[gridKey].getColumn(fieldName);
                        if (liveCol && liveCol.editable) liveCol.editable.items = itemsList;
                    }
                };
                setColItems('grd_timeline', 'event_type', data_template.event_types);
                setColItems('grd_timeline', 'killchain', data_template.killchain);
                setColItems('grd_investigated_systems', 'verdict', data_template.verdicts);
                setColItems('grd_investigated_systems', 'analysis_status', data_template.status);
                setColItems('grd_systems', 'system_type', data_template.system_types);
                setColItems('grd_actions', 'task_type', data_template.task_types);
                setColItems('grd_actions', 'status', data_template.status);
            } catch (_) {}
        }
    };

    /**
     * Dynamically render `#aurora-sidebar` based on user's customized tab visibility, order & language!
     */
    window.renderCustomizableSidebar = function () {
        var sb = document.getElementById('aurora-sidebar');
        if (!sb) return;

        var cfg = window.auroraStudioConfig || getDefaultStudioConfig();
        var useHe = cfg.uiLabelLang === 'he';
        var sectionsOrder = [
            { key: 'investigation', titleEn: 'Investigation', titleHe: 'חקירה וממצאים' },
            { key: 'reporting', titleEn: 'Visuals & Analysis', titleHe: 'תצוגות וגרפים' },
            { key: 'management', titleEn: 'Case Management', titleHe: 'ניהול האירוע' },
            { key: 'docs', titleEn: 'Documentation', titleHe: 'תיעוד ועזרה' }
        ];

        var html = '<div style="flex:1;overflow-y:auto;overflow-x:hidden;">';
        for (var s = 0; s < sectionsOrder.length; s++) {
            var sec = sectionsOrder[s];
            var secTabs = (cfg.tabs || []).filter(function (t) { return t.visible !== false && t.section === sec.key; });
            if (secTabs.length === 0) continue;

            html += '<div class="sidebar-section">' +
                '<div class="sidebar-section-label">' + esc(useHe ? sec.titleHe : sec.titleEn) + '</div>';

            for (var i = 0; i < secTabs.length; i++) {
                var t = secTabs[i];
                var label = t.customLabel || (useHe ? t.labelHe : t.labelEn);
                var isAct = (typeof active_module_id !== 'undefined' && active_module_id === t.id);
                html += '<button class="sidebar-item ' + (isAct ? 'active' : '') + '" data-module="' + esc(t.id) + '" onclick="selectModule(\'' + esc(t.id) + '\')">' +
                    '<span class="sidebar-item-left"><i class="fa ' + esc(t.icon) + ' sidebar-item-icon"></i><span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">' + esc(label) + '</span></span>' +
                    (t.countId ? '<span id="' + esc(t.countId) + '" class="sidebar-item-count">0</span>' : '') +
                    '</button>';
            }
            html += '</div>';
        }
        html += '</div>';

        // Pinned subtle bottom studio entry — the clean, intuitive home for Management & Customization!
        var studioActive = (typeof active_module_id !== 'undefined' && active_module_id === 'studio_settings');
        html += '<div class="sidebar-footer" style="padding-top:8px;margin-top:8px;border-top:var(--border-hairline);">' +
            '<button class="sidebar-item ' + (studioActive ? 'active' : '') + '" data-module="studio_settings" onclick="selectModule(\'studio_settings\')">' +
            '  <span class="sidebar-item-left"><i class="fa fa-sliders-h sidebar-item-icon"></i><span>' + (useHe ? 'ניהול והתאמה אישית' : 'Customize & Templates') + '</span></span>' +
            '</button>' +
            '</div>';

        sb.innerHTML = html;

        if (typeof updateSidebarNonZeroCounts === 'function') {
            updateSidebarNonZeroCounts();
        }
    };

    /* ======================================================================
       Management & Customization Studio Full-Page View (`studio_settings`)
       ====================================================================== */

    window.setStudioSubTab = function (sub) {
        _studioTab = sub || 'tabs';
        var host = document.getElementById('custom-view-host');
        if (host && active_module_id === 'studio_settings') {
            renderCustomizationStudio(host);
        }
    };

    window.renderCustomizationStudio = function (container) {
        if (!container) return;
        var cfg = window.auroraStudioConfig;
        var useHe = cfg.uiLabelLang === 'he';

        var html = '<div class="help-page-wrap">' +
            '<div class="help-hero" style="padding:18px 22px;margin-bottom:16px;">' +
            '  <div>' +
            '    <div style="display:flex;align-items:center;margin-bottom:4px;">' +
            '      <span class="hig-pill hig-pill-blue" style="margin-right:6px;">Customization Studio</span>' +
            '      <span style="font-size:12px;color:var(--text-tertiary);">' + (useHe ? 'התאמת מערכת SOC Incident Response (SIR) לתהליכי העבודה של הצוות' : 'Tailor SOC Incident Response (SIR) to your SOC &amp; IR team\'s exact workflow') + '</span>' +
            '    </div>' +
            '    <h2 style="margin:0;font-size:20px;letter-spacing:-0.02em;">' + (useHe ? 'ניהול, תבניות והתאמה אישית של הממשק' : 'Management, Templates &amp; Workspace Customization') + '</h2>' +
            '  </div>' +
            '  <div style="display:flex;align-items:center;">' +
            '    <button type="button" class="hig-btn" style="margin-right:6px;" onclick="importTeamConfigJSON()"><i class="fa fa-upload"></i> ' + (useHe ? 'ייבוא הגדרות' : 'Import Config') + '</button>' +
            '    <button type="button" class="hig-btn" style="margin-right:6px;" onclick="exportTeamConfigJSON()"><i class="fa fa-download"></i> ' + (useHe ? 'ייצוא הגדרות צוות' : 'Export Team Config') + '</button>' +
            '    <button type="button" class="hig-btn hig-btn-subtle" style="color:var(--accent-red-text);" onclick="resetStudioToDefaults()">' + (useHe ? 'איפוס לברירת מחדל' : 'Reset Defaults') + '</button>' +
            '  </div>' +
            '</div>' +

            '<div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:14px;flex-wrap:wrap;gap:8px;">' +
            '  <div class="hig-segmented" style="flex-wrap:wrap;">' +
            '    <button type="button" class="hig-seg-btn ' + (_studioTab === 'tabs' ? 'active' : '') + '" onclick="setStudioSubTab(\'tabs\')">' + (useHe ? '1. לשוניות ושפה' : '1. Sidebar Tabs &amp; UI') + '</button>' +
            '    <button type="button" class="hig-seg-btn ' + (_studioTab === 'buttons' ? 'active' : '') + '" onclick="setStudioSubTab(\'buttons\')">' + (useHe ? '2. שמות כפתורים' : '2. Button Labels') + '</button>' +
            '    <button type="button" class="hig-seg-btn ' + (_studioTab === 'templates' ? 'active' : '') + '" onclick="setStudioSubTab(\'templates\')">' + (useHe ? '3. תבניות פק"ל (' + cfg.templates.length + ')' : '3. Playbooks (' + cfg.templates.length + ')') + '</button>' +
            '    <button type="button" class="hig-seg-btn ' + (_studioTab === 'dictionaries' ? 'active' : '') + '" onclick="setStudioSubTab(\'dictionaries\')">' + (useHe ? '4. רשימות נפתחות' : '4. Dropdowns') + '</button>' +
            '    <button type="button" class="hig-seg-btn ' + (_studioTab === 'sitrep' ? 'active' : '') + '" onclick="setStudioSubTab(\'sitrep\')">' + (useHe ? '5. ' + esc(window.getStudioButtonLabel('sitrep', 'SitRep')) + ' ומיתוג' : '5. ' + esc(window.getStudioButtonLabel('sitrep', 'SitRep')) + ' &amp; Branding') + '</button>' +
            '    <button type="button" class="hig-seg-btn ' + (_studioTab === 'roles' ? 'active' : '') + '" onclick="setStudioSubTab(\'roles\')">' + (useHe ? '6. תפקידים והרשאות' : '6. Roles &amp; Permissions') + '</button>' +
            '  </div>' +
            '  <button type="button" class="hig-btn" onclick="selectModule(\'overview\')">' + (useHe ? 'סיום' : 'Done') + '</button>' +
            '</div>';

        if (_studioTab === 'tabs') {
            html += renderStudioTabsPane(cfg);
        } else if (_studioTab === 'buttons') {
            html += renderStudioButtonsPane(cfg);
        } else if (_studioTab === 'templates') {
            html += renderStudioTemplatesPane(cfg);
        } else if (_studioTab === 'dictionaries') {
            html += renderStudioDictionariesPane(cfg);
        } else if (_studioTab === 'sitrep') {
            html += renderStudioSitRepPane(cfg);
        } else if (_studioTab === 'roles') {
            html += renderStudioRolesPermsPane(cfg);
        }

        html += '</div>';
        container.innerHTML = html;
    };

    function renderStudioButtonsPane(cfg) {
        var useHe = cfg.uiLabelLang === 'he';
        var overrides = cfg.buttonLabels || {};
        var rows = DEFAULT_BUTTON_LABELS.map(function (b) {
            var defLabel = useHe ? b.labelHe : b.labelEn;
            var curOverride = overrides[b.key] || '';
            return '<tr>' +
                '<td style="width:140px;"><span class="hig-pill hig-pill-neutral" style="font-size:10.5px;">' + esc(b.group) + '</span></td>' +
                '<td style="width:200px;font-weight:600;">' + esc(b.labelEn) + ' <span style="font-size:11px;color:var(--text-tertiary);">(' + esc(b.labelHe) + ')</span></td>' +
                '<td><input class="hig-input" style="height:28px;font-size:12.5px;" value="' + esc(curOverride) + '" placeholder="' + esc((useHe ? 'ברירת מחדל: ' : 'Default: ') + defLabel) + '" onchange="updateStudioButtonLabel(\'' + esc(b.key) + '\', this.value)"></td>' +
                '</tr>';
        }).join('');

        return '<div class="help-doc-card full">' +
            '<div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:14px;flex-wrap:wrap;gap:12px;">' +
            '  <div>' +
            '    <h3 style="margin:0 0 3px;">' + (useHe ? 'התאמה אישית של שמות כפתורים (Merge, SitRep, AI Extract ועוד)' : 'Customize Button Labels (Merge, SitRep, AI Extract &amp; Toolbars)') + '</h3>' +
            '    <p style="margin:0;font-size:12.5px;">' + (useHe ? 'שנה את הטקסט של כל כפתור בסרגל העליון, בתפריטים ובטבלאות. השארת שדה ריק תחזיר את ברירת המחדל לפי השפה הנבחרת.' : 'Rename any topbar button, menu action, or table toolbar button to match your team\'s terminology. Leave blank to use the active language default.') + '</p>' +
            '  </div>' +
            '  <div style="display:flex;align-items:center;gap:8px;">' +
            '    <div class="hig-segmented">' +
            '      <button type="button" class="hig-seg-btn ' + (cfg.uiLabelLang === 'en' ? 'active' : '') + '" onclick="setSidebarLabelLang(\'en\')">English</button>' +
            '      <button type="button" class="hig-seg-btn ' + (cfg.uiLabelLang === 'he' ? 'active' : '') + '" onclick="setSidebarLabelLang(\'he\')">עברית</button>' +
            '    </div>' +
            '    <button type="button" class="hig-btn hig-btn-subtle" style="color:var(--accent-red-text);" onclick="clearStudioButtonOverrides()">' + (useHe ? 'נקה שינויים ידניים' : 'Clear Custom Names') + '</button>' +
            '  </div>' +
            '</div>' +
            '<table class="glossary-table">' +
            '  <thead><tr><th>' + (useHe ? 'מיקום' : 'Location') + '</th><th>' + (useHe ? 'כפתור' : 'Button') + '</th><th>' + (useHe ? 'שם מותאם אישית (אופציונלי)' : 'Custom Button Label (Optional Override)') + '</th></tr></thead>' +
            '  <tbody>' + rows + '</tbody>' +
            '</table>' +
            '</div>';
    }

    window.updateStudioButtonLabel = function (key, val) {
        if (!window.auroraStudioConfig.buttonLabels || typeof window.auroraStudioConfig.buttonLabels !== 'object') {
            window.auroraStudioConfig.buttonLabels = {};
        }
        var clean = String(val || '').trim();
        if (clean) {
            window.auroraStudioConfig.buttonLabels[key] = clean;
        } else {
            delete window.auroraStudioConfig.buttonLabels[key];
        }
        saveStudioConfig();
        if (key === 'sitrep' && typeof active_module_id !== 'undefined' && active_module_id === 'studio_settings') {
            renderCustomizationStudio(document.getElementById('custom-view-host'));
        }
    };

    window.clearStudioButtonOverrides = function () {
        window.auroraStudioConfig.buttonLabels = {};
        saveStudioConfig();
        renderCustomizationStudio(document.getElementById('custom-view-host'));
    };

    function renderStudioTabsPane(cfg) {
        var rows = cfg.tabs.map(function (t, idx) {
            var currentDisplay = t.customLabel || (cfg.uiLabelLang === 'he' ? t.labelHe : t.labelEn);
            return '<tr>' +
                '<td style="width:65px;text-align:center;"><input type="checkbox" ' + (t.visible !== false ? 'checked' : '') + ' onchange="toggleTabVisibility(' + idx + ', this.checked)"></td>' +
                '<td style="width:170px;font-weight:600;"><i class="fa ' + esc(t.icon) + '" style="width:18px;color:var(--text-tertiary);"></i> ' + esc(t.labelEn) + '</td>' +
                '<td><input class="hig-input" style="height:28px;font-size:12.5px;" value="' + esc(t.customLabel || '') + '" placeholder="Default: ' + esc(currentDisplay) + '" onchange="updateTabCustomLabel(' + idx + ', this.value)"></td>' +
                '<td style="width:110px;text-align:right;">' +
                '  <button type="button" class="hig-btn" style="height:25px;padding:0 7px;" onclick="moveStudioTab(' + idx + ', -1)">↑</button>' +
                '  <button type="button" class="hig-btn" style="height:25px;padding:0 7px;" onclick="moveStudioTab(' + idx + ', 1)">↓</button>' +
                '</td>' +
                '</tr>';
        }).join('');

        return '<div class="help-doc-card full">' +
            '<div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:14px;flex-wrap:wrap;gap:12px;">' +
            '  <div>' +
            '    <h3 style="margin:0 0 3px;">Sidebar Navigation, Labels &amp; Startup Behavior</h3>' +
            '    <p style="margin:0;font-size:12.5px;">Hide unused modules so your analysts only see relevant tabs, rename tabs to your team\'s terminology, or switch sidebar language.</p>' +
            '  </div>' +
            '  <div style="display:flex;align-items:center;gap:12px;">' +
            '    <div><span style="font-size:11.5px;color:var(--text-secondary);margin-right:6px;">UI &amp; Buttons Language:</span>' +
            '      <div class="hig-segmented">' +
            '        <button type="button" class="hig-seg-btn ' + (cfg.uiLabelLang === 'en' ? 'active' : '') + '" onclick="setSidebarLabelLang(\'en\')">English</button>' +
            '        <button type="button" class="hig-seg-btn ' + (cfg.uiLabelLang === 'he' ? 'active' : '') + '" onclick="setSidebarLabelLang(\'he\')">עברית</button>' +
            '      </div>' +
            '    </div>' +
            '    <div><span style="font-size:11.5px;color:var(--text-secondary);margin-right:6px;">Startup View:</span>' +
            '      <select class="hig-select" style="width:155px;height:28px;padding:2px 8px;display:inline-block;" onchange="setStartupModulePref(this.value)">' +
            '        <option value="overview" ' + (cfg.startupModule === 'overview' ? 'selected' : '') + '>Case Overview</option>' +
            '        <option value="timeline" ' + (cfg.startupModule === 'timeline' ? 'selected' : '') + '>Timeline</option>' +
            '      </select>' +
            '    </div>' +
            '    <label style="font-size:12px;display:inline-flex;align-items:center;cursor:pointer;">' +
            '      <input type="checkbox" ' + (cfg.quickAddVisible !== false ? 'checked' : '') + ' onchange="toggleQuickAddPref(this.checked)" style="margin-right:5px;"> Show Quick-Add Bar' +
            '    </label>' +
            '    <label style="font-size:12px;display:inline-flex;align-items:center;cursor:pointer;" title="Show actual pasted screenshot thumbnails directly inside table rows instead of compact count badges">' +
            '      <input type="checkbox" ' + (cfg.inlineImageThumbnails === true ? 'checked' : '') + ' onchange="toggleInlineImageThumbsPref(this.checked)" style="margin-right:5px;"> Show Pasted Images Inline in Rows' +
            '    </label>' +
            '  </div>' +
            '</div>' +
            '<table class="glossary-table">' +
            '  <thead><tr><th style="text-align:center;">Visible</th><th>Module</th><th>Custom Display Name (Optional Override)</th><th style="text-align:right;">Order</th></tr></thead>' +
            '  <tbody>' + rows + '</tbody>' +
            '</table>' +
            '</div>';
    }

    function renderStudioTemplatesPane(cfg) {
        if (_selectedTemplateIdx >= cfg.templates.length) _selectedTemplateIdx = 0;
        var tpl = cfg.templates[_selectedTemplateIdx];

        var listHtml = cfg.templates.map(function (item, idx) {
            var active = idx === _selectedTemplateIdx;
            return '<button type="button" class="sidebar-item ' + (active ? 'active' : '') + '" style="margin-bottom:4px;" onclick="selectStudioTemplate(' + idx + ')">' +
                '<span class="sidebar-item-left"><span class="workspace-tab-dot" style="background:' + esc(item.color || '#007AFF') + '"></span><span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">' + esc(item.name) + '</span></span>' +
                '<span class="hig-pill hig-pill-neutral" style="font-size:10px;">' + (item.tasks ? item.tasks.length : 0) + '</span>' +
                '</button>';
        }).join('');

        var editorHtml = '';
        if (tpl) {
            var taskRows = (tpl.tasks || []).map(function (tk, tIdx) {
                return '<div style="display:grid;grid-template-columns:145px 1fr 125px 34px;gap:8px;margin-bottom:6px;align-items:center;">' +
                    '<input class="hig-input" style="height:29px;font-size:12px;" value="' + esc(tk.task_type || 'Analysis') + '" onchange="updateTemplateTaskField(' + tIdx + ', \'task_type\', this.value)" placeholder="Category">' +
                    '<input class="hig-input" style="height:29px;font-size:12.5px;" value="' + esc(tk.task || '') + '" onchange="updateTemplateTaskField(' + tIdx + ', \'task\', this.value)" placeholder="Action item description…">' +
                    '<input class="hig-input" style="height:29px;font-size:12px;" value="' + esc(tk.status || 'Assigned') + '" onchange="updateTemplateTaskField(' + tIdx + ', \'status\', this.value)" placeholder="Status">' +
                    '<button type="button" class="hig-btn" style="height:29px;padding:0;color:var(--accent-red-text);" onclick="removeTemplateTaskRow(' + tIdx + ')">✕</button>' +
                    '</div>';
            }).join('');

            editorHtml =
                '<div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:12px;">' +
                '  <h3 style="margin:0;">Edit Playbook Template</h3>' +
                '  <div style="display:flex;gap:6px;">' +
                '    <button type="button" class="hig-btn hig-btn-tinted" onclick="applyPlaybookTemplateToCurrentCase(' + _selectedTemplateIdx + ')">Apply to Current Case Now</button>' +
                '    <button type="button" class="hig-btn" style="color:var(--accent-red-text);" onclick="deleteStudioTemplate(' + _selectedTemplateIdx + ')">Delete</button>' +
                '  </div>' +
                '</div>' +
                '<div class="hig-field-grid">' +
                '  <div class="hig-field"><label class="hig-label">Template Name</label><input class="hig-input" value="' + esc(tpl.name) + '" onchange="updateStudioTemplateMeta(\'name\', this.value)"></div>' +
                '  <div class="hig-field"><label class="hig-label">Accent Color (Hex)</label><input class="hig-input mono" value="' + esc(tpl.color || '#007AFF') + '" onchange="updateStudioTemplateMeta(\'color\', this.value)"></div>' +
                '</div>' +
                '<div class="hig-field"><label class="hig-label">Default Case Summary Prefix</label><input class="hig-input" value="' + esc(tpl.summaryPrefix || '') + '" onchange="updateStudioTemplateMeta(\'summaryPrefix\', this.value)"></div>' +
                '<div style="margin-top:10px;">' +
                '  <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:8px;">' +
                '    <label class="hig-label">Pre-Loaded Action Items Checklist (' + (tpl.tasks ? tpl.tasks.length : 0) + ')</label>' +
                '    <button type="button" class="hig-btn" style="height:26px;font-size:12px;" onclick="addTemplateTaskRow()">+ Add Checklist Task</button>' +
                '  </div>' +
                taskRows +
                '</div>';
        }

        return '<div style="display:grid;grid-template-columns:270px 1fr;gap:16px;">' +
            '<div class="help-doc-card" style="padding:14px;">' +
            '  <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:10px;">' +
            '    <span style="font-size:12px;font-weight:600;color:var(--text-secondary);">SCENARIO TEMPLATES</span>' +
            '    <button type="button" class="hig-btn hig-btn-primary" style="height:25px;padding:0 9px;font-size:11.5px;" onclick="createNewStudioTemplate()">+ New</button>' +
            '  </div>' +
            listHtml +
            '</div>' +
            '<div class="help-doc-card">' + editorHtml + '</div>' +
            '</div>';
    }

    function renderStudioDictionariesPane(cfg) {
        var dictLabels = {
            event_types: 'Timeline Event Types',
            system_types: 'System Roles / Asset Types',
            verdicts: 'Host Compromise Verdicts',
            killchain: 'Kill Chain Phases',
            task_types: 'Action Item Categories',
            status: 'Task & Analysis Statuses'
        };
        var items = (cfg.dictionaries && cfg.dictionaries[_selectedDictKey]) || [];

        var navBtns = Object.keys(dictLabels).map(function (k) {
            return '<button type="button" class="sidebar-item ' + (_selectedDictKey === k ? 'active' : '') + '" style="margin-bottom:4px;" onclick="selectStudioDict(\'' + k + '\')">' +
                '<span>' + esc(dictLabels[k]) + '</span>' +
                '<span class="hig-pill hig-pill-neutral" style="font-size:10px;">' + ((cfg.dictionaries[k] || []).length) + '</span>' +
                '</button>';
        }).join('');

        var pillsHtml = items.map(function (val, idx) {
            return '<div style="display:flex;align-items:center;justify-content:space-between;padding:7px 12px;border-radius:8px;background:var(--bg-window);border:var(--border-hairline);margin-bottom:6px;">' +
                '<input class="hig-input" style="height:27px;width:280px;" value="' + esc(val) + '" onchange="renameDictEntry(' + idx + ', this.value)">' +
                '<button type="button" class="hig-btn" style="height:26px;color:var(--accent-red-text);" onclick="removeDictEntry(' + idx + ')">Remove</button>' +
                '</div>';
        }).join('');

        return '<div style="display:grid;grid-template-columns:260px 1fr;gap:16px;">' +
            '<div class="help-doc-card" style="padding:14px;">' +
            '  <div style="font-size:12px;font-weight:600;color:var(--text-secondary);margin-bottom:10px;">DROPDOWN LISTS</div>' +
            navBtns +
            '</div>' +
            '<div class="help-doc-card">' +
            '  <h3 style="margin:0 0 4px;">' + esc(dictLabels[_selectedDictKey]) + '</h3>' +
            '  <p style="margin:0 0 12px;font-size:12.5px;">Add your organization\'s EDR tools, cloud platforms, verdicts, or custom workflow statuses. Changes immediately update grid dropdowns.</p>' +
            '  <div style="display:flex;gap:8px;margin-bottom:14px;">' +
            '    <input id="new-dict-item-input" class="hig-input" placeholder="Add new dropdown option (e.g. CrowdStrike, AWS EC2, Contained)…" onkeydown="if(event.key===\'Enter\') addDictEntry()">' +
            '    <button type="button" class="hig-btn hig-btn-primary" onclick="addDictEntry()">+ Add Option</button>' +
            '  </div>' +
            pillsHtml +
            '</div>' +
            '</div>';
    }

    function renderStudioSitRepPane(cfg) {
        var sec = cfg.sitrepSections || {};
        var checkRow = function (key, label) {
            return '<label style="display:flex;align-items:center;gap:8px;padding:7px 10px;border-radius:8px;background:var(--bg-window);border:var(--border-hairline);cursor:pointer;">' +
                '<input type="checkbox" ' + (sec[key] !== false ? 'checked' : '') + ' onchange="toggleSitrepSectionPref(\'' + key + '\', this.checked)">' +
                '<span>' + esc(label) + '</span></label>';
        };

        return '<div class="help-doc-card full">' +
            '<h3 style="margin:0 0 4px;">Executive SitRep &amp; Team Branding</h3>' +
            '<p style="margin:0 0 14px;font-size:12.5px;">Configure default headers, TLP classification markings, and sections included when generating 1-click SitRep briefings.</p>' +
            '<div class="hig-field-grid">' +
            '  <div class="hig-field"><label class="hig-label">IR Team / Organization Name</label><input class="hig-input" value="' + esc(cfg.orgName || '') + '" onchange="updateSitrepBranding(\'orgName\', this.value)"></div>' +
            '  <div class="hig-field"><label class="hig-label">Classification / TLP Banner</label><input class="hig-input mono" value="' + esc(cfg.sitrepClassification || '') + '" onchange="updateSitrepBranding(\'sitrepClassification\', this.value)"></div>' +
            '</div>' +
            '<div class="hig-field">' +
            '  <label class="hig-label">Default SitRep Language</label>' +
            '  <div class="hig-segmented" style="width:240px;">' +
            '    <button type="button" class="hig-seg-btn ' + (cfg.sitrepDefaultLang === 'he' ? 'active' : '') + '" style="flex:1;" onclick="updateSitrepBranding(\'sitrepDefaultLang\', \'he\')">עברית (HE)</button>' +
            '    <button type="button" class="hig-seg-btn ' + (cfg.sitrepDefaultLang === 'en' ? 'active' : '') + '" style="flex:1;" onclick="updateSitrepBranding(\'sitrepDefaultLang\', \'en\')">English (EN)</button>' +
            '  </div>' +
            '</div>' +
            '<label class="hig-label" style="margin-bottom:8px;">Included SitRep Sections</label>' +
            '<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:8px;">' +
            checkRow('summary', 'Executive Summary & Scope') +
            checkRow('hosts', 'Infected & Accessed Hosts') +
            checkRow('accounts', 'Compromised Accounts') +
            checkRow('malware', 'Malware & File Hashes') +
            checkRow('network', 'Network C2 & IP/Domain IOCs') +
            checkRow('timeline', 'Key Timeline Milestones') +
            checkRow('actions', 'Open Action Items & Blockers') +
            '</div>' +
            '</div>';
    }

    function renderStudioRolesPermsPane(cfg) {
        var rolesText = (cfg.investigationRoles || []).join('\n');
        var profiles = cfg.permissionProfiles || [];

        var permRows = profiles.map(function (p, idx) {
            return '<tr>' +
                '<td style="min-width:170px;"><input class="hig-input" style="height:26px;font-size:12px;" value="' + esc(p.name) + '" onchange="updateStudioPermProfileName(' + idx + ', this.value)"></td>' +
                '<td style="text-align:center;"><input type="checkbox" ' + (p.canEditOwnWorkspace ? 'checked' : '') + ' onchange="toggleStudioPermProfileCap(' + idx + ',\'canEditOwnWorkspace\',this.checked)"></td>' +
                '<td style="text-align:center;"><input type="checkbox" ' + (p.canDeleteRows ? 'checked' : '') + ' onchange="toggleStudioPermProfileCap(' + idx + ',\'canDeleteRows\',this.checked)"></td>' +
                '<td style="text-align:center;"><input type="checkbox" ' + (p.canUseAIExtract ? 'checked' : '') + ' onchange="toggleStudioPermProfileCap(' + idx + ',\'canUseAIExtract\',this.checked)"></td>' +
                '<td style="text-align:center;"><input type="checkbox" ' + (p.canExportReports ? 'checked' : '') + ' onchange="toggleStudioPermProfileCap(' + idx + ',\'canExportReports\',this.checked)"></td>' +
                '<td style="text-align:center;"><input type="checkbox" ' + (p.canMergeToMaster ? 'checked' : '') + ' onchange="toggleStudioPermProfileCap(' + idx + ',\'canMergeToMaster\',this.checked)"></td>' +
                '<td style="text-align:center;"><input type="checkbox" ' + (p.canEditCaseSettings ? 'checked' : '') + ' onchange="toggleStudioPermProfileCap(' + idx + ',\'canEditCaseSettings\',this.checked)"></td>' +
                '<td style="text-align:right;"><button type="button" class="hig-btn hig-btn-subtle" style="height:24px;padding:0 6px;font-size:11px;color:var(--accent-red-text);" onclick="deleteStudioPermProfile(' + idx + ')" title="Delete permission profile"><i class="fa fa-trash"></i></button></td>' +
                '</tr>';
        }).join('');

        return '<div class="help-doc-card full" style="margin-bottom:14px;">' +
            '  <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:10px;flex-wrap:wrap;">' +
            '    <div>' +
            '      <h3 style="margin:0 0 3px;">Custom Permission Profiles (User Privileges)</h3>' +
            '      <p style="margin:0;font-size:12px;">Define exactly what each user privilege level can do. Deleting users &amp; Owner PIN management always stay exclusive to the Case Owner.</p>' +
            '    </div>' +
            '    <button type="button" class="hig-btn hig-btn-primary" style="height:28px;font-size:12px;" onclick="addStudioPermissionProfile()">+ New Permission Profile</button>' +
            '  </div>' +
            '  <div style="overflow-x:auto;">' +
            '  <table class="glossary-table" style="width:100%;">' +
            '    <thead><tr>' +
            '      <th>Profile Display Name</th>' +
            '      <th style="text-align:center;">Edit Own Tab</th>' +
            '      <th style="text-align:center;">Delete Rows</th>' +
            '      <th style="text-align:center;">AI Extract</th>' +
            '      <th style="text-align:center;">Export Reports</th>' +
            '      <th style="text-align:center;">Merge to Master</th>' +
            '      <th style="text-align:center;">Case Settings</th>' +
            '      <th style="text-align:right;">Remove</th>' +
            '    </tr></thead>' +
            '    <tbody>' + permRows + '</tbody>' +
            '  </table>' +
            '  </div>' +
            '</div>' +
            '<div class="help-doc-card full">' +
            '  <h3 style="margin:0 0 4px;">Customizable Investigation Roles</h3>' +
            '  <p style="margin:0 0 10px;font-size:12px;">One role per line (Hebrew or English). Populates the <strong>Investigation Role</strong> dropdown when adding any new user.</p>' +
            '  <textarea id="studio-roles-textarea" class="hig-textarea" rows="6" onchange="saveStudioInvestigationRoles(this.value)">' + esc(rolesText) + '</textarea>' +
            '</div>';
    }

    window.saveStudioInvestigationRoles = function (rawText) {
        var lines = String(rawText || '').split(/\r?\n/).map(function (s) { return s.trim(); }).filter(Boolean);
        if (lines.length === 0) return;
        window.auroraStudioConfig.investigationRoles = lines;
        saveStudioConfig();
    };

    window.addStudioPermissionProfile = function () {
        if (!Array.isArray(window.auroraStudioConfig.permissionProfiles)) {
            window.auroraStudioConfig.permissionProfiles = [];
        }
        window.auroraStudioConfig.permissionProfiles.push({
            id: 'perm_' + Date.now(),
            name: 'Custom Role ' + (window.auroraStudioConfig.permissionProfiles.length + 1),
            canEditOwnWorkspace: true,
            canDeleteRows: false,
            canUseAIExtract: true,
            canExportReports: true,
            canMergeToMaster: false,
            canEditCaseSettings: false
        });
        saveStudioConfig();
        renderCustomizationStudio(document.getElementById('custom-view-host'));
    };

    window.updateStudioPermProfileName = function (idx, val) {
        var p = window.auroraStudioConfig.permissionProfiles[idx];
        if (!p) return;
        p.name = String(val || '').trim() || p.name;
        saveStudioConfig(true);
    };

    window.toggleStudioPermProfileCap = function (idx, capKey, checked) {
        var p = window.auroraStudioConfig.permissionProfiles[idx];
        if (!p) return;
        p[capKey] = !!checked;
        saveStudioConfig(true);
        if (typeof loadActiveWorkspaceIntoGrids === 'function') loadActiveWorkspaceIntoGrids();
    };

    window.deleteStudioPermProfile = function (idx) {
        var arr = window.auroraStudioConfig.permissionProfiles || [];
        if (arr.length <= 1) {
            showAuroraToast('Keep at least one permission profile');
            return;
        }
        arr.splice(idx, 1);
        saveStudioConfig();
        renderCustomizationStudio(document.getElementById('custom-view-host'));
    };

    /* Studio Mutation Handlers */
    window.toggleTabVisibility = function (idx, vis) {
        if (!vis) {
            var visibleCount = window.auroraStudioConfig.tabs.filter(function (t) { return t.visible !== false; }).length;
            if (visibleCount <= 1) {
                showAuroraToast('Keep at least one tab visible in the sidebar');
                renderCustomizationStudio(document.getElementById('custom-view-host'));
                return;
            }
        }
        window.auroraStudioConfig.tabs[idx].visible = !!vis;
        saveStudioConfig(true);
    };

    window.updateTabCustomLabel = function (idx, val) {
        window.auroraStudioConfig.tabs[idx].customLabel = String(val || '').trim();
        saveStudioConfig();
    };

    window.moveStudioTab = function (idx, delta) {
        var arr = window.auroraStudioConfig.tabs;
        var target = idx + delta;
        if (target < 0 || target >= arr.length) return;
        var tmp = arr[idx];
        arr[idx] = arr[target];
        arr[target] = tmp;
        saveStudioConfig(true);
        renderCustomizationStudio(document.getElementById('custom-view-host'));
    };

    window.setSidebarLabelLang = function (lang) {
        window.auroraStudioConfig.uiLabelLang = lang === 'he' ? 'he' : 'en';
        saveStudioConfig();
        renderCustomizationStudio(document.getElementById('custom-view-host'));
    };

    window.setStartupModulePref = function (mod) {
        window.auroraStudioConfig.startupModule = mod;
        saveStudioConfig();
    };

    window.applyInlineImageThumbnailPref = function () {
        var inlineOn = !!(window.auroraStudioConfig && window.auroraStudioConfig.inlineImageThumbnails === true);
        if (typeof w2ui === 'undefined') return;
        var keys = Object.keys(w2ui);
        for (var i = 0; i < keys.length; i++) {
            var k = keys[i];
            if (k.indexOf('grd_') !== 0) continue;
            var g = w2ui[k];
            if (!g || !Array.isArray(g.columns)) continue;
            g.recordHeight = inlineOn ? 58 : 32;
            var col = typeof g.getColumn === 'function' ? g.getColumn('_imgs') : null;
            if (col) col.size = inlineOn ? '118px' : '60px';
            if (typeof g.refresh === 'function') {
                try { g.refresh(); } catch (_) {}
            }
        }
    };

    window.toggleInlineImageThumbsPref = function (checked) {
        window.auroraStudioConfig.inlineImageThumbnails = !!checked;
        saveStudioConfig();
        window.applyInlineImageThumbnailPref();
        if (typeof showAuroraToast === 'function') {
            showAuroraToast(checked ? 'Inline row image previews enabled' : 'Switched to compact image count badges');
        }
    };

    window.toggleQuickAddPref = function (checked) {
        window.auroraStudioConfig.quickAddVisible = !!checked;
        saveStudioConfig();
        if (typeof renderQuickAddBar === 'function') renderQuickAddBar();
    };

    window.selectStudioTemplate = function (idx) {
        _selectedTemplateIdx = idx;
        renderCustomizationStudio(document.getElementById('custom-view-host'));
    };

    window.createNewStudioTemplate = function () {
        window.auroraStudioConfig.templates.push({
            id: 'tpl_custom_' + Date.now(),
            name: 'Custom Incident Playbook',
            color: '#00C7BE',
            summaryPrefix: 'Custom IR investigation playbook.',
            tasks: [
                { task_type: 'Checkpoint', task: 'Verify initial alert scope and affected assets', status: 'In Progress' },
                { task_type: 'Analysis', task: 'Collect endpoint triage and network logs', status: 'Assigned' }
            ]
        });
        _selectedTemplateIdx = window.auroraStudioConfig.templates.length - 1;
        saveStudioConfig();
        renderCustomizationStudio(document.getElementById('custom-view-host'));
    };

    window.deleteStudioTemplate = function (idx) {
        if (window.auroraStudioConfig.templates.length <= 1) {
            showAuroraToast('Keep at least one template in library');
            return;
        }
        window.auroraStudioConfig.templates.splice(idx, 1);
        _selectedTemplateIdx = 0;
        saveStudioConfig();
        renderCustomizationStudio(document.getElementById('custom-view-host'));
    };

    window.updateStudioTemplateMeta = function (field, val) {
        var tpl = window.auroraStudioConfig.templates[_selectedTemplateIdx];
        if (!tpl) return;
        tpl[field] = val;
        saveStudioConfig();
        renderCustomizationStudio(document.getElementById('custom-view-host'));
    };

    window.addTemplateTaskRow = function () {
        var tpl = window.auroraStudioConfig.templates[_selectedTemplateIdx];
        if (!tpl) return;
        if (!Array.isArray(tpl.tasks)) tpl.tasks = [];
        tpl.tasks.push({ task_type: 'Analysis', task: '', status: 'Assigned' });
        saveStudioConfig(true);
        renderCustomizationStudio(document.getElementById('custom-view-host'));
    };

    window.updateTemplateTaskField = function (tIdx, field, val) {
        var tpl = window.auroraStudioConfig.templates[_selectedTemplateIdx];
        if (tpl && tpl.tasks && tpl.tasks[tIdx]) {
            tpl.tasks[tIdx][field] = val;
            saveStudioConfig(true);
        }
    };

    window.removeTemplateTaskRow = function (tIdx) {
        var tpl = window.auroraStudioConfig.templates[_selectedTemplateIdx];
        if (tpl && tpl.tasks) {
            tpl.tasks.splice(tIdx, 1);
            saveStudioConfig(true);
            renderCustomizationStudio(document.getElementById('custom-view-host'));
        }
    };

    window.selectStudioDict = function (key) {
        _selectedDictKey = key;
        renderCustomizationStudio(document.getElementById('custom-view-host'));
    };

    window.addDictEntry = function () {
        var inp = document.getElementById('new-dict-item-input');
        var val = inp ? inp.value.trim() : '';
        if (!val) return;
        var list = window.auroraStudioConfig.dictionaries[_selectedDictKey];
        if (list.indexOf(val) === -1) {
            list.push(val);
            saveStudioConfig();
            renderCustomizationStudio(document.getElementById('custom-view-host'));
        }
    };

    window.renameDictEntry = function (idx, val) {
        var clean = String(val || '').trim();
        if (!clean) return;
        window.auroraStudioConfig.dictionaries[_selectedDictKey][idx] = clean;
        saveStudioConfig();
    };

    window.removeDictEntry = function (idx) {
        var list = window.auroraStudioConfig.dictionaries[_selectedDictKey];
        if (list.length <= 1) return;
        list.splice(idx, 1);
        saveStudioConfig();
        renderCustomizationStudio(document.getElementById('custom-view-host'));
    };

    window.updateSitrepBranding = function (field, val) {
        window.auroraStudioConfig[field] = val;
        saveStudioConfig();
        if (field === 'sitrepDefaultLang') {
            renderCustomizationStudio(document.getElementById('custom-view-host'));
        }
    };

    window.toggleSitrepSectionPref = function (key, checked) {
        window.auroraStudioConfig.sitrepSections[key] = !!checked;
        saveStudioConfig(true);
    };

    window.exportTeamConfigJSON = function () {
        try {
            var remote = require('electron').remote;
            var selected = remote.dialog.showSaveDialog({
                title: 'Export SOC Incident Response (SIR) Team Configuration Preset',
                defaultPath: 'SIR_Team_Config.json',
                filters: [{ name: 'JSON Config', extensions: ['json'] }]
            });
            var target = normalizeDialogPath(selected);
            if (!target) return;
            require('fs').writeFileSync(target, JSON.stringify(window.auroraStudioConfig, null, 2), 'utf8');
            showAuroraToast('Exported Team Configuration JSON');
        } catch (err) {
            w2alert('Export failed: ' + err.message);
        }
    };

    window.importTeamConfigJSON = function () {
        try {
            var remote = require('electron').remote;
            var selected = remote.dialog.showOpenDialog({
                title: 'Import SOC Incident Response (SIR) Team Configuration Preset',
                filters: [{ name: 'JSON Config', extensions: ['json'] }]
            });
            var chosen = normalizeDialogPath(selected);
            if (!chosen) return;
            var parsed = JSON.parse(require('fs').readFileSync(chosen, 'utf8'));
            window.auroraStudioConfig = Object.assign(getDefaultStudioConfig(), parsed);
            saveStudioConfig();
            renderCustomizationStudio(document.getElementById('custom-view-host'));
            showAuroraToast('Imported Team Configuration Preset');
        } catch (err) {
            w2alert('Invalid configuration JSON: ' + err.message);
        }
    };

    window.resetStudioToDefaults = function () {
        w2confirm('Reset all custom tabs, templates, and dropdown dictionaries back to factory defaults?', function (ans) {
            if (ans === 'Yes') {
                window.auroraStudioConfig = getDefaultStudioConfig();
                saveStudioConfig();
                renderCustomizationStudio(document.getElementById('custom-view-host'));
            }
        });
    };

    window.applyPlaybookTemplateToCurrentCase = function (tplIdx) {
        var tpl = window.auroraStudioConfig.templates[tplIdx];
        if (!tpl) return;
        syncAllChanges();
        var author = getActiveAnalystProfile();
        var tasks = tpl.tasks || [];
        for (var i = 0; i < tasks.length; i++) {
            w2ui.grd_actions.add(createStampedRecord(w2ui.grd_actions, {
                date_added: Date.now(),
                date_due: Date.now(),
                task_type: tasks[i].task_type || 'Analysis',
                task: tasks[i].task,
                status: tasks[i].status || 'Assigned',
                owner: author.callsign !== 'MASTER' ? author.callsign : ''
            }));
        }
        if (tpl.summaryPrefix && !master_case_data.summary) {
            master_case_data.summary = tpl.summaryPrefix;
            case_data.summary = tpl.summaryPrefix;
        }
        syncAllChanges();
        showAuroraToast('Loaded ' + tasks.length + ' playbook tasks from "' + tpl.name + '"');
    };
})();
