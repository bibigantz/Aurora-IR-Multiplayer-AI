/**
 * Aurora IR — Dedicated Offline Help & DFIR Playbook Page (Hebrew RTL + English LTR)
 * Zero external dependencies — accessible 100% offline in air-gapped networks.
 */

(function () {
    'use strict';

    var _activeSection = 'all';
    var _glossaryQuery = '';

    // Default to Hebrew ('he') with instant toggle to English ('en'), persisted locally
    window.auroraDocLang = 'he';
    try {
        var savedLang = localStorage.getItem('aurora_doc_lang');
        if (savedLang === 'en' || savedLang === 'he') {
            window.auroraDocLang = savedLang;
        }
    } catch (_) {}

    var GLOSSARY_DATA = {
        he: [
            { module: 'ציר זמן (Timeline)', field: 'Date/Time (UTC)', example: '2026-11-29 09:14:22', desc: 'חותמת זמן מנורמלת ל-UTC של האירוע הפורנזי. משמשת למיון כרונולוגי ולבניית ציר הזמן הוויזואלי.' },
            { module: 'ציר זמן (Timeline)', field: 'Event System / Remote System / ⇄', example: 'FIN-SRV-04 -> DC01-PROD', desc: 'מערכת המקור, מערכת היעד וכיוון התעבורה (`->` יוצא, `<-` נכנס). מייצר אוטומטית את גרף התנועה הרוחבית (Lateral Movement).' },
            { module: 'ציר זמן (Timeline)', field: 'Killchain & Notes / ATT&CK', example: 'Exploitation • T1059.001', desc: 'שלב בשרשרת התקיפה (Cyber Kill Chain) ומזהה טכניקת MITRE ATT&CK למעקב אחר התקדמות התוקף.' },
            { module: 'מערכות נחקרות (Investigated Systems)', field: 'Verdict & First Compromise', example: 'Infected • 2026-11-28 22:41:09', desc: 'סיווג מצב השרת/תחנה (`Infected`, `Accessed`, `Commodity`, `Clean`) ומועד ההדבקה הראשון לזיהוי Patient Zero.' },
            { module: 'נוזקות וכלים (Malware / Tools)', field: 'Hash (MD5/SHA1/SHA256) & VT', example: '9f86d081884c7d65... (SHA-256)', desc: 'חתימה קריפטוגרפית של הקובץ לחיפוש ב-EDR, בדיקת מוניטין ב-VirusTotal, ייצוא ל-MISP ומניעת כפילויות בעת מיזוג.' },
            { module: 'חשבונות שנפרצו (Accounts)', field: 'Account, Domain, SID & Privileges', example: 'CORP\\adm_jchen • S-1-5-21-...-512', desc: 'תיעוד זהויות שנפרצו, מזהה SID ייחודי ב-Active Directory ורמת ההרשאות להערכת היקף הפגיעה (Standard User מול Domain Admin).' },
            { module: 'אינדיקטורים רשתיים (Network)', field: 'IP, Domain, Port & Context', example: '198.51.100.42:8443 (C2 Beacon)', desc: 'כתובות שרתי שליטה ובקרה (C2), דומיינים חשודים, פורטים ונתיבי URL לחסימה ב-Firewall ולניטור תעבורה.' },
            { module: 'זליגת מידע (Exfiltration)', field: 'Staging System & Exfiltrated To', example: 'FILE-SRV-02 -> drop.cloud-sync.io', desc: 'תיעוד שרתי ריכוז וכיווץ מידע פנימיים (Staging), שמות קובצי הארכיון, נפח בבתים ויעד ההוצאה החוצה.' },
            { module: 'מצאי מערכות (Systems)', field: 'Hostname, IP, Role & OS', example: 'DC01-PROD • 10.20.1.10 • Server', desc: 'רשימת הנכסים והשרתים בארגון המזינה השלמה אוטומטית (Autocomplete) ואייקונים בכל לשוניות החקירה.' },
            { module: 'משימות (Action Items)', field: 'Category, Task, Status & Assignee', example: 'Analysis • איסוף MFT משרת DC01 • In Progress', desc: 'ניהול משימות צוות התגובה (IR), בקשות בידוד/הכלה ומעקב אחר סטטוס ביצוע ואחראי.' },
            { module: 'כל הלשוניות (Imgs)', field: 'Imgs / צילומי מסך (Ctrl+V)', example: 'Ctrl+V ב-Quick-Add או בכל שורה', desc: 'צירוף תמונות מסך והוכחות פורנזיות לכל שורה באמצעות הדבקה ישירה (Ctrl+V), בחירת קובץ או גרירה. ניתן להציג תמונות מוקטנות ישירות בתוך השורה דרך Customize & Templates.' },
            { module: 'תנועה רוחבית (Lateral Movement)', field: 'Executive Attack Map & Slide PNG', example: 'Visual ✓ + Event/Remote System', desc: 'מפת תקיפה להנהלה עם מדדי Blast Radius, צעדי תקיפה ממוספרים, פאנל Attack Narrative וייצוא Slide PNG למצגות. (ברירת המחדל של Visual כבויה — סמנו ✓ על אירועי מפתח).' },
            { module: 'כל הלשוניות (Multiplayer v8)', field: 'record_id, created_by, sync_status', example: '019377a4-... • DANA • draft/merged', desc: 'מטא-דאטה לעבודה במקביל: מזהה UUIDv7 כרונולוגי, תג צבע ושם אנליסט יוצר, חותמת עדכון ISO-8601 וסטטוס טיוטה/מוזג.' }
        ],
        en: [
            { module: 'Timeline', field: 'Date/Time (UTC)', example: '2026-11-29 09:14:22', desc: 'Normalized UTC timestamp of the forensic event. Used to sort chronology and plot vis.js timelines.' },
            { module: 'Timeline', field: 'Event System / Remote System / ⇄', example: 'FIN-SRV-04 -> DC01-PROD', desc: 'Source and destination hosts plus direction arrow (`->` outbound, `<-` inbound). Automatically renders edges on the Executive Lateral Movement Map when Visual ✓ is checked.' },
            { module: 'All Modules (Imgs)', field: 'Row Screenshots (Ctrl+V / File)', example: 'Ctrl+V in Quick-Add or any row/cell', desc: 'Paste clipboard screenshots directly into Quick-Add Event Summary or any table row/cell, or attach image files. Enable "Show Pasted Images Inline in Rows" in Customize & Templates to view thumbnails directly inside rows.' },
            { module: 'Lateral Movement', field: 'Executive Attack Map & Slide PNG', example: 'Attack Flow (L→R) + Export Slide PNG', desc: 'Boardroom-ready blast-radius map with compromised host KPIs, chronological numbered hops, interactive Attack Narrative drawer, and 1-click Slide PNG export.' },
            { module: 'Timeline', field: 'Killchain & Notes / ATT&CK', example: 'Exploitation • T1059.001', desc: 'Lockheed Martin Cyber Kill Chain phase and MITRE ATT&CK technique IDs for adversary lifecycle tracking.' },
            { module: 'Investigated Systems', field: 'Verdict & First Compromise', example: 'Infected • 2026-11-28 22:41:09', desc: 'Host triage classification (`Infected`, `Accessed`, `Commodity`, `Clean`) and Patient-Zero compromise timestamp.' },
            { module: 'Malware / Tools', field: 'Hash (MD5/SHA1/SHA256) & VT', example: '9f86d081884c7d65... (SHA-256)', desc: 'Cryptographic file digest used for EDR hunting, VirusTotal reputation checks, MISP export, and automatic Merge deduplication.' },
            { module: 'Compromised Accounts', field: 'Account, Domain, SID & Privileges', example: 'CORP\\adm_jchen • S-1-5-21-...-512', desc: 'Tracks compromised identities, immutable Windows SIDs, and privilege blast radius (Standard User vs Domain Admin).' },
            { module: 'Network Indicators', field: 'IP, Domain, Port & Context', example: '198.51.100.42:8443 (C2 Beacon)', desc: 'C2 infrastructure, phishing domains, and egress flows for firewall blocking and threat intel sharing.' },
            { module: 'Exfiltration', field: 'Staging System & Exfiltrated To', example: 'FILE-SRV-02 -> drop.cloud-sync.io', desc: 'Documents internal archive staging hosts, archive filenames/byte sizes, and external exfiltration endpoints.' },
            { module: 'Systems', field: 'Hostname, IP, Role & OS', example: 'DC01-PROD • 10.20.1.10 • Server', desc: 'Master asset inventory feeding autocomplete dropdowns and device icons across all SIR tabs.' },
            { module: 'Action Items', field: 'Category, Task, Status & Assignee', example: 'Analysis • Pull MFT from DC01 • In Progress', desc: 'Tracks IR team deliverables, containment requests, and forensic workstream ownership.' },
            { module: 'All Modules', field: 'record_id, created_by, sync_status', example: '019377a4-... • DANA • draft/merged', desc: 'Multiplayer v8 metadata: time-ordered UUIDv7, Analyst Name & Color Badge, ISO-8601 UTC update timestamp, and staging state.' }
        ]
    };

    function esc(str) {
        if (!str) return '';
        return String(str)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;');
    }

    window.setHelpLanguage = function (lang) {
        window.auroraDocLang = lang === 'en' ? 'en' : 'he';
        try { localStorage.setItem('aurora_doc_lang', window.auroraDocLang); } catch (_) {}
        var host = document.getElementById('custom-view-host');
        if (host && active_module_id === 'help_guide') {
            renderBuiltInHelpPage(host);
        }
        if (typeof showAuroraToast === 'function') {
            showAuroraToast(window.auroraDocLang === 'he' ? 'שפת העזרה והמדריך הוחלפה לעברית' : 'Documentation language switched to English');
        }
    };

    window.setHelpSection = function (sec) {
        _activeSection = sec || 'all';
        var host = document.getElementById('custom-view-host');
        if (host) renderBuiltInHelpPage(host);
    };

    window.filterHelpGlossary = function (q) {
        _glossaryQuery = String(q || '');
        var tbody = document.getElementById('help-glossary-tbody');
        if (tbody) tbody.innerHTML = buildGlossaryRowsHtml();
    };

    function buildGlossaryRowsHtml() {
        var lang = window.auroraDocLang === 'en' ? 'en' : 'he';
        var rows = GLOSSARY_DATA[lang];
        var q = _glossaryQuery.trim().toLowerCase();
        var filtered = rows.filter(function (r) {
            if (!q) return true;
            return (r.module + ' ' + r.field + ' ' + r.example + ' ' + r.desc).toLowerCase().indexOf(q) !== -1;
        });
        if (filtered.length === 0) {
            var emptyText = lang === 'he'
                ? ('לא נמצאו שדות התואמים לחיפוש "' + esc(_glossaryQuery) + '"')
                : ('No glossary fields match "' + esc(_glossaryQuery) + '"');
            return '<tr><td colspan="4" style="text-align:center;color:var(--text-tertiary);padding:18px;">' + emptyText + '</td></tr>';
        }
        return filtered.map(function (r) {
            return '<tr>' +
                '<td><span class="hig-pill hig-pill-blue">' + esc(r.module) + '</span></td>' +
                '<td style="font-weight:600;"><span class="ltr-inline">' + esc(r.field) + '</span></td>' +
                '<td><span class="mono-cell ltr-inline">' + esc(r.example) + '</span></td>' +
                '<td style="color:var(--text-secondary);">' + esc(r.desc) + '</td>' +
                '</tr>';
        }).join('');
    }

    function renderHebrewHelp(showMultiplayer, showAI, showGlossary, showShortcuts) {
        var html = '<div class="help-page-wrap rtl-doc" dir="rtl">' +
            '<div class="help-hero">' +
            '  <div>' +
            '    <div style="display:flex;align-items:center;margin-bottom:8px;">' +
            '      <span class="hig-pill hig-pill-blue" style="margin-left:6px;">תיעוד מובנה 100% אופליין</span>' +
            '      <span class="hig-pill hig-pill-green">מותאם לרשתות סגורות (Air-Gap)</span>' +
            '    </div>' +
            '    <h2 style="margin:0 0 6px;font-size:22px;letter-spacing:-0.01em;">SOC Incident Response (SIR) — מדריך למשתמש ופק"ל תגובה לאירועי סייבר</h2>' +
            '    <p style="margin:0;color:var(--text-secondary);max-width:680px;">מדריך מלא לעבודת צוות אנליסטים במקביל ללא נעילת קבצים, חילוץ אוטומטי של ממצאים פורנזיים באמצעות מודל שפה מקומי (LLM), מילון שדות DFIR וקיצורי מקלדת.</p>' +
            '  </div>' +
            '  <div style="display:flex;flex-direction:column;align-items:flex-end;">' +
            '    <div class="hig-segmented" style="margin-bottom:8px;" dir="ltr">' +
            '      <button type="button" class="hig-seg-btn active" onclick="setHelpLanguage(\'he\')">עברית (HE)</button>' +
            '      <button type="button" class="hig-seg-btn" onclick="setHelpLanguage(\'en\')">English (EN)</button>' +
            '    </div>' +
            '    <div style="display:flex;">' +
            '      <button type="button" class="hig-btn" style="margin-left:8px;" onclick="openAddAnalystModal()">+ הוסף אנליסט</button>' +
            '      <button type="button" class="hig-btn hig-btn-primary" onclick="openPastePayloadModal()">נסה חילוץ ממצאים חכם</button>' +
            '    </div>' +
            '  </div>' +
            '</div>' +

            '<div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:6px;flex-wrap:wrap;">' +
            '  <div class="hig-segmented">' +
            '    <button type="button" class="hig-seg-btn ' + (_activeSection === 'all' ? 'active' : '') + '" onclick="setHelpSection(\'all\')">כל הפרקים</button>' +
            '    <button type="button" class="hig-seg-btn ' + (_activeSection === 'multiplayer' ? 'active' : '') + '" onclick="setHelpSection(\'multiplayer\')">1. עבודת צוות ומיזוג</button>' +
            '    <button type="button" class="hig-seg-btn ' + (_activeSection === 'ai' ? 'active' : '') + '" onclick="setHelpSection(\'ai\')">2. חילוץ חכם (AI)</button>' +
            '    <button type="button" class="hig-seg-btn ' + (_activeSection === 'glossary' ? 'active' : '') + '" onclick="setHelpSection(\'glossary\')">3. מילון מונחי DFIR</button>' +
            '    <button type="button" class="hig-seg-btn ' + (_activeSection === 'shortcuts' ? 'active' : '') + '" onclick="setHelpSection(\'shortcuts\')">4. קיצורי מקלדת</button>' +
            '  </div>' +
            '  <button type="button" class="hig-btn" onclick="selectModule(\'timeline\')">חזרה לטבלאות החקירה ←</button>' +
            '</div>' +

            '<div class="help-cards-grid">';

        if (showMultiplayer) {
            html += '<div class="help-doc-card">' +
                '<div style="margin-bottom:8px;"><span class="hig-pill hig-pill-blue">1 • עבודת צוות במקביל (Multiplayer)</span></div>' +
                '<h3>לשוניות אנליסטים אישיות וסנכרון WAL ללא נעילות</h3>' +
                '<p>מערכת SOC Incident Response (SIR) מבטלת את נעילת הקובץ הבודד ומאפשרת למספר חוקרי DFIR לעבוד בו-זמנית על כונן רשת משותף באמצעות קובצי רסיסים אישיים (<code>case_data/analysts/&lt;analyst_id&gt;.json</code>) ומצב SQLite WAL (<code>PRAGMA journal_mode=WAL; busy_timeout=5000;</code>).</p>' +
                '<ol style="margin:8px 0 0;color:var(--text-secondary);line-height:1.7;">' +
                '  <li><strong>יצירת פרופיל אנליסט:</strong> לחצו על <strong>+ Add Analyst</strong> בסרגל העבודה העליון, הזינו שם וכינוי קצר (למשל <code>DANA</code>) ובחרו צבע זיהוי אישי.</li>' +
                '  <li><strong>עבודה חופשית בטיוטה מבודדת:</strong> בתוך הלשונית האישית שלכם (למשל <code>[Analyst: Dana]</code>) ניתן להוסיף, לערוך ולייבא ממצאים בחופשיות מבלי לנעול או לזהם את התיק הראשי. רשומות ה-Master מוצגות לקריאה וייחוס, והשינויים שלכם מסומנים כתגית <span class="hig-pill hig-pill-amber">Draft</span>.</li>' +
                '  <li><strong>בדיקת התנגשויות ומיזוג ל-Master:</strong> לחצו על <strong>Merge to Master (N)</strong> (או <code>Ctrl+M</code>) לפתיחת מסך השוואה המציג שינויים בשדות ומזהה אוטומטית כפילויות של Hashes, כתובות IP או חותמות זמן זהות — עם בחירה בין <em>עדכון רשומה קיימת (Update Existing)</em>, <em>שמירת שתי הרשומות (Keep Both)</em> או <em>דילוג (Skip)</em>.</li>' +
                '</ol>' +
                '</div>';
        }

        if (showAI) {
            html += '<div class="help-doc-card">' +
                '<div style="margin-bottom:8px;"><span class="hig-pill hig-pill-purple">2 • חילוץ ממצאים באמצעות AI מקומי</span></div>' +
                '<h3>הדבקת לוגים גולמיים (Paste Payload) וניתוב אוטומטי לטבלאות</h3>' +
                '<p>המערכת מנתחת טקסט פורנזי גולמי וממיינת אותו אוטומטית ל-5 טבלאות היעד של SIR ללא שליחת מידע רגיש לענן חיצוני.</p>' +
                '<ul style="margin:8px 0 0;color:var(--text-secondary);line-height:1.7;">' +
                '  <li><strong>פורמטים נתמכים:</strong> אירועי Windows EVTX / Sysmon XML (כגון מזהים 1, 3, 11, 22, 4624, 4688, 7045), פקודות PowerShell מקודדות, עצי תהליכים מ-EDR, התראות SIEM, כותרות דוא"ל (Email Headers), לוגי Firewall ורשימות IOC מנוטרלות (<code>[.]</code> / <code>hxxps</code>).</li>' +
                '  <li><strong>הגדרת חיבור למודל (AI Settings):</strong> לחצו על <strong>AI Settings</strong> בסרגל העליון ובחרו תבנית מוכנה עבור <strong>Ollama</strong> (<code>http://localhost:11434/v1</code>), <strong>LM Studio</strong>, <strong>Open WebUI</strong>, <strong>vLLM</strong> או <strong>Gemini API</strong>, ולחצו על <strong>Test Connection</strong> לבדיקת זמינות וזמן תגובה. גם ללא שרת פעיל ניתן ללחוץ על <strong>Instant Offline Parse</strong> לפענוח היוריסטי מיידי!</li>' +
                '  <li><strong>בקרת אנליסט לפני שמירה (Human-in-the-Loop):</strong> הקישו <code>Ctrl+Shift+V</code>, הפעילו חילוץ, סמנו/בטלו פריטים או ערכו שדות ישירות בכרטיסי התצוגה המקדימה, ולחצו <strong>Add to Workspace</strong>.</li>' +
                '</ul>' +
                '</div>';
        }

        if (showShortcuts) {
            html += '<div class="help-doc-card full">' +
                '<div style="margin-bottom:8px;"><span class="hig-pill hig-pill-teal">4 • קיצורי מקלדת</span></div>' +
                '<h3>קיצורי דרך למהירות תגובה מבצעית</h3>' +
                '<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:10px;margin-top:10px;">' +
                '  <div class="diff-pane" style="display:flex;justify-content:space-between;align-items:center;"><span>חיפוש גלובלי בכל טבלאות התיק</span><span class="hig-kbd">Ctrl+K / ⌘K</span></div>' +
                '  <div class="diff-pane" style="display:flex;justify-content:space-between;align-items:center;"><span>הדבקת לוגים וחילוץ חכם (Paste Payload)</span><span class="hig-kbd">Ctrl+Shift+V</span></div>' +
                '  <div class="diff-pane" style="display:flex;justify-content:space-between;align-items:center;"><span>מיזוג ממצאים לתיק הראשי (Merge Work)</span><span class="hig-kbd">Ctrl+M / ⌘M</span></div>' +
                '  <div class="diff-pane" style="display:flex;justify-content:space-between;align-items:center;"><span>הוספת לשונית אנליסט חדשה</span><span class="hig-kbd">Ctrl+Shift+A</span></div>' +
                '  <div class="diff-pane" style="display:flex;justify-content:space-between;align-items:center;"><span>שמירת תיק / רסיס עבודה אישי</span><span class="hig-kbd">Ctrl+S / ⌘S</span></div>' +
                '  <div class="diff-pane" style="display:flex;justify-content:space-between;align-items:center;"><span>קיפול / הרחבת סרגל הניווט הצידי</span><span class="hig-kbd">Ctrl+B / ⌘B</span></div>' +
                '  <div class="diff-pane" style="display:flex;justify-content:space-between;align-items:center;"><span>הפעלה / כיבוי בועיות הסבר בריחוף (Hints)</span><span class="hig-kbd">Ctrl+Shift+H</span></div>' +
                '  <div class="diff-pane" style="display:flex;justify-content:space-between;align-items:center;"><span>פתיחת עמוד העזרה והמדריך</span><span class="hig-kbd">F1 / Ctrl+/</span></div>' +
                '</div>' +
                '</div>';
        }

        if (showGlossary) {
            html += '<div class="help-doc-card full">' +
                '<div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:12px;flex-wrap:wrap;">' +
                '  <div>' +
                '    <span class="hig-pill hig-pill-amber" style="margin-bottom:6px;">3 • מילון מונחי DFIR וסכמת השדות של SIR</span>' +
                '    <h3 style="margin:4px 0 0;">פירוש כלל הלשוניות, העמודות והשדות הפורנזיים במערכת</h3>' +
                '  </div>' +
                '  <input class="hig-input" style="width:270px;" placeholder="סינון מונחים או שדות…" value="' + esc(_glossaryQuery) + '" oninput="filterHelpGlossary(this.value)">' +
                '</div>' +
                '<table class="glossary-table">' +
                '  <thead><tr><th style="width:190px;">לשונית ב-SIR</th><th style="width:210px;">שם השדה</th><th style="width:230px;">דוגמה</th><th>מטרה ומשמעות בחקירת DFIR</th></tr></thead>' +
                '  <tbody id="help-glossary-tbody">' + buildGlossaryRowsHtml() + '</tbody>' +
                '</table>' +
                '</div>';
        }

        html += '</div></div>';
        return html;
    }

    function renderEnglishHelp(showMultiplayer, showAI, showGlossary, showShortcuts) {
        var html = '<div class="help-page-wrap" dir="ltr">' +
            '<div class="help-hero">' +
            '  <div>' +
            '    <div style="display:flex;align-items:center;margin-bottom:8px;">' +
            '      <span class="hig-pill hig-pill-blue" style="margin-right:6px;">100% Offline Documentation</span>' +
            '      <span class="hig-pill hig-pill-green">Air-Gap Ready</span>' +
            '    </div>' +
            '    <h2 style="margin:0 0 6px;font-size:22px;letter-spacing:-0.02em;">SOC Incident Response (SIR) — Field Guide &amp; Playbook</h2>' +
            '    <p style="margin:0;color:var(--text-secondary);max-width:650px;">Reference documentation for conflict-free multi-analyst workspaces, local LLM artifact ingestion, DFIR schema conventions, and keyboard accelerators.</p>' +
            '  </div>' +
            '  <div style="display:flex;flex-direction:column;align-items:flex-end;">' +
            '    <div class="hig-segmented" style="margin-bottom:8px;">' +
            '      <button type="button" class="hig-seg-btn" onclick="setHelpLanguage(\'he\')">עברית (HE)</button>' +
            '      <button type="button" class="hig-seg-btn active" onclick="setHelpLanguage(\'en\')">English (EN)</button>' +
            '    </div>' +
            '    <div style="display:flex;">' +
            '      <button type="button" class="hig-btn" style="margin-right:8px;" onclick="openAddAnalystModal()">+ Add Analyst</button>' +
            '      <button type="button" class="hig-btn hig-btn-primary" onclick="openPastePayloadModal()">Try Paste Payload</button>' +
            '    </div>' +
            '  </div>' +
            '</div>' +

            '<div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:6px;flex-wrap:wrap;">' +
            '  <div class="hig-segmented">' +
            '    <button type="button" class="hig-seg-btn ' + (_activeSection === 'all' ? 'active' : '') + '" onclick="setHelpSection(\'all\')">All Sections</button>' +
            '    <button type="button" class="hig-seg-btn ' + (_activeSection === 'multiplayer' ? 'active' : '') + '" onclick="setHelpSection(\'multiplayer\')">1. Multiplayer &amp; Merge</button>' +
            '    <button type="button" class="hig-seg-btn ' + (_activeSection === 'ai' ? 'active' : '') + '" onclick="setHelpSection(\'ai\')">2. AI Payload Extraction</button>' +
            '    <button type="button" class="hig-seg-btn ' + (_activeSection === 'glossary' ? 'active' : '') + '" onclick="setHelpSection(\'glossary\')">3. DFIR Glossary</button>' +
            '    <button type="button" class="hig-seg-btn ' + (_activeSection === 'shortcuts' ? 'active' : '') + '" onclick="setHelpSection(\'shortcuts\')">4. Shortcuts</button>' +
            '  </div>' +
            '  <button type="button" class="hig-btn" onclick="selectModule(\'timeline\')">→ Back to Investigation Grids</button>' +
            '</div>' +

            '<div class="help-cards-grid">';

        if (showMultiplayer) {
            html += '<div class="help-doc-card">' +
                '<div style="margin-bottom:8px;"><span class="hig-pill hig-pill-blue">1 • Multiplayer Workflow</span></div>' +
                '<h3>Conflict-Free Analyst Tabs &amp; WAL Sync</h3>' +
                '<p>SOC Incident Response (SIR) replaces legacy single-file locks with per-analyst non-locking delta shards (<code>case_data/analysts/&lt;analyst_id&gt;.json</code>) and SQLite WAL mode (<code>PRAGMA journal_mode=WAL; busy_timeout=5000;</code>).</p>' +
                '<ol style="padding-left:18px;margin:8px 0 0;color:var(--text-secondary);line-height:1.65;">' +
                '  <li><strong>Create Your Profile:</strong> Click <strong>+ Add Analyst</strong> in the workspace bar, enter your name/callsign (e.g., <code>DANA</code>), and pick a badge color.</li>' +
                '  <li><strong>Stage Without Locking:</strong> Work freely in <code>[Analyst: Dana]</code>. Master Case records remain visible for reference while your additions and edits stay isolated as <span class="hig-pill hig-pill-amber">Draft</span>.</li>' +
                '  <li><strong>Review &amp; Merge:</strong> Click <strong>Merge to Master (N)</strong> (<code>Ctrl/Cmd+M</code>) to inspect field diffs and resolve duplicate hashes, IPs, or timestamps using <em>Update Existing</em>, <em>Keep Both</em>, or <em>Skip</em>.</li>' +
                '</ol>' +
                '</div>';
        }

        if (showAI) {
            html += '<div class="help-doc-card">' +
                '<div style="margin-bottom:8px;"><span class="hig-pill hig-pill-purple">2 • Local AI Extraction</span></div>' +
                '<h3>Air-Gapped LLM &amp; Paste Payload Ingestion</h3>' +
                '<p>Route unstructured forensic telemetry directly into Timeline, Systems, Accounts, Malware, and Network Indicators without cloud exposure.</p>' +
                '<ul style="padding-left:18px;margin:8px 0 0;color:var(--text-secondary);line-height:1.65;">' +
                '  <li><strong>Supported Formats:</strong> Raw Windows EVTX/Sysmon XML (EventIDs 1, 3, 11, 22, 4624, 4688, 7045), PowerShell scripts, EDR process trees, SIEM alerts, email headers, firewall flows, and defanged IOC lists.</li>' +
                '  <li><strong>Connecting Models:</strong> Open <strong>AI Settings</strong> and choose <strong>Ollama</strong> (<code>http://localhost:11434/v1</code>), <strong>LM Studio</strong> (<code>:1234/v1</code>), <strong>Open WebUI</strong>, <strong>vLLM</strong>, or <strong>Gemini API</strong>, then click <strong>Test Connection</strong>.</li>' +
                '  <li><strong>Human-in-the-Loop Staging:</strong> Press <code>Ctrl/Cmd+Shift+V</code>, extract entities, tweak fields inline in the preview cards, and click <strong>Add to My Workspace</strong>.</li>' +
                '</ul>' +
                '</div>';
        }

        if (showShortcuts) {
            html += '<div class="help-doc-card full">' +
                '<div style="margin-bottom:8px;"><span class="hig-pill hig-pill-teal">4 • Keyboard Accelerators</span></div>' +
                '<h3>Responder Speed Shortcuts</h3>' +
                '<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:10px;margin-top:10px;">' +
                '  <div class="diff-pane" style="display:flex;justify-content:space-between;align-items:center;"><span>Global Spotlight Search</span><span class="hig-kbd">⌘K / Ctrl+K</span></div>' +
                '  <div class="diff-pane" style="display:flex;justify-content:space-between;align-items:center;"><span>Paste Payload (AI Extract)</span><span class="hig-kbd">⇧⌘V / Ctrl+Shift+V</span></div>' +
                '  <div class="diff-pane" style="display:flex;justify-content:space-between;align-items:center;"><span>Merge Work to Master</span><span class="hig-kbd">⌘M / Ctrl+M</span></div>' +
                '  <div class="diff-pane" style="display:flex;justify-content:space-between;align-items:center;"><span>Add Analyst Workspace</span><span class="hig-kbd">⇧⌘A / Ctrl+Shift+A</span></div>' +
                '  <div class="diff-pane" style="display:flex;justify-content:space-between;align-items:center;"><span>Save Case / Workspace Shard</span><span class="hig-kbd">⌘S / Ctrl+S</span></div>' +
                '  <div class="diff-pane" style="display:flex;justify-content:space-between;align-items:center;"><span>Collapse / Expand Sidebar</span><span class="hig-kbd">⌘B / Ctrl+B</span></div>' +
                '  <div class="diff-pane" style="display:flex;justify-content:space-between;align-items:center;"><span>Toggle Hover Hints On/Off</span><span class="hig-kbd">⇧⌘H / Ctrl+Shift+H</span></div>' +
                '  <div class="diff-pane" style="display:flex;justify-content:space-between;align-items:center;"><span>Open Help &amp; Playbook</span><span class="hig-kbd">F1 / Ctrl+/</span></div>' +
                '</div>' +
                '</div>';
        }

        if (showGlossary) {
            html += '<div class="help-doc-card full">' +
                '<div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:12px;flex-wrap:wrap;">' +
                '  <div>' +
                '    <span class="hig-pill hig-pill-amber" style="margin-bottom:6px;">3 • DFIR Field Glossary &amp; SIR Schema</span>' +
                '    <h3 style="margin:4px 0 0;">SIR Native Tables &amp; Forensic Field Definitions</h3>' +
                '  </div>' +
                '  <input class="hig-input" style="width:260px;" placeholder="Filter glossary fields…" value="' + esc(_glossaryQuery) + '" oninput="filterHelpGlossary(this.value)">' +
                '</div>' +
                '<table class="glossary-table">' +
                '  <thead><tr><th style="width:160px;">SIR Tab</th><th style="width:220px;">Field</th><th style="width:230px;">Example Value</th><th>DFIR Purpose &amp; Investigation Significance</th></tr></thead>' +
                '  <tbody id="help-glossary-tbody">' + buildGlossaryRowsHtml() + '</tbody>' +
                '</table>' +
                '</div>';
        }

        html += '</div></div>';
        return html;
    }

    window.renderBuiltInHelpPage = function (container) {
        if (!container) return;
        var showMultiplayer = _activeSection === 'all' || _activeSection === 'multiplayer';
        var showAI = _activeSection === 'all' || _activeSection === 'ai';
        var showGlossary = _activeSection === 'all' || _activeSection === 'glossary';
        var showShortcuts = _activeSection === 'all' || _activeSection === 'shortcuts';

        if (window.auroraDocLang === 'en') {
            container.innerHTML = renderEnglishHelp(showMultiplayer, showAI, showGlossary, showShortcuts);
        } else {
            container.innerHTML = renderHebrewHelp(showMultiplayer, showAI, showGlossary, showShortcuts);
        }
    };
})();
