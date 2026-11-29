/**
 * Aurora IR — Contextual macOS Popover Tooltip Engine (`<InfoTooltip />`)
 *
 * Delay-tuned (300ms) hover popover across toolbar buttons, workspace tabs,
 * filter pills, sidebar modules, and every w2ui column header.
 */

(function () {
    'use strict';

    var HOVER_DELAY_MS = 300;
    var _hintsEnabled = true;
    var _hoverTimer = null;
    var _currentAnchor = null;

    var TOOLTIP_DICTIONARY = {
        /* Toolbar & Workspace Controls */
        btn_toggle_sidebar: {
            title: 'Collapse / Expand Sidebar',
            tag: '⌘B / Ctrl+B',
            desc: 'Toggles the left navigation rail to maximize horizontal table space for wide forensic timelines.',
            example: 'Shortcut: Ctrl+B (or Cmd+B)',
            why: 'Gives full-bleed visibility when triaging long PowerShell command lines and file paths.'
        },
        btn_file_menu: {
            title: 'Case File & Engagement Actions',
            tag: 'File',
            desc: 'Create a new case, open existing .fox / .aur / .sqlite cases (auto-migrating v1–v7), or configure MISP & VirusTotal.',
            example: 'INC-2026-001.fox + case_data/analysts/*.json',
            why: 'Keeps case metadata, external threat intel keys, and storage paths organized in one menu.'
        },
        wal_sync_pill: {
            title: 'WAL & Non-Locking Shard Sync',
            tag: 'Multiplayer',
            desc: 'Indicates conflict-free persistence via atomic Write-Ahead Logging (WAL) and per-analyst delta shards.',
            example: 'PRAGMA journal_mode=WAL; busy_timeout=5000;',
            why: 'Multiple responders can investigate simultaneously over SMB/shared drives without corrupting or locking the case.'
        },
        global_search: {
            title: 'Global Case Spotlight Search',
            tag: '⌘K / Ctrl+K',
            desc: 'Instantly searches every Timeline event, Host, Account, Hash, IP, and Note in the active workspace.',
            example: '185.220.101.42  or  svc_backup  or  T1059',
            why: 'Pivots across all 12 DFIR modules in milliseconds during live incident triage.'
        },
        btn_paste_payload: {
            title: 'Paste Payload (AI Auto-Extractor)',
            tag: '⇧⌘V',
            desc: 'Parses raw EVTX XML, Sysmon logs, PowerShell scripts, EDR trees, or IOC dumps into structured Aurora tables.',
            example: '<Event><System><EventID>1</EventID>...</Event>',
            why: 'Eliminates manual copy-paste errors while keeping an analyst-in-the-loop staging preview.'
        },
        btn_merge_work: {
            title: 'Merge Work to Master Case',
            tag: '⌘M / Ctrl+M',
            desc: 'Opens a side-by-side diff & duplicate-IOC detector to commit your personal draft findings into Master.',
            example: 'Merge Work (4) → Keep Both | Update Existing | Skip',
            why: 'Prevents duplicate hashes/IPs and preserves clean audit attribution (Added by Dana) on every finding.'
        },
        btn_ai_settings: {
            title: 'Local / Private LLM Connection Settings',
            tag: 'Air-Gap Ready',
            desc: 'Connects Aurora to Ollama, LM Studio, Open WebUI, or vLLM using any OpenAI-compatible API.',
            example: 'http://localhost:11434/v1 • llama3.1:8b',
            why: 'Keeps sensitive breach artifacts 100% on-premises without sending telemetry to public clouds.'
        },
        btn_hints_toggle: {
            title: 'Contextual DFIR Hover Hints',
            tag: 'UX Toggle',
            desc: 'Turns 300ms educational hover tooltips on or off across headers, buttons, and forensic fields.',
            example: 'Hints: On (Junior/Training) | Hints: Off (Veteran)',
            why: 'Makes every DFIR concept self-explanatory for newer analysts without cluttering senior workflows.'
        },
        tab_master: {
            title: 'Master Case Feed',
            tag: 'Single Source of Truth',
            desc: 'Displays verified findings merged by all analysts. Defaults to safe Read-Only Reference mode.',
            example: 'sync_status: "merged"',
            why: 'Protects the authoritative timeline and executive reporting feed from accidental unreviewed edits.'
        },
        tab_analyst: {
            title: 'Personal Analyst Workspace Tab',
            tag: 'Isolated Shard',
            desc: 'Your private staging sandbox layered over Master reference data. Edits save to your own shard file.',
            example: 'case_data/analysts/dana.json',
            why: 'Lets you freely add hypotheses, bulk CSV imports, and AI extractions without blocking teammates.'
        },
        btn_add_analyst: {
            title: 'Add Analyst Workspace Profile',
            tag: '⇧⌘A',
            desc: 'Creates a named responder profile with callsign and color badge, opening a dedicated workspace tab.',
            example: 'Dana Chen • DANA • #34C759',
            why: 'Ensures every Timeline event, IOC, and merge carries clear responder attribution.'
        },

        /* Column Headers Dictionary (Normalized by Caption Text) */
        'col:date/time (utc)': {
            title: 'Event Timestamp (UTC)',
            tag: 'Timeline',
            desc: 'Exact UTC date and time when the forensic activity occurred on the endpoint or network.',
            example: '2026-11-29 09:14:22',
            why: 'Strict UTC normalization prevents timezone skew when correlating firewall, cloud, and endpoint logs.'
        },
        'col:type': {
            title: 'Artifact / Record Category',
            tag: 'Classification',
            desc: 'Classifies the source or nature of the event, host, evidence, or task.',
            example: 'EventLog | Lateral Movement | Malware | C2 | Exfil',
            why: 'Drives color-coding on the Visual Timeline, Lateral Movement graph, and hourly Activity Plot.'
        },
        'col:event system': {
            title: 'Primary / Target Event System',
            tag: 'Host Pivot',
            desc: 'The host where the log or activity was recorded (or target of an inbound lateral connection).',
            example: 'FIN-SRV-04.corp.acme.org',
            why: 'Anchors timeline events to Systems inventory and builds nodes in the Lateral Movement graph.'
        },
        'col:⇄': {
            title: 'Connection / Pivot Direction',
            tag: 'Flow',
            desc: 'Indicates whether activity flowed outbound (->) from Event System to Remote System or inbound (<-).',
            example: '-> (Outbound C2/Pivot)  |  <- (Inbound Logon)',
            why: 'Determines arrow direction on the vis.js Lateral Movement attack path graph.'
        },
        'col:remote system': {
            title: 'Remote / Source / Destination System',
            tag: 'Lateral Pivot',
            desc: 'Counterparty host or external IP involved in lateral movement, C2, or data staging.',
            example: 'DC01-PROD  or  185.220.101.42',
            why: 'Reveals how the threat actor pivoted across network segments from initial access to domain dominance.'
        },
        'col:killchain': {
            title: 'Cyber Kill Chain Phase',
            tag: 'Lifecycle',
            desc: 'Maps the event to the intrusion lifecycle stage from Reconnaissance through Actions on Objectives.',
            example: 'Exploitation | Installation | C2 | Actions on Obj.',
            why: 'Helps incident commanders assess how far the adversary progressed and prioritize containment.'
        },
        'col:event summary / command': {
            title: 'Forensic Event Summary & Command Line',
            tag: 'Core Evidence',
            desc: 'Concise description of the observed artifact, process tree, or executed command parameters.',
            example: 'powershell.exe -nop -w hidden -enc SQBFAFgA...',
            why: 'Captures the exact technical evidence needed for root-cause analysis and stakeholder reporting.'
        },
        'col:notes / att&ck': {
            title: 'Analyst Notes & MITRE ATT&CK Mapping',
            tag: 'Context',
            desc: 'Supplemental investigative notes, log EventIDs, user context, and MITRE ATT&CK technique IDs.',
            example: 'T1059.001 PowerShell • EventID 4688 • CORP\\svc_backup',
            why: 'Maps raw artifacts to standardized adversary TTPs for threat hunting and detection engineering.'
        },
        'col:visual': {
            title: 'Include in Visual Timeline & Graph',
            tag: 'Visualization',
            desc: 'When checked, plots this high-signal event on the Visual Timeline and Lateral Movement network diagram.',
            example: '☑ Checked for key attacker milestones',
            why: 'Filters out noisy background events so executive & briefing diagrams stay crisp and readable.'
        },
        'col:followup': {
            title: 'Requires Investigative Follow-Up',
            tag: 'Triage Flag',
            desc: 'Flags an unverified lead, suspicious binary, or pivot host that needs deeper forensic analysis.',
            example: '☑ Filterable via "Follow-up ★" pill in workspace bar',
            why: 'Prevents critical open threads from being forgotten during high-tempo incident response shifts.'
        },
        'col:attribution': {
            title: 'Threat / Actor / Responder Attribution',
            tag: 'Attribution',
            desc: 'Tags the intrusion cluster, sub-campaign, or analyst callsign associated with the indicator.',
            example: 'UNC-Cluster-A  or  DANA',
            why: 'Distinguishes multiple concurrent threat actors, red-team noise, or analyst workstreams.'
        },
        'col:workspace sync': {
            title: 'Multiplayer Sync Status & Author Badge',
            tag: 'WAL / Shard',
            desc: 'Shows whether the record is a personal unmerged Draft/Edit or committed to Master, plus author badge.',
            example: '[Draft] ● DANA   or   [Merged] ● ALEX',
            why: 'Provides instant provenance and ensures draft findings are reviewed before entering Master.'
        },
        'col:verdict': {
            title: 'Forensic Compromise Verdict',
            tag: 'Host Triage',
            desc: 'Current evidentiary determination for an investigated endpoint or server.',
            example: 'Infected | Accessed | Commodity | Clean',
            why: 'Drives containment & eradication scope (e.g., isolating Infected hosts vs resetting Accessed credentials).'
        },
        'col:first compromise': {
            title: 'Earliest Confirmed Compromise (UTC)',
            tag: 'Patient Zero',
            desc: 'Timestamp of the earliest malicious artifact or unauthorized logon identified on this system.',
            example: '2026-11-28 22:41:09',
            why: 'Establishes dwell time and identifies Patient Zero vs downstream lateral targets.'
        },
        'col:hash (md5/sha1/sha256)': {
            title: 'Cryptographic File Hash',
            tag: 'IOC',
            desc: 'Hexadecimal MD5 (32), SHA-1 (40), or SHA-256 (64) digest of the binary, script, or archive.',
            example: '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f',
            why: 'Enables exact binary matching across EDR fleet sweeps, VirusTotal lookups, MISP sharing, and Merge deduplication.'
        },
        'col:vt': {
            title: 'VirusTotal Reputation Status',
            tag: 'Threat Intel',
            desc: 'Shows whether the file hash matched known detections on VirusTotal (Right-click → Check VirusTotal).',
            example: 'Malicious | Clean | No results on VT',
            why: 'Quickly separates known commodity malware from novel/custom threat actor tooling.'
        },
        'col:sid': {
            title: 'Windows Security Identifier (SID)',
            tag: 'Identity',
            desc: 'Immutable Active Directory or local Windows identifier for the user or service account.',
            example: 'S-1-5-21-384920192-190283741-884726115-512',
            why: 'Uniquely tracks accounts even if the threat actor renames an account (RID -500/-512 reveals built-in admins).'
        },
        'col:privileges': {
            title: 'Account Privilege Tier',
            tag: 'Blast Radius',
            desc: 'Highest privilege level held by the compromised account.',
            example: 'Domain Admin | SYSTEM | Backup Operator | Standard User',
            why: 'Determines blast radius—Domain Admin compromise requires KRBTGT double-reset rather than single password reset.'
        },
        'col:ip address': {
            title: 'Network IPv4 / IPv6 Indicator',
            tag: 'Network IOC',
            desc: 'External C2 server, attacker VPN/VPS exit node, or internal host IP address.',
            example: '185.220.101.42',
            why: 'Used for firewall egress blocking, proxy/NetFlow retro-hunting, and automatic duplicate IOC flagging.'
        },
        'col:domain / fqdn': {
            title: 'Domain Name / FQDN Indicator',
            tag: 'Network IOC',
            desc: 'Fully qualified domain name queried via DNS or contacted over HTTP/TLS.',
            example: 'cdn-update-telemetry.net',
            why: 'Supports DNS sinkholing, passive DNS pivoting, and TLS SNI hunting.'
        },
        'col:port': {
            title: 'TCP / UDP Port',
            tag: 'Transport',
            desc: 'Destination or listening network port associated with the indicator.',
            example: '443 | 8443 | 445 | 3389',
            why: 'Highlights non-standard C2 ports (e.g., 8443/4444) or SMB/RDP lateral movement channels.'
        },
        'col:staging system': {
            title: 'Data Staging Host',
            tag: 'Exfiltration',
            desc: 'Internal system where stolen files were collected and compressed (e.g., 7z/RAR) prior to exfiltration.',
            example: 'FILE-SRV-02',
            why: 'Reveals staging directories and archive artifacts critical for assessing regulatory data-breach scope.'
        },
        'col:exfiltrated to': {
            title: 'Exfiltration Destination',
            tag: 'Data Loss',
            desc: 'External cloud storage, SFTP/MEGA endpoint, or C2 server that received exfiltrated data.',
            example: 'drop.cloud-sync-storage.io',
            why: 'Required for legal/privacy impact assessment, takedown requests, and egress volume calculation.'
        }
    };

    function esc(str) {
        if (!str) return '';
        return String(str)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;');
    }

    function updateHintsButtonUI() {
        var btn = document.getElementById('btn-hints-toggle');
        if (!btn) return;
        btn.innerHTML = '<span style="color:' + (_hintsEnabled ? 'var(--accent-blue)' : 'var(--text-tertiary)') + ';">●</span> Hints: ' + (_hintsEnabled ? 'On' : 'Off');
    }

    window.toggleHintsEnabled = function () {
        _hintsEnabled = !_hintsEnabled;
        try { localStorage.setItem('aurora_hints_enabled', _hintsEnabled ? '1' : '0'); } catch (_) {}
        if (!_hintsEnabled) hideInfoTooltip();
        updateHintsButtonUI();
        if (typeof showAuroraToast === 'function') {
            showAuroraToast('Contextual Hover Hints turned ' + (_hintsEnabled ? 'On' : 'Off'));
        }
    };

    function hideInfoTooltip() {
        if (_hoverTimer) {
            clearTimeout(_hoverTimer);
            _hoverTimer = null;
        }
        _currentAnchor = null;
        var el = document.getElementById('aurora-info-tooltip');
        if (el) el.classList.remove('visible');
    }

    var TOOLTIP_DICTIONARY_HE = {
        btn_toggle_sidebar: {
            title: 'קיפול / פתיחת סרגל הצד',
            tag: 'Ctrl+B',
            desc: 'מסתיר או מציג את תפריט הצד כדי לפנות שטח מסך מירבי לטבלאות ציר הזמן.',
            example: 'קיצור מקלדת: Ctrl+B',
            why: 'מאפשר קריאה נוחה של שורות פקודה ארוכות ונתיבי קבצים מלאים.'
        },
        btn_file_menu: {
            title: 'תפריט תיק וקובצי חקירה',
            tag: 'קובץ',
            desc: 'יצירת תיק חדש, פתיחת קובצי .fox / .aur / .sqlite קיימים (כולל המרה אוטומטית), או הגדרת MISP ו-VirusTotal.',
            example: 'INC-2026-001.fox + case_data/analysts/*.json',
            why: 'מרכז את הגדרות האירוע, מפתחות ה-API ונתיבי השמירה במקום אחד.'
        },
        wal_sync_pill: {
            title: 'סנכרון WAL ועבודה במקביל ללא נעילה',
            tag: 'Multiplayer',
            desc: 'מציין שמירה אטומית ללא נעילת קבצים באמצעות רסיסי עבודה אישיים לכל אנליסט.',
            example: 'PRAGMA journal_mode=WAL; busy_timeout=5000;',
            why: 'מאפשר למספר חוקרים לעבוד יחד על תיק משותף ברשת ללא דריסת נתונים.'
        },
        global_search: {
            title: 'חיפוש גלובלי בכל התיק',
            tag: 'Ctrl+K',
            desc: 'מחפש מיידית בכל אירועי ציר הזמן, השרתים, החשבונות, ה-Hashes וכתובות ה-IP.',
            example: '185.220.101.42  או  svc_backup  או  T1059',
            why: 'מאפשר קפיצה מהירה בין כלל 12 מודולי החקירה בלחיצה אחת.'
        },
        btn_paste_payload: {
            title: 'הדבקת ממצא לחילוץ אוטומטי (AI Extract)',
            tag: 'Ctrl+Shift+V',
            desc: 'מפענח לוגים גולמיים של EVTX/Sysmon, פקודות PowerShell, התראות EDR ורשימות IOC ישירות לטבלאות Aurora.',
            example: '<Event><System><EventID>1</EventID>...</Event>',
            why: 'חוסך העתקה ידנית ומונע שגיאות אנוש תוך שמירה על בקרת אנליסט מלאה לפני השמירה.'
        },
        btn_merge_work: {
            title: 'מיזוג עבודה לתיק הראשי (Merge to Master)',
            tag: 'Ctrl+M',
            desc: 'פותח חלונית השוואה וזיהוי כפילויות IOC לפני הכנסת הטיוטות האישיות שלך לתיק הראשי.',
            example: 'Merge Work (4) -> Update Existing | Keep Both | Skip',
            why: 'מונע כפילויות של Hashes/IP ושומר תיעוד מלא של החוקר שהוסיף כל ממצא.'
        },
        btn_ai_settings: {
            title: 'הגדרות חיבור למודל שפה (LLM)',
            tag: 'Air-Gap / Local',
            desc: 'חיבור Aurora לשרת מקומי או פרטי התואם לתקן OpenAI כגון Ollama, LM Studio, Open WebUI, vLLM או Gemini.',
            example: 'http://localhost:11434/v1 • llama3.1:8b',
            why: 'מאפשר להשאיר מידע חקירתי רגיש בתוך הרשת הפנימית של הארגון.'
        },
        btn_hints_toggle: {
            title: 'בועיות הסבר פורנזיות בריחוף',
            tag: 'עזרה חיה',
            desc: 'מפעיל או מכבה הסברים מקצועיים בריחוף של 300ms מעל כותרות עמודות וכפתורים.',
            example: 'Hints: On | Hints: Off',
            why: 'מסייע לאנליסטים להכיר כל שדה פורנזי מבלי להעמיס על הממשק.'
        },
        btn_help_top: {
            title: 'עזרה ומדריך DFIR מובנה (עברית / English)',
            tag: 'F1 / Ctrl+/',
            desc: 'פותח את המדריך המלא בעברית ובאנגלית לעבודת צוות, חיבור AI, מילון שדות וקיצורי מקלדת.',
            example: 'זמין 100% אופליין ללא חיבור לאינטרנט',
            why: 'נותן מענה מיידי לצוות התגובה בזמן אירוע אמת ברשת סגורה.'
        },
        tab_master: {
            title: 'תיק ראשי מאוחד (Master Case)',
            tag: 'מקור אמת יחיד',
            desc: 'מציג את כלל הממצאים שאומתו ומוזגו על ידי צוות החקירה. מוגן כברירת מחדל במצב קריאה בטוח.',
            example: 'sync_status: "merged"',
            why: 'מגן על ציר הזמן הרשמי של האירוע מפני שינויים אקראיים ללא בקרה.'
        },
        tab_analyst: {
            title: 'לשונית עבודה אישית לאנליסט',
            tag: 'סביבה מבודדת',
            desc: 'ארגז חול אישי מעל נתוני ה-Master. כל תוספת או עריכה נשמרת לקובץ רסיס נפרד משלך.',
            example: 'case_data/analysts/dana.json',
            why: 'מאפשר לעבוד במקביל לחוקרים אחרים ללא נעילות וללא דריסת ממצאים.'
        },
        btn_add_analyst: {
            title: 'הוספת פרופיל אנליסט חדש',
            tag: 'Ctrl+Shift+A',
            desc: 'יוצר פרופיל חוקר עם שם, כינוי ותג צבע, ופותח עבורו לשונית עבודה אישית.',
            example: 'Dana Chen • DANA • #34C759',
            why: 'מבטיח שיוך ברור (Attribution) של כל ממצא ואירוע לחוקר שתיעד אותו.'
        },
        'col:date/time (utc)': {
            title: 'חותמת זמן אירוע (UTC)',
            tag: 'ציר זמן',
            desc: 'התאריך והשעה המדויקים ב-UTC שבהם התרחשה הפעילות הפורנזית.',
            example: '2026-11-29 09:14:22',
            why: 'אחידות בזמן UTC מונעת פערי אזורי זמן בהצלבת לוגים משרתים, ענן וחומות אש.'
        },
        'col:killchain': {
            title: 'שלב בשרשרת התקיפה (Kill Chain)',
            tag: 'מחזור חיי תקיפה',
            desc: 'ממפה את האירוע לשלב התקיפה — החל מאיסוף מודיעין (Recon) ועד השגת מטרות (Actions on Obj).',
            example: 'Exploitation | Installation | C2 | Actions on Obj.',
            why: 'מסייע למנהל האירוע להבין באיזה שלב נמצא התוקף ולתעדף פעולות הכלה.'
        },
        'col:workspace sync': {
            title: 'סטטוס סנכרון ושיוך חוקר',
            tag: 'WAL / Shard',
            desc: 'מציג האם הרשומה היא טיוטה אישית (Draft) או מוזגה לתיק הראשי (Merged), לצד תג החוקר.',
            example: '[Draft] ● DANA   או   [Merged] ● ALEX',
            why: 'מספק שקיפות מלאה לגבי מקור הממצא ומצבו בתהליך הבקרה.'
        }
    };

    function showInfoTooltipFor(anchorEl, info, isRtl) {
        var el = document.getElementById('aurora-info-tooltip');
        if (!el || !info || !_hintsEnabled) return;

        el.classList.toggle('rtl-tip', !!isRtl);
        var whyLabel = isRtl ? 'למה זה חשוב בחקירה:' : 'Why it matters:';
        var exPrefix = isRtl ? 'דוגמה: ' : 'Ex: ';

        el.innerHTML =
            '<div class="it-title"><span>' + esc(info.title) + '</span>' + (info.tag ? '<span class="it-tag">' + esc(info.tag) + '</span>' : '') + '</div>' +
            '<div class="it-desc">' + esc(info.desc) + '</div>' +
            (info.example ? '<div class="it-example">' + exPrefix + esc(info.example) + '</div>' : '') +
            (info.why ? '<div class="it-why"><strong>' + whyLabel + '</strong> ' + esc(info.why) + '</div>' : '');

        var rect = anchorEl.getBoundingClientRect();
        el.classList.add('visible');

        var tipRect = el.getBoundingClientRect();
        var top = rect.bottom + 8;
        var left = rect.left + (rect.width / 2) - (tipRect.width / 2);

        if (left < 10) left = 10;
        if (left + tipRect.width > window.innerWidth - 10) {
            left = window.innerWidth - tipRect.width - 10;
        }
        if (top + tipRect.height > window.innerHeight - 10) {
            top = Math.max(10, rect.top - tipRect.height - 8);
        }

        el.style.top = Math.round(top) + 'px';
        el.style.left = Math.round(left) + 'px';
    }

    function resolveTooltipData(target) {
        if (!target || !target.closest) return null;
        var useHe = window.auroraDocLang === 'he';

        // 1. Explicit data-tooltip-key attribute
        var keyed = target.closest('[data-tooltip-key]');
        if (keyed) {
            var key = keyed.getAttribute('data-tooltip-key');
            if (useHe && TOOLTIP_DICTIONARY_HE[key]) {
                return { anchor: keyed, info: TOOLTIP_DICTIONARY_HE[key], rtl: true };
            }
            if (TOOLTIP_DICTIONARY[key]) {
                return { anchor: keyed, info: TOOLTIP_DICTIONARY[key], rtl: false };
            }
        }

        // 2. w2ui Grid Column Header (`td.w2ui-head`)
        var headCell = target.closest('td.w2ui-head');
        if (headCell) {
            var rawCap = (headCell.textContent || '').trim().replace(/[▲▼]/g, '').trim().toLowerCase();
            if (!rawCap) return null;
            if (useHe && TOOLTIP_DICTIONARY_HE['col:' + rawCap]) {
                return { anchor: headCell, info: TOOLTIP_DICTIONARY_HE['col:' + rawCap], rtl: true };
            }
            var dictHit = TOOLTIP_DICTIONARY['col:' + rawCap];
            if (dictHit) {
                return { anchor: headCell, info: dictHit, rtl: false };
            }
            if (useHe) {
                return {
                    anchor: headCell,
                    rtl: true,
                    info: {
                        title: headCell.textContent.trim(),
                        tag: 'עמודת טבלה',
                        desc: 'לחצו על הכותרת למיון עולה/יורד, או לחצו לחיצה כפולה על תא בלשונית אנליסט לעריכה ישירה.',
                        example: 'תומך בחיפוש מרובה שדות ובייצוא CSV',
                        why: 'שמירה על מבנה עמודות אחיד מבטיחה מיזוג נקי וציר זמן מדויק לכל צוות החקירה.'
                    }
                };
            }
            return {
                anchor: headCell,
                rtl: false,
                info: {
                    title: headCell.textContent.trim(),
                    tag: 'Grid Column',
                    desc: 'Click header to sort ascending/descending, or double-click any cell in an Analyst Workspace to edit inline.',
                    example: 'Multi-field search supported via grid search bar',
                    why: 'Structured column typing keeps CSV exports, timelines, and merges consistent across the IR team.'
                }
            };
        }

        return null;
    }

    window.bindGridColumnTooltips = function () {
        // Delegated listener handles dynamic w2ui DOM refreshes automatically
    };

    window.initInfoTooltips = function () {
        try {
            var saved = localStorage.getItem('aurora_hints_enabled');
            if (saved === '0') _hintsEnabled = false;
        } catch (_) {}
        updateHintsButtonUI();

        document.addEventListener('mouseover', function (e) {
            if (!_hintsEnabled) return;
            var resolved = resolveTooltipData(e.target);
            if (!resolved) {
                if (_currentAnchor && !(_currentAnchor.contains && _currentAnchor.contains(e.target))) {
                    hideInfoTooltip();
                }
                return;
            }
            if (_currentAnchor === resolved.anchor) return;

            if (_hoverTimer) clearTimeout(_hoverTimer);
            _currentAnchor = resolved.anchor;
            _hoverTimer = setTimeout(function () {
                showInfoTooltipFor(resolved.anchor, resolved.info, resolved.rtl);
            }, HOVER_DELAY_MS);
        });

        document.addEventListener('mouseout', function (e) {
            if (!_currentAnchor) return;
            var related = e.relatedTarget;
            if (related && _currentAnchor.contains && _currentAnchor.contains(related)) return;
            hideInfoTooltip();
        });

        document.addEventListener('mousedown', function () {
            hideInfoTooltip();
        });
    };
})();
