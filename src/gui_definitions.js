// Aurora IR — Streamlined Apple HIG Grid & Form Definitions

var pstyle = 'border: none; padding: 0;';
var case_data = data_template;

function escapeCellHtml(val) {
    if (val === null || val === undefined) return '';
    var text = typeof val === 'object' ? (val.text || val.name || '') : String(val);
    return text
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;');
}

function renderMonoCell(val) {
    var clean = escapeCellHtml(val);
    if (!clean) return '';
    return '<span class="mono-cell">' + clean + '</span>';
}

function renderSemanticPill(val) {
    var clean = escapeCellHtml(val);
    if (!clean) return '';
    var lower = clean.toLowerCase();
    var cls = 'hig-pill-neutral';
    if (lower === 'infected' || lower === 'malicious' || lower === 'malware' || lower === 'exploitation' || lower === 'exfil' || lower === 'credential access') {
        cls = 'hig-pill-red';
    } else if (lower === 'accessed' || lower === 'in progress' || lower === 'delivery' || lower === 'installation' || lower === 'lateral movement' || lower === 'persistence') {
        cls = 'hig-pill-amber';
    } else if (lower === 'clean' || lower === 'completed' || lower === 'closed') {
        cls = 'hig-pill-green';
    } else if (lower === 'c2' || lower === 'actions on obj.' || lower === 'attacker infra' || lower === 'domain controller') {
        cls = 'hig-pill-purple';
    } else if (lower === 'eventlog' || lower === 'edr / sysmon' || lower === 'assigned' || lower === 'server' || lower === 'recon') {
        cls = 'hig-pill-blue';
    } else if (lower === 'email' || lower === 'workstation' || lower === 'desktop' || lower === 'commodity' || lower === 'cloud / vm') {
        cls = 'hig-pill-teal';
    }
    return '<span class="hig-pill ' + cls + '">' + clean + '</span>';
}

/**
 * Renders Attribution / Owner cleanly, appending a subtle amber `Draft` dot ONLY when unmerged
 */
function renderAttributionWithDraft(record, val) {
    var clean = escapeCellHtml(val || (record && record.created_by && record.created_by.callsign !== 'MASTER' && record.created_by.callsign !== 'CASE' && record.created_by.callsign !== 'LEAD' ? record.created_by.callsign : ''));
    var isDraft = record && record.sync_status === 'draft';
    var draftBadge = isDraft ? '<span class="hig-pill hig-pill-amber" style="padding:0 5px;font-size:10px;margin-right:4px;">Draft</span>' : '';
    return draftBadge + (clean ? '<span class="mono-cell">' + clean + '</span>' : '');
}

var CLEAN_GRID_SHOW = {
    toolbar: true,
    footer: true,
    toolbarSearch: false,
    toolbarReload: false,
    toolbarColumns: false
};

var config = {

    main_layout: {
        name: 'main_layout',
        padding: 0,
        panels: [
            { type: 'main', minSize: 400, overflow: 'hidden', style: pstyle }
        ]
    },

    lateral_layout: {
        name: 'lateral_layout',
        padding: 0,
        panels: [
            { type: 'lateral_main', minSize: 400, overflow: 'main' },
            { type: 'lateral_bottom', minSize: 300, overflow: 'bottom' }
        ]
    },

    popup_layout: {
        name: 'popup_layout',
        padding: 0,
        panels: [
            { type: 'main', minSize: 300 }
        ]
    },

    about_popup_layout: {
        name: 'about_popup_layout',
        padding: 4,
        panels: [
            { type: 'main', minSize: 200 }
        ]
    },

    case_form: {
        header: 'Case Configuration',
        name: 'case_form',
        formURL: './templates/case_details_form.html',
        fields: [
            { name: 'caseid', type: 'text', html: { caption: 'Case ID', attr: 'size="15"' } },
            { name: 'client', type: 'text', required: true, html: { caption: 'Client', attr: 'maxlength="40"' } },
            { name: 'start_date', type: 'date', required: true, html: { caption: 'Engagement start' } },
            { name: 'summary', type: 'textarea', html: { caption: 'Summary', attr: 'width="200px" height="150px" maxlength="600"' } },
            { name: 'mispserver', type: 'text', required: false },
            { name: 'mispapikey', type: 'text', required: false },
            { name: 'mispeventid', type: 'text', required: false },
            { name: 'vtapikey', type: 'text', required: false }
        ],
        tabs: [
            { id: 'tab_case', caption: 'General' },
            { id: 'tab_misp', caption: 'MISP' },
            { id: 'tab_vt', caption: 'VirusTotal' }
        ]
    },

    /////////////////////////
    ///// Timeline GRID /////
    /////////////////////////

    grd_timeline: {
        name: 'grd_timeline',
        recordHeight: 32,
        show: Object.assign({}, CLEAN_GRID_SHOW),
        menu: [
            { id: 'dossier', text: 'Open Host Dossier', icon: 'fa fa-search-plus' },
            { id: 'duplicate', text: 'Duplicate Line', icon: 'fa fa-copy' }
        ],
        columns: [
            {
                field: 'date_time', caption: 'Date/Time (UTC)', type: 'text', size: '148px',
                editable: { type: 'datetime' }, sortable: true,
                render: function (record, index, col_index) { return renderMonoCell(this.getCellValue(index, col_index)); }
            },
            {
                field: 'event_type', sortable: true, caption: 'Type', size: '125px',
                editable: { type: 'list', items: case_data.event_types, showAll: true },
                render: function (record, index, col_index) { return renderSemanticPill(this.getCellValue(index, col_index)); }
            },
            {
                field: 'event_host', sortable: true, caption: 'Event System', size: '130px',
                editable: { type: 'list', items: case_data.systems, showAll: true, match: 'contains' },
                render: function (record, index, col_index) { return renderMonoCell(this.getCellValue(index, col_index)); }
            },
            {
                field: 'direction', sortable: true, caption: '⇄', size: '44px',
                editable: { type: 'list', items: case_data.direction, showAll: true, match: 'contains' },
                render: function (record, index, col_index) { return renderMonoCell(this.getCellValue(index, col_index)); }
            },
            {
                field: 'event_source_host', sortable: true, caption: 'Remote System', size: '130px',
                editable: { type: 'list', items: case_data.systems, showAll: true, match: 'contains' },
                render: function (record, index, col_index) { return renderMonoCell(this.getCellValue(index, col_index)); }
            },
            {
                field: 'killchain', sortable: true, caption: 'Killchain', size: '118px',
                editable: { type: 'list', items: case_data.killchain, showAll: true, match: 'contains' },
                render: function (record, index, col_index) { return renderSemanticPill(this.getCellValue(index, col_index)); }
            },
            { field: 'event_data', caption: 'Event Summary / Command', size: '100%', info: true, editable: { type: 'text', min: 0, max: 1000 } },
            { field: 'notes', caption: 'Notes / ATT&CK', size: '190px', editable: { type: 'text', min: 0, max: 400 } },
            { field: 'visual', sortable: true, caption: 'Visual', size: '54px', type: 'checkbox', editable: { type: 'checkbox' } },
            { field: 'followup', sortable: true, caption: 'Followup', size: '64px', type: 'checkbox', editable: { type: 'checkbox' } },
            {
                field: 'owner', sortable: true, caption: 'Owner', size: '110px',
                editable: { type: 'list', items: case_data.investigators, showAll: true, match: 'contains' },
                render: function (record, index, col_index) {
                    return renderAttributionWithDraft(record, this.getCellValue(index, col_index) || record.attribution);
                }
            }
        ],
        toolbar: {
            items: [
                { id: 'add', type: 'button', caption: 'Add Event', icon: 'fa fa-plus' },
                { id: 'remove', type: 'button', caption: 'Remove', icon: 'fa fa-trash' },
                { type: 'break' },
                { id: 'import', type: 'button', caption: 'Import CSV', icon: 'fa fa-upload' },
                { id: 'export', type: 'button', caption: 'Export CSV', icon: 'fa fa-download' }
            ]
        },
        records: []
    },

    //////////////////////////////////////
    ///// Investigated Systems  GRID /////
    //////////////////////////////////////

    grd_investigated_systems: {
        name: 'grd_investigated_systems',
        recordHeight: 32,
        show: Object.assign({}, CLEAN_GRID_SHOW),
        menu: [
            { id: 'dossier', text: 'Open Host Dossier', icon: 'fa fa-search-plus' },
            { id: 'to_tl', text: 'Send First Compromise to Timeline', icon: 'fa fa-clock' },
            { id: 'duplicate', text: 'Duplicate Line', icon: 'fa fa-copy' }
        ],
        columns: [
            {
                field: 'hostname', sortable: true, caption: 'Hostname', size: '165px',
                editable: { type: 'list', items: case_data.systems, showAll: true, match: 'contains' },
                render: function (record, index, col_index) { return renderMonoCell(this.getCellValue(index, col_index)); }
            },
            {
                field: 'verdict', sortable: true, caption: 'Verdict', size: '105px',
                editable: { type: 'list', items: case_data.verdicts, showAll: true, match: 'contains' },
                render: function (record, index, col_index) { return renderSemanticPill(this.getCellValue(index, col_index)); }
            },
            {
                field: 'first_compromise', sortable: true, caption: 'First Compromise', size: '150px',
                editable: { type: 'datetime' },
                render: function (record, index, col_index) { return renderMonoCell(this.getCellValue(index, col_index)); }
            },
            { field: 'summary', caption: 'Summary', size: '100%', info: true, editable: { type: 'text', min: 0, max: 600 } },
            {
                field: 'analysis_status', sortable: true, caption: 'Status', size: '120px',
                editable: { type: 'list', items: case_data.status, showAll: true, match: 'contains' },
                render: function (record, index, col_index) { return renderSemanticPill(this.getCellValue(index, col_index)); }
            },
            { field: 'analysis_required', sortable: true, caption: 'Followup', size: '68px', editable: { type: 'checkbox' } },
            {
                field: 'analyst', sortable: true, caption: 'Analyst', size: '115px',
                editable: { type: 'list', items: case_data.investigators, showAll: true, match: 'contains' },
                render: function (record, index, col_index) { return renderAttributionWithDraft(record, this.getCellValue(index, col_index)); }
            }
        ],
        toolbar: {
            items: [
                { id: 'add', type: 'button', caption: 'Add System', icon: 'fa fa-plus' },
                { id: 'remove', type: 'button', caption: 'Remove', icon: 'fa fa-trash' },
                { type: 'break' },
                { id: 'import', type: 'button', caption: 'Import CSV', icon: 'fa fa-upload' },
                { id: 'export', type: 'button', caption: 'Export CSV', icon: 'fa fa-download' }
            ]
        },
        records: []
    },

    /////////////////////////
    ///// Malware  GRID /////
    /////////////////////////

    grd_malware: {
        name: 'grd_malware',
        recordHeight: 32,
        show: Object.assign({}, CLEAN_GRID_SHOW),
        menu: [
            { id: 'dossier', text: 'Open Host Dossier', icon: 'fa fa-search-plus' },
            { id: 'duplicate', text: 'Duplicate Line', icon: 'fa fa-copy' },
            { id: 'to_hosts', text: 'Promote Host to Investigated Systems', icon: 'fa fa-bullseye' },
            { id: 'to_tl', text: 'Send Creation Time to Timeline', icon: 'fa fa-clock' },
            { id: 'misp', type: 'button', text: 'Send to MISP', caption: 'Send to MISP', icon: 'fa fa-cloud' },
            { id: 'vt', type: 'button', text: 'Check VirusTotal', caption: 'Check VT', icon: 'fa fa-search' }
        ],
        columns: [
            {
                field: 'text', sortable: true, caption: 'Filename', size: '160px',
                editable: { type: 'text', min: 1, max: 120 },
                render: function (record, index, col_index) { return renderMonoCell(this.getCellValue(index, col_index)); }
            },
            {
                field: 'path_on_disk', sortable: true, caption: 'Path on Disk', size: '220px',
                editable: { type: 'text', min: 0, max: 260 },
                render: function (record, index, col_index) { return renderMonoCell(this.getCellValue(index, col_index)); }
            },
            {
                field: 'md5', sortable: true, caption: 'Hash (MD5/SHA1/SHA256)', size: '210px',
                editable: { type: 'text', min: 0, max: 128 },
                render: function (record, index, col_index) { return renderMonoCell(this.getCellValue(index, col_index)); }
            },
            {
                field: 'hostname', sortable: true, caption: 'Host', size: '135px',
                editable: { type: 'list', items: case_data.systems, showAll: true, match: 'contains' },
                render: function (record, index, col_index) { return renderMonoCell(this.getCellValue(index, col_index)); }
            },
            {
                field: 'creation_date', sortable: true, caption: 'Created (UTC)', size: '145px',
                editable: { type: 'datetime' },
                render: function (record, index, col_index) { return renderMonoCell(this.getCellValue(index, col_index)); }
            },
            {
                field: 'vt', sortable: true, caption: 'VT', size: '46px',
                render: function (record) {
                    var icon = 'unknown.png';
                    var caption = 'Not checked';
                    if (record.vt === 'infected') { icon = 'virus.png'; caption = 'Malicious'; }
                    else if (record.vt === 'clean') { icon = 'clean.png'; caption = 'Clean'; }
                    else if (record.vt === 'noresult') { icon = 'no_results.png'; caption = 'No results on VT'; }
                    return '<img src="./img/' + icon + '" alt="' + caption + '" title="' + caption + '" style="width:16px;height:16px;vertical-align:middle">';
                }
            },
            { field: 'notes', sortable: true, caption: 'Notes / Signature', size: '100%', editable: { type: 'text', min: 0, max: 600 }, info: true },
            {
                field: 'attribution', sortable: true, caption: 'Attribution', size: '110px',
                editable: { type: 'text', min: 0, max: 40 },
                render: function (record, index, col_index) { return renderAttributionWithDraft(record, this.getCellValue(index, col_index)); }
            }
        ],
        toolbar: {
            items: [
                { id: 'add', type: 'button', caption: 'Add Malware / File', icon: 'fa fa-plus' },
                { id: 'remove', type: 'button', caption: 'Remove', icon: 'fa fa-trash' },
                { type: 'break' },
                { id: 'import', type: 'button', caption: 'Import CSV', icon: 'fa fa-upload' },
                { id: 'export', type: 'button', caption: 'Export CSV', icon: 'fa fa-download' }
            ]
        },
        records: []
    },

    /////////////////////////////////////
    ///// Compromised Accounts GRID /////
    /////////////////////////////////////

    grd_accounts: {
        name: 'grd_accounts',
        recordHeight: 32,
        show: Object.assign({}, CLEAN_GRID_SHOW),
        menu: [
            { id: 'dossier', text: 'Open Host Dossier', icon: 'fa fa-search-plus' },
            { id: 'duplicate', text: 'Duplicate Line', icon: 'fa fa-copy' }
        ],
        columns: [
            {
                field: 'account_name', sortable: true, caption: 'Account Name', size: '150px',
                editable: { type: 'text', min: 0, max: 100 },
                render: function (record, index, col_index) { return renderMonoCell(this.getCellValue(index, col_index)); }
            },
            {
                field: 'domain', sortable: true, caption: 'Domain', size: '130px',
                editable: { type: 'text', min: 0, max: 80 },
                render: function (record, index, col_index) { return renderMonoCell(this.getCellValue(index, col_index)); }
            },
            { field: 'privileges', sortable: true, caption: 'Privileges', size: '140px', type: 'text', editable: { type: 'text' } },
            {
                field: 'sid', sortable: true, caption: 'SID', size: '220px',
                editable: { type: 'text', min: 0, max: 100 },
                render: function (record, index, col_index) { return renderMonoCell(this.getCellValue(index, col_index)); }
            },
            {
                field: 'last_activity', sortable: true, caption: 'Last Activity', type: 'datetime', size: '148px',
                editable: { type: 'datetime' },
                render: function (record, index, col_index) { return renderMonoCell(this.getCellValue(index, col_index)); }
            },
            { field: 'context', sortable: true, caption: 'Compromise Context', size: '100%', info: true, editable: { type: 'text', min: 0, max: 500 } },
            {
                field: 'attribution', sortable: true, caption: 'Attribution', size: '110px',
                editable: { type: 'text', min: 0, max: 40 },
                render: function (record, index, col_index) { return renderAttributionWithDraft(record, this.getCellValue(index, col_index)); }
            }
        ],
        toolbar: {
            items: [
                { id: 'add', type: 'button', caption: 'Add Account', icon: 'fa fa-plus' },
                { id: 'remove', type: 'button', caption: 'Remove', icon: 'fa fa-trash' },
                { type: 'break' },
                { id: 'import', type: 'button', caption: 'Import CSV', icon: 'fa fa-upload' },
                { id: 'export', type: 'button', caption: 'Export CSV', icon: 'fa fa-download' }
            ]
        },
        records: []
    },

    ////////////////////////
    ///// Network GRID /////
    ////////////////////////

    grd_network: {
        name: 'grd_network',
        recordHeight: 32,
        show: Object.assign({}, CLEAN_GRID_SHOW),
        menu: [
            { id: 'dossier', text: 'Open Host Dossier', icon: 'fa fa-search-plus' },
            { id: 'duplicate', text: 'Duplicate Line', icon: 'fa fa-copy' },
            { id: 'misp', type: 'button', text: 'Send to MISP', caption: 'Send to MISP', icon: 'fa fa-cloud' }
        ],
        columns: [
            {
                field: 'ip', sortable: true, caption: 'IP Address', size: '140px',
                editable: { type: 'text', min: 0, max: 45 },
                render: function (record, index, col_index) { return renderMonoCell(this.getCellValue(index, col_index)); }
            },
            {
                field: 'domainname', sortable: true, caption: 'Domain / FQDN', size: '185px',
                editable: { type: 'text', min: 0, max: 255 },
                render: function (record, index, col_index) { return renderMonoCell(this.getCellValue(index, col_index)); }
            },
            {
                field: 'port', sortable: true, caption: 'Port', size: '70px', type: 'number',
                editable: { type: 'number' },
                render: function (record, index, col_index) { return renderMonoCell(this.getCellValue(index, col_index)); }
            },
            { field: 'context', caption: 'Context / URL / Direction', size: '100%', info: true, editable: { type: 'text', min: 0, max: 600 } },
            {
                field: 'last_activity', sortable: true, caption: 'Last Activity', type: 'datetime', size: '148px',
                editable: { type: 'datetime' },
                render: function (record, index, col_index) { return renderMonoCell(this.getCellValue(index, col_index)); }
            },
            {
                field: 'malware', sortable: true, caption: 'Associated Malware', size: '140px', type: 'text',
                editable: { type: 'list', items: case_data.malware, showAll: true, match: 'contains' },
                render: function (record, index, col_index) { return renderMonoCell(this.getCellValue(index, col_index)); }
            },
            { field: 'whois', caption: 'ASN / Whois', size: '120px', editable: { type: 'text', min: 0, max: 1500 } },
            {
                field: 'attribution', sortable: true, caption: 'Attribution', size: '110px',
                editable: { type: 'text', min: 0, max: 40 },
                render: function (record, index, col_index) { return renderAttributionWithDraft(record, this.getCellValue(index, col_index)); }
            }
        ],
        toolbar: {
            items: [
                { id: 'add', type: 'button', caption: 'Add Indicator', icon: 'fa fa-plus' },
                { id: 'remove', type: 'button', caption: 'Remove', icon: 'fa fa-trash' },
                { type: 'break' },
                { id: 'import', type: 'button', caption: 'Import CSV', icon: 'fa fa-upload' },
                { id: 'export', type: 'button', caption: 'Export CSV', icon: 'fa fa-download' }
            ]
        },
        records: []
    },

    /////////////////////////////
    ///// Exfiltration GRID /////
    /////////////////////////////

    grd_exfiltration: {
        name: 'grd_exfiltration',
        recordHeight: 32,
        show: Object.assign({}, CLEAN_GRID_SHOW),
        menu: [
            { id: 'duplicate', text: 'Duplicate Line', icon: 'fa fa-copy' },
            { id: 'to_tl', text: 'Send Exfil Event to Timeline', icon: 'fa fa-clock' }
        ],
        columns: [
            { field: 'filename', sortable: true, caption: 'Archive / Filename', size: '160px', editable: { type: 'text', min: 0, max: 180 }, render: function (r, i, c) { return renderMonoCell(this.getCellValue(i, c)); } },
            { field: 'stagingsystem', sortable: true, caption: 'Staging System', size: '135px', editable: { type: 'list', items: case_data.systems, showAll: true, match: 'contains' }, render: function (r, i, c) { return renderMonoCell(this.getCellValue(i, c)); } },
            { field: 'exfil_to', sortable: true, caption: 'Exfiltrated To', size: '145px', editable: { type: 'list', items: case_data.systems, showAll: true, match: 'contains' }, render: function (r, i, c) { return renderMonoCell(this.getCellValue(i, c)); } },
            { field: 'exfiltime', sortable: true, caption: 'Exfil Time', type: 'datetime', size: '145px', editable: { type: 'datetime' }, render: function (r, i, c) { return renderMonoCell(this.getCellValue(i, c)); } },
            { field: 'size', sortable: true, caption: 'Size (Bytes)', size: '105px', type: 'number', editable: { type: 'number' }, render: function (r, i, c) { return renderMonoCell(this.getCellValue(i, c)); } },
            { field: 'contents', caption: 'Contents', size: '100%', info: true, editable: { type: 'text', min: 0, max: 1500 } },
            { field: 'notes', caption: 'Context', size: '170px', editable: { type: 'text', min: 0, max: 1500 } },
            { field: 'attribution', sortable: true, caption: 'Attribution', size: '110px', editable: { type: 'text', min: 0, max: 40 }, render: function (r, i, c) { return renderAttributionWithDraft(r, this.getCellValue(i, c)); } }
        ],
        toolbar: {
            items: [
                { id: 'add', type: 'button', caption: 'Add Exfil Record', icon: 'fa fa-plus' },
                { id: 'remove', type: 'button', caption: 'Remove', icon: 'fa fa-trash' },
                { type: 'break' },
                { id: 'import', type: 'button', caption: 'Import CSV', icon: 'fa fa-upload' },
                { id: 'export', type: 'button', caption: 'Export CSV', icon: 'fa fa-download' }
            ]
        },
        records: []
    },

    ///////////////////////
    ///// OSINT  GRID /////
    ///////////////////////

    grd_osint: {
        name: 'grd_osint',
        recordHeight: 32,
        show: Object.assign({}, CLEAN_GRID_SHOW),
        columns: [
            { field: 'text', sortable: true, caption: 'Reference Title', size: '200px', editable: { type: 'text' }, render: function (r, i, c) { return renderAttributionWithDraft(r, this.getCellValue(i, c)); } },
            {
                field: 'url', sortable: true, caption: 'URL', size: '300px', editable: { type: 'text' },
                render: function (record, index, col_index) {
                    var raw = this.getCellValue(index, col_index) || '';
                    var safe = escapeCellHtml(raw);
                    if (!safe) return '';
                    return '<a class="mono-cell" style="color:var(--accent-blue);text-decoration:none;" href="#" onclick="browser_open(\'' + safe.replace(/'/g, "\\'") + '\'); return false;">' + safe + '</a>';
                }
            },
            { field: 'desc', sortable: true, caption: 'Intelligence Notes', size: '100%', editable: { type: 'text' } }
        ],
        toolbar: {
            items: [
                { id: 'add', type: 'button', caption: 'Add OSINT', icon: 'fa fa-plus' },
                { id: 'remove', type: 'button', caption: 'Remove', icon: 'fa fa-trash' },
                { type: 'break' },
                { id: 'import', type: 'button', caption: 'Import CSV', icon: 'fa fa-upload' },
                { id: 'export', type: 'button', caption: 'Export CSV', icon: 'fa fa-download' }
            ]
        },
        records: []
    },

    ////////////////////////
    ///// Systems GRID /////
    ////////////////////////

    grd_systems: {
        name: 'grd_systems',
        recordHeight: 32,
        show: Object.assign({ selectColumn: true }, CLEAN_GRID_SHOW),
        menu: [
            { id: 'dossier', text: 'Open Host Dossier', icon: 'fa fa-search-plus' },
            { id: 'duplicate', text: 'Duplicate Line', icon: 'fa fa-copy' }
        ],
        columns: [
            { field: 'text', sortable: true, caption: 'Hostname', size: '210px', editable: { type: 'text', min: 1, max: 100 }, render: function (r, i, c) { return renderAttributionWithDraft(r, this.getCellValue(i, c)); } },
            { field: 'ip', sortable: true, caption: 'IP Address', size: '140px', editable: { type: 'text', min: 0, max: 45 }, render: function (r, i, c) { return renderMonoCell(this.getCellValue(i, c)); } },
            {
                field: 'system_type', sortable: true, caption: 'Role / Type', size: '155px',
                editable: { type: 'list', items: case_data.system_types, showAll: true },
                render: function (record, index, col_index) { return renderSemanticPill(this.getCellValue(index, col_index)); }
            },
            { field: 'os', sortable: true, caption: 'Operating System', size: '210px', editable: { type: 'text', min: 0, max: 80 } },
            { field: 'owner', sortable: true, caption: 'Asset Owner', size: '130px', editable: { type: 'text' } },
            { field: 'description', sortable: true, caption: 'Description', size: '100%', editable: { type: 'text' } }
        ],
        toolbar: {
            items: [
                { id: 'add', type: 'button', caption: 'Add Host / Asset', icon: 'fa fa-plus' },
                { id: 'remove', type: 'button', caption: 'Remove', icon: 'fa fa-trash' },
                { type: 'break' },
                { id: 'import', type: 'button', caption: 'Import CSV', icon: 'fa fa-upload' },
                { id: 'export', type: 'button', caption: 'Export CSV', icon: 'fa fa-download' }
            ]
        },
        records: []
    },

    ///////////////////////////////
    ///// Investigators  GRID /////
    ///////////////////////////////

    grd_investigators: {
        name: 'grd_investigators',
        recordHeight: 32,
        show: Object.assign({}, CLEAN_GRID_SHOW),
        columns: [
            { field: 'text', sortable: true, caption: 'Callsign', size: '115px', editable: { type: 'text', min: 1, max: 16 }, render: function (r, i, c) { return renderMonoCell(this.getCellValue(i, c)); } },
            { field: 'full_name', sortable: true, caption: 'Full Name', size: '190px', editable: { type: 'text', min: 1, max: 80 } },
            { field: 'role', sortable: true, caption: 'Role', size: '175px', editable: { type: 'text', min: 0, max: 60 } },
            { field: 'affiliation', sortable: true, caption: 'Affiliation', size: '145px', editable: { type: 'text', min: 0, max: 60 } },
            { field: 'contact_email', sortable: true, caption: 'Email', size: '190px', editable: { type: 'text', min: 0, max: 80 } },
            { field: 'contact_phone', sortable: true, caption: 'Phone', size: '130px', editable: { type: 'text', min: 0, max: 40 } },
            { field: 'contact_other', sortable: true, caption: 'Notes', size: '100%', editable: { type: 'text', min: 0, max: 120 } }
        ],
        toolbar: {
            items: [
                { id: 'add', type: 'button', caption: 'Add Investigator', icon: 'fa fa-plus' },
                { id: 'remove', type: 'button', caption: 'Remove', icon: 'fa fa-trash' },
                { type: 'break' },
                { id: 'import', type: 'button', caption: 'Import CSV', icon: 'fa fa-upload' },
                { id: 'export', type: 'button', caption: 'Export CSV', icon: 'fa fa-download' }
            ]
        },
        records: []
    },

    //////////////////////////
    ///// Evidence  GRID /////
    //////////////////////////

    grd_evidence: {
        name: 'grd_evidence',
        recordHeight: 32,
        show: Object.assign({}, CLEAN_GRID_SHOW),
        menu: [
            { id: 'dossier', text: 'Open Host Dossier', icon: 'fa fa-search-plus' },
            { id: 'duplicate', text: 'Duplicate Line', icon: 'fa fa-copy' }
        ],
        columns: [
            { field: 'name', sortable: true, caption: 'Artifact Name', size: '165px', editable: { type: 'text' }, render: function (r, i, c) { return renderAttributionWithDraft(r, this.getCellValue(i, c)); } },
            {
                field: 'type', sortable: true, caption: 'Evidence Type', size: '140px',
                editable: { type: 'list', items: case_data.evidence_types, showAll: true, match: 'contains' },
                render: function (record, index, col_index) { return renderSemanticPill(this.getCellValue(index, col_index)); }
            },
            { field: 'hash', sortable: true, caption: 'SHA256 / MD5', size: '190px', editable: { type: 'text' }, render: function (r, i, c) { return renderMonoCell(this.getCellValue(i, c)); } },
            { field: 'date_acquired', sortable: true, caption: 'Date Acquired', editable: { type: 'datetime' }, type: 'date', size: '145px', render: function (r, i, c) { return renderMonoCell(this.getCellValue(i, c)); } },
            { field: 'description', sortable: true, caption: 'Chain of Custody / Description', size: '100%', editable: { type: 'text' } },
            { field: 'size', sortable: true, caption: 'Size', size: '85px', editable: { type: 'text' }, render: function (r, i, c) { return renderMonoCell(this.getCellValue(i, c)); } },
            {
                field: 'provider', caption: 'Collected By', size: '130px',
                editable: { type: 'list', items: case_data.investigators, showAll: true, match: 'contains' },
                render: function (record, index, col_index) { return escapeCellHtml(this.getCellValue(index, col_index)); }
            },
            { field: 'location', sortable: true, caption: 'Vault / Path', size: '165px', editable: { type: 'text' }, render: function (r, i, c) { return renderMonoCell(this.getCellValue(i, c)); } }
        ],
        toolbar: {
            items: [
                { id: 'add', type: 'button', caption: 'Add Evidence', icon: 'fa fa-plus' },
                { id: 'remove', type: 'button', caption: 'Remove', icon: 'fa fa-trash' },
                { type: 'break' },
                { id: 'import', type: 'button', caption: 'Import CSV', icon: 'fa fa-upload' },
                { id: 'export', type: 'button', caption: 'Export CSV', icon: 'fa fa-download' }
            ]
        },
        records: []
    },

    ////////////////////////
    ///// Actions GRID /////
    ////////////////////////

    grd_actions: {
        name: 'grd_actions',
        recordHeight: 32,
        show: Object.assign({}, CLEAN_GRID_SHOW),
        columns: [
            { field: 'task', sortable: true, caption: 'Action Item / Task', size: '100%', info: true, editable: { type: 'text', min: 1, max: 1500 } },
            {
                field: 'task_type', sortable: true, caption: 'Category', size: '150px',
                editable: { type: 'list', items: case_data.task_types, showAll: true, match: 'contains' },
                render: function (record, index, col_index) { return renderSemanticPill(this.getCellValue(index, col_index)); }
            },
            {
                field: 'status', sortable: true, caption: 'Status', size: '130px',
                editable: { type: 'list', items: case_data.status, showAll: true, match: 'contains' },
                render: function (record, index, col_index) { return renderSemanticPill(this.getCellValue(index, col_index)); }
            },
            {
                field: 'owner', caption: 'Assignee', size: '135px',
                editable: { type: 'list', items: case_data.investigators, showAll: true, match: 'contains' },
                render: function (record, index, col_index) { return renderAttributionWithDraft(record, this.getCellValue(index, col_index)); }
            },
            { field: 'date_due', sortable: true, caption: 'Due Date', render: 'date:YYYY-MM-DD', type: 'date', size: '105px', editable: { type: 'date' } }
        ],
        toolbar: {
            items: [
                { id: 'add', type: 'button', caption: 'Add Action Item', icon: 'fa fa-plus' },
                { id: 'remove', type: 'button', caption: 'Remove', icon: 'fa fa-trash' },
                { type: 'break' },
                { id: 'import', type: 'button', caption: 'Import CSV', icon: 'fa fa-upload' },
                { id: 'export', type: 'button', caption: 'Export CSV', icon: 'fa fa-download' }
            ]
        },
        records: []
    },

    ///////////////////////////
    ///// Case Notes GRID /////
    ///////////////////////////

    grd_casenotes: {
        name: 'grd_casenotes',
        recordHeight: 32,
        show: Object.assign({}, CLEAN_GRID_SHOW),
        columns: [
            { field: 'note', sortable: true, caption: 'Investigation Note / Finding', size: '100%', info: true, editable: { type: 'text', min: 1, max: 1500 } },
            {
                field: 'owner', caption: 'Author', size: '145px',
                editable: { type: 'list', items: case_data.investigators, showAll: true, match: 'contains' },
                render: function (record, index, col_index) { return renderAttributionWithDraft(record, this.getCellValue(index, col_index)); }
            },
            { field: 'date_added', sortable: true, caption: 'Date Added', render: 'date:YYYY-MM-DD', type: 'date', size: '105px' }
        ],
        toolbar: {
            items: [
                { id: 'add', type: 'button', caption: 'Add Note', icon: 'fa fa-plus' },
                { id: 'remove', type: 'button', caption: 'Remove', icon: 'fa fa-trash' },
                { type: 'break' },
                { id: 'import', type: 'button', caption: 'Import CSV', icon: 'fa fa-upload' },
                { id: 'export', type: 'button', caption: 'Export CSV', icon: 'fa fa-download' }
            ]
        },
        records: []
    },

    ////////////////////////////
    ///// Add to MISP GRID /////
    ////////////////////////////

    grd_add_misp: {
        name: 'grd_add_misp',
        show: { toolbar: true, footer: false, selectColumn: true, toolbarSearch: false, toolbarReload: false, toolbarColumns: false },
        columns: [
            { field: 'aurora_field_type', sortable: true, caption: 'Field Type', size: '90px' },
            {
                field: 'misp_field_type', sortable: true, caption: 'MISP Type', size: '90px', info: true,
                editable: { type: 'list', items: misp_attribute_types, showAll: true },
                render: function (record, index, col_index) { return escapeCellHtml(this.getCellValue(index, col_index)); }
            },
            { field: 'value', sortable: true, caption: 'Value', size: '130px', info: true, render: function (r, i, c) { return renderMonoCell(this.getCellValue(i, c)); } },
            { field: 'comment', sortable: true, caption: 'Comment', size: '100%', info: true, editable: { type: 'text', min: 1, max: 1500 } }
        ],
        toolbar: {
            items: [
                { id: 'send', type: 'button', caption: 'Send to MISP', icon: 'fa fa-cloud' }
            ]
        },
        records: []
    },

    ////////////////////////////
    ///// Import Mapping ///////
    ////////////////////////////

    grd_import_mapping: {
        name: 'grd_import_mapping',
        show: { toolbar: true, footer: false, selectColumn: false, toolbarSearch: false, toolbarReload: false, toolbarColumns: false },
        columns: [
            { field: 'grid', sortable: true, caption: 'Aurora Field', size: '50%' },
            {
                field: 'csv', sortable: true, caption: 'CSV Column Header', size: '50%',
                editable: { type: 'list', items: [], showAll: true },
                render: function (record, index, col_index) { return escapeCellHtml(this.getCellValue(index, col_index)); }
            }
        ],
        toolbar: {
            items: [
                { id: 'import', type: 'button', caption: 'Import Mapped Rows', icon: 'fa fa-upload' }
            ]
        },
        records: []
    }
};

about_content = [
    '<div id="aboutcontent" style="padding: 22px 26px; font-family: var(--font-sans); color: var(--text-primary); line-height: 1.55;">',
    '  <div style="display:flex; align-items:center; gap:12px; margin-bottom:14px;">',
    '    <div class="topbar-brand-mark" style="width:36px;height:36px;border-radius:9px;font-size:16px;">A</div>',
    '    <div>',
    '      <div style="font-size:17px;font-weight:700;">Aurora Incident Response <span class="hig-pill hig-pill-blue">v2.0</span></div>',
    '      <div style="font-size:12px;color:var(--text-secondary);">Conflict-Free DFIR Case Management • Local LLM Extraction • Apple HIG UI</div>',
    '    </div>',
    '  </div>',
    '  <p style="font-size:13px;color:var(--text-secondary);">Originally created by Mathias Fuchs (<a onclick="browser_open(\'https://cyberfox.blog\')" href="#">cyberfox.blog</a>) &amp; InfoGuard AG under the Apache 2.0 License.</p>',
    '  <p style="font-size:13px;color:var(--text-secondary);">Upgraded with non-locking WAL / per-analyst workspace shards, side-by-side IOC conflict resolution, air-gapped OpenAI/Ollama/Gemini payload extraction, contextual DFIR hover hints, and an offline Hebrew/English Incident Response Playbook.</p>',
    '  <div style="margin-top:16px;display:flex;align-items:center;gap:14px;">',
    '    <img src="img/logo.png" style="height:28px;">',
    '    <img src="img/ig.png" style="height:26px;">',
    '  </div>',
    '</div>'
].join('\n');
