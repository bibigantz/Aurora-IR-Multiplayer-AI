/**
 * Aurora IR — Non-Locking Multiplayer Persistence & Merge Engine
 *
 * Supports:
 * 1. Per-analyst append-only delta/journal workspaces (`case_data/analysts/<analyst_id>.json`
 *    + `case_data/journal/<analyst_id>.ndjson`) with atomic rename writes and 5000ms busy retry.
 * 2. SQLite WAL (Write-Ahead Logging) adapter (`PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;`)
 *    when opening/mirroring `.sqlite` / `.db` / SQLite `.aur` case databases under Node SQLite.
 * 3. Seamless v1–v7 `.fox` / `.aur` migration to v8 schema with RFC 9562 UUIDv7 `record_id`,
 *    `created_by` (Analyst Name & Color Badge), `updated_at` (ISO-8601 UTC), and `sync_status`.
 *
 * Written in clean ES2018 CommonJS for full compatibility across Electron 4 (Node 10) & Node 24+.
 */

'use strict';

var fs = require('fs');
var path = require('path');
var crypto = require('crypto');

var STORAGE_FORMAT_VERSION = 8;

var RECORD_COLLECTIONS = [
    'timeline',
    'investigated_systems',
    'malware',
    'compromised_accounts',
    'network_indicators',
    'exfiltration',
    'osint',
    'systems',
    'investigators',
    'evidence',
    'actions',
    'casenotes'
];

var COLLECTION_LABELS = {
    timeline: 'Timeline Events',
    investigated_systems: 'Investigated Systems',
    malware: 'Malware / Tools',
    compromised_accounts: 'Compromised Accounts',
    network_indicators: 'Network Indicators',
    exfiltration: 'Exfiltration',
    osint: 'OSINT',
    systems: 'Systems / Hosts',
    investigators: 'Investigators',
    evidence: 'Evidence',
    actions: 'Action Items',
    casenotes: 'Case Notes'
};

var ANALYST_PALETTE = [
    { id: 'blue', name: 'System Blue', hex: '#007AFF', soft: 'rgba(0, 122, 255, 0.12)', text: '#0051B3' },
    { id: 'green', name: 'Mint Green', hex: '#34C759', soft: 'rgba(52, 199, 89, 0.14)', text: '#147A38' },
    { id: 'purple', name: 'Iris Purple', hex: '#AF52DE', soft: 'rgba(175, 82, 222, 0.14)', text: '#7928A1' },
    { id: 'orange', name: 'Warm Amber', hex: '#FF9500', soft: 'rgba(255, 149, 0, 0.15)', text: '#A85900' },
    { id: 'pink', name: 'Rose Pink', hex: '#FF2D55', soft: 'rgba(255, 45, 85, 0.13)', text: '#B81435' },
    { id: 'indigo', name: 'Deep Indigo', hex: '#5856D6', soft: 'rgba(88, 86, 214, 0.13)', text: '#3634A3' },
    { id: 'teal', name: 'Ocean Teal', hex: '#00C7BE', soft: 'rgba(0, 199, 190, 0.14)', text: '#007570' },
    { id: 'red', name: 'Coral Red', hex: '#FF3B30', soft: 'rgba(255, 59, 48, 0.13)', text: '#B81D13' }
];

var INTERNAL_META_KEYS = {
    recid: true,
    w2ui: true,
    record_id: true,
    created_by: true,
    updated_at: true,
    sync_status: true,
    merged_by: true,
    merged_at: true,
    _workspace_op: true,
    _base_snapshot: true
};

/**
 * RFC 9562 UUIDv7 generator: 48-bit Unix epoch ms + 4-bit version (0111) +
 * 12-bit rand_a + 2-bit variant (10) + 62-bit rand_b.
 */
var _lastV7Ms = 0;
var _lastV7Seq = 0;

function generateUUIDv7(nowMs) {
    var ts = typeof nowMs === 'number' ? nowMs : Date.now();
    if (ts === _lastV7Ms) {
        _lastV7Seq = (_lastV7Seq + 1) & 0x0fff;
    } else {
        _lastV7Ms = ts;
        _lastV7Seq = crypto.randomBytes(2).readUInt16BE(0) & 0x0fff;
    }

    var bytes = crypto.randomBytes(16);
    var hi = Math.floor(ts / 0x100000000);
    var lo = ts >>> 0;

    bytes[0] = (hi >>> 8) & 0xff;
    bytes[1] = hi & 0xff;
    bytes[2] = (lo >>> 24) & 0xff;
    bytes[3] = (lo >>> 16) & 0xff;
    bytes[4] = (lo >>> 8) & 0xff;
    bytes[5] = lo & 0xff;

    bytes[6] = 0x70 | ((_lastV7Seq >>> 8) & 0x0f);
    bytes[7] = _lastV7Seq & 0xff;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;

    var hex = bytes.toString('hex');
    return (
        hex.slice(0, 8) + '-' +
        hex.slice(8, 12) + '-' +
        hex.slice(12, 16) + '-' +
        hex.slice(16, 20) + '-' +
        hex.slice(20, 32)
    );
}

/**
 * Node 10 compatible recursive directory creation
 */
function ensureDirSync(dirPath) {
    if (!dirPath) return;
    var resolved = path.resolve(dirPath);
    if (fs.existsSync(resolved)) return;
    var parent = path.dirname(resolved);
    if (parent && parent !== resolved && !fs.existsSync(parent)) {
        ensureDirSync(parent);
    }
    try {
        fs.mkdirSync(resolved);
    } catch (err) {
        if (!fs.existsSync(resolved)) throw err;
    }
}

function deepClone(obj) {
    if (obj === null || obj === undefined) return obj;
    return JSON.parse(JSON.stringify(obj));
}

function nowISO() {
    return new Date().toISOString();
}

function sanitizeSlug(str) {
    return String(str || 'default')
        .trim()
        .toLowerCase()
        .replace(/[^a-z0-9_-]+/g, '_')
        .replace(/^_+|_+$/g, '') || 'analyst';
}

function normalizeAuthor(author) {
    if (!author) {
        return { id: 'master', name: 'Master Case', callsign: 'SYS', color: '#007AFF' };
    }
    if (typeof author === 'string') {
        return {
            id: sanitizeSlug(author),
            name: author,
            callsign: author.slice(0, 4).toUpperCase(),
            color: '#007AFF'
        };
    }
    return {
        id: author.id || sanitizeSlug(author.name || 'analyst'),
        name: author.name || 'Analyst',
        callsign: (author.callsign || String(author.name || 'ANA').slice(0, 4)).toUpperCase(),
        color: author.color || '#007AFF',
        role: author.role || 'Incident Responder'
    };
}

/**
 * Enrich any Aurora record with standard multiplayer metadata
 */
function ensureRecordMetadata(record, defaultAuthor, defaultSyncStatus) {
    if (!record || typeof record !== 'object') return record;
    if (!record.record_id) {
        record.record_id = generateUUIDv7();
    }
    if (!record.created_by) {
        var inferredName = record.owner || record.analyst || record.attribution || null;
        if (inferredName && typeof inferredName === 'string') {
            record.created_by = normalizeAuthor(inferredName);
        } else {
            record.created_by = normalizeAuthor(defaultAuthor);
        }
    } else {
        record.created_by = normalizeAuthor(record.created_by);
    }
    if (!record.updated_at) {
        record.updated_at = nowISO();
    }
    if (!record.sync_status) {
        record.sync_status = defaultSyncStatus || 'merged';
    }
    // Strip transient w2ui UI change markers when persisting
    if (record.w2ui && record.w2ui.changes) {
        var changes = record.w2ui.changes;
        var keys = Object.keys(changes);
        for (var i = 0; i < keys.length; i++) {
            record[keys[i]] = changes[keys[i]];
        }
        delete record.w2ui;
    }
    return record;
}

/**
 * Migrate any legacy v1-v7 `.fox` / `.aur` JSON object to v8 non-locking schema
 * without losing any existing records or custom dictionaries.
 */
function migrateCaseData(rawCase, defaultTemplate) {
    var base = deepClone(defaultTemplate || {});
    var src = rawCase ? deepClone(rawCase) : {};
    var prevVersion = parseInt(src.storage_format_version || 1, 10);

    var merged = Object.assign({}, base, src);

    // Ensure lookup tables exist & fix legacy Aurora v0.6.6 duplicate verdict ID bug
    merged.verdicts = [
        { id: 1, text: 'Infected' },
        { id: 2, text: 'Accessed' },
        { id: 3, text: 'Commodity' },
        { id: 4, text: 'Clean' }
    ];
    if (!Array.isArray(merged.direction) || merged.direction.length === 0) {
        merged.direction = [{ id: 1, text: '<-' }, { id: 2, text: '->' }];
    }
    if (!Array.isArray(merged.killchain) || merged.killchain.length === 0) {
        merged.killchain = [
            { id: 1, text: 'Recon' },
            { id: 2, text: 'Weaponization' },
            { id: 3, text: 'Delivery' },
            { id: 4, text: 'Exploitation' },
            { id: 5, text: 'Installation' },
            { id: 6, text: 'C2' },
            { id: 7, text: 'Actions on Obj.' }
        ];
    }
    if (!Array.isArray(merged.event_types)) {
        merged.event_types = base.event_types || [];
    } else {
        var hasC2 = merged.event_types.some(function (e) { return e && e.text === 'C2'; });
        if (!hasC2) merged.event_types.push({ id: 11, text: 'C2' });
    }
    if (!Array.isArray(merged.system_types) || merged.system_types.length === 0) {
        merged.system_types = [
            { id: 1, text: 'Desktop' },
            { id: 2, text: 'Server' },
            { id: 3, text: 'Phone' },
            { id: 4, text: 'Tablet' },
            { id: 5, text: 'TV' },
            { id: 6, text: 'Networking device' },
            { id: 7, text: 'IoT device' },
            { id: 8, text: 'Other' },
            { id: 9, text: 'Attacker Infra' }
        ];
    }

    // Eliminate legacy single-file lock so multi-analyst collaboration is conflict-free
    merged.locked = false;
    merged.multiplayer_enabled = true;
    merged.wal_mode = 'WAL';
    merged.storage_format_version = STORAGE_FORMAT_VERSION;
    merged.migrated_from_version = prevVersion;
    if (!Array.isArray(merged.analysts)) {
        merged.analysts = [];
    }
    if (!Array.isArray(merged.merge_history)) {
        merged.merge_history = [];
    }

    // Fix legacy Aurora bug where osint accidentally saved systems if identical
    for (var c = 0; c < RECORD_COLLECTIONS.length; c++) {
        var col = RECORD_COLLECTIONS[c];
        if (!Array.isArray(merged[col])) {
            merged[col] = [];
        }
        for (var r = 0; r < merged[col].length; r++) {
            var rec = merged[col][r];
            if (!rec.recid) rec.recid = r + 1;
            ensureRecordMetadata(rec, { id: 'master', name: 'Master Case', callsign: 'CASE', color: '#007AFF' }, 'merged');
        }
    }

    return merged;
}

/**
 * Busy-timeout atomic file writer (WAL-style write-to-temp + rename with 5000ms retry)
 */
function atomicWriteJSONSync(targetPath, dataObj, busyTimeoutMs) {
    var timeout = typeof busyTimeoutMs === 'number' ? busyTimeoutMs : 5000;
    var resolved = path.resolve(targetPath);
    var dir = path.dirname(resolved);
    ensureDirSync(dir);

    var serialized = JSON.stringify(dataObj, null, 2);
    var walTmpPath = resolved + '.wal.' + process.pid + '.' + Date.now() + '.' + Math.floor(Math.random() * 100000);
    var deadline = Date.now() + timeout;
    var lastErr = null;

    while (Date.now() <= deadline) {
        try {
            fs.writeFileSync(walTmpPath, serialized, 'utf8');
            fs.renameSync(walTmpPath, resolved);
            return true;
        } catch (err) {
            lastErr = err;
            try {
                if (fs.existsSync(walTmpPath)) fs.unlinkSync(walTmpPath);
            } catch (_) {}
            // Brief synchronous backoff (25ms) before retrying on SMB/network lock contention
            var waitUntil = Date.now() + 25;
            while (Date.now() < waitUntil) { /* spin backoff */ }
        }
    }
    throw lastErr || new Error('Timed out writing file after ' + timeout + 'ms: ' + resolved);
}

function appendJournalEntrySync(journalPath, entryObj) {
    ensureDirSync(path.dirname(journalPath));
    var line = JSON.stringify(Object.assign({ ts: nowISO() }, entryObj)) + '\n';
    fs.appendFileSync(journalPath, line, 'utf8');
}

/**
 * Compute case_data directory layout alongside a `.fox` / `.aur` master case file:
 *   <case_dir>/case_data/analysts/<case_slug>__<analyst_id>.json
 *   <case_dir>/case_data/journal/<case_slug>__<analyst_id>.ndjson
 * Also writes `<case_dir>/case_data/analysts/<analyst_id>.json` pointer/copy when single-case folder.
 */
function getCaseWorkspacePaths(masterFilePath, analystId) {
    if (!masterFilePath) return null;
    var resolvedMaster = path.resolve(String(masterFilePath));
    var baseDir = path.dirname(resolvedMaster);
    var ext = path.extname(resolvedMaster);
    var caseSlug = sanitizeSlug(path.basename(resolvedMaster, ext));
    var caseDataDir = path.join(baseDir, 'case_data');
    var analystsDir = path.join(caseDataDir, 'analysts');
    var journalDir = path.join(caseDataDir, 'journal');
    var cleanAnalyst = analystId ? sanitizeSlug(analystId) : null;

    return {
        masterFile: resolvedMaster,
        caseSlug: caseSlug,
        caseDataDir: caseDataDir,
        analystsDir: analystsDir,
        journalDir: journalDir,
        sqliteWalMirror: path.join(caseDataDir, caseSlug + '.wal.sqlite'),
        analystShard: cleanAnalyst ? path.join(analystsDir, caseSlug + '__' + cleanAnalyst + '.json') : null,
        analystDirectShard: cleanAnalyst ? path.join(analystsDir, cleanAnalyst + '.json') : null,
        analystJournal: cleanAnalyst ? path.join(journalDir, caseSlug + '__' + cleanAnalyst + '.ndjson') : null
    };
}

/**
 * Optional Native SQLite WAL Engine Bridge (`PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;`)
 * Automatically activates when Node's `node:sqlite` (`DatabaseSync`) is available or when
 * opening/saving `.sqlite` / `.db` case files.
 */
function getNodeSqlite() {
    try {
        return require('node:sqlite');
    } catch (_) {
        return null;
    }
}

function syncCaseToSqliteWAL(sqlitePath, caseData, analystShardsMap) {
    var sqliteMod = getNodeSqlite();
    if (!sqliteMod || !sqliteMod.DatabaseSync) {
        return { active: false, reason: 'per-analyst-wal-shards-only' };
    }
    ensureDirSync(path.dirname(sqlitePath));
    var db = new sqliteMod.DatabaseSync(sqlitePath);
    try {
        db.exec('PRAGMA journal_mode=WAL;');
        db.exec('PRAGMA busy_timeout=5000;');
        db.exec('PRAGMA synchronous=NORMAL;');

        var journalModeRow = db.prepare('PRAGMA journal_mode;').get();
        var busyTimeoutRow = db.prepare('PRAGMA busy_timeout;').get();

        db.exec(
            'CREATE TABLE IF NOT EXISTS case_meta (' +
            '  key TEXT PRIMARY KEY,' +
            '  value TEXT NOT NULL,' +
            '  updated_at TEXT NOT NULL' +
            ');' +
            'CREATE TABLE IF NOT EXISTS case_records (' +
            '  record_id TEXT PRIMARY KEY,' +
            '  collection TEXT NOT NULL,' +
            '  workspace_id TEXT NOT NULL,' +
            '  sync_status TEXT NOT NULL,' +
            '  created_by_json TEXT NOT NULL,' +
            '  updated_at TEXT NOT NULL,' +
            '  payload_json TEXT NOT NULL' +
            ');' +
            'CREATE INDEX IF NOT EXISTS idx_records_col_ws ON case_records(collection, workspace_id);' +
            'CREATE TABLE IF NOT EXISTS analyst_workspaces (' +
            '  analyst_id TEXT PRIMARY KEY,' +
            '  profile_json TEXT NOT NULL,' +
            '  shard_json TEXT NOT NULL,' +
            '  updated_at TEXT NOT NULL' +
            ');'
        );

        var now = nowISO();
        db.exec('BEGIN IMMEDIATE TRANSACTION;');
        try {
            var upsertMeta = db.prepare(
                'INSERT INTO case_meta (key, value, updated_at) VALUES (?, ?, ?) ' +
                'ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at;'
            );
            var metaSnapshot = {
                storage_format_version: caseData.storage_format_version || STORAGE_FORMAT_VERSION,
                case_id: caseData.case_id || '',
                client: caseData.client || '',
                start_date: caseData.start_date || '',
                summary: caseData.summary || '',
                analysts: caseData.analysts || [],
                merge_history: caseData.merge_history || []
            };
            upsertMeta.run('case_header', JSON.stringify(metaSnapshot), now);

            db.prepare("DELETE FROM case_records WHERE workspace_id = 'master';").run();
            var insertRec = db.prepare(
                'INSERT OR REPLACE INTO case_records ' +
                '(record_id, collection, workspace_id, sync_status, created_by_json, updated_at, payload_json) ' +
                'VALUES (?, ?, ?, ?, ?, ?, ?);'
            );

            for (var i = 0; i < RECORD_COLLECTIONS.length; i++) {
                var col = RECORD_COLLECTIONS[i];
                var list = caseData[col] || [];
                for (var j = 0; j < list.length; j++) {
                    var rec = ensureRecordMetadata(list[j]);
                    insertRec.run(
                        rec.record_id,
                        col,
                        'master',
                        rec.sync_status || 'merged',
                        JSON.stringify(rec.created_by || {}),
                        rec.updated_at || now,
                        JSON.stringify(rec)
                    );
                }
            }

            if (analystShardsMap && typeof analystShardsMap === 'object') {
                var upsertWs = db.prepare(
                    'INSERT INTO analyst_workspaces (analyst_id, profile_json, shard_json, updated_at) VALUES (?, ?, ?, ?) ' +
                    'ON CONFLICT(analyst_id) DO UPDATE SET profile_json=excluded.profile_json, shard_json=excluded.shard_json, updated_at=excluded.updated_at;'
                );
                var aids = Object.keys(analystShardsMap);
                for (var a = 0; a < aids.length; a++) {
                    var shard = analystShardsMap[aids[a]];
                    if (!shard) continue;
                    upsertWs.run(
                        aids[a],
                        JSON.stringify(shard.analyst || {}),
                        JSON.stringify(shard),
                        shard.updated_at || now
                    );
                }
            }

            db.exec('COMMIT;');
        } catch (txErr) {
            try { db.exec('ROLLBACK;'); } catch (_) {}
            throw txErr;
        }

        return {
            active: true,
            journalMode: journalModeRow && (journalModeRow.journal_mode || journalModeRow['journal_mode']),
            busyTimeout: busyTimeoutRow && (busyTimeoutRow.timeout || busyTimeoutRow.busy_timeout)
        };
    } finally {
        try { db.close(); } catch (_) {}
    }
}

function loadCaseFromSqliteWAL(sqlitePath, defaultTemplate) {
    var sqliteMod = getNodeSqlite();
    if (!sqliteMod || !sqliteMod.DatabaseSync) {
        throw new Error('SQLite runtime requires Node 22.5+ or .fox/.aur JSON shard format.');
    }
    var db = new sqliteMod.DatabaseSync(sqlitePath);
    try {
        db.exec('PRAGMA journal_mode=WAL;');
        db.exec('PRAGMA busy_timeout=5000;');
        var headerRow = db.prepare("SELECT value FROM case_meta WHERE key = 'case_header';").get();
        var raw = headerRow ? JSON.parse(headerRow.value) : {};
        for (var i = 0; i < RECORD_COLLECTIONS.length; i++) {
            raw[RECORD_COLLECTIONS[i]] = [];
        }
        var rows = db.prepare("SELECT collection, payload_json FROM case_records WHERE workspace_id = 'master';").all();
        for (var r = 0; r < rows.length; r++) {
            var col = rows[r].collection;
            if (raw[col]) {
                raw[col].push(JSON.parse(rows[r].payload_json));
            }
        }
        return migrateCaseData(raw, defaultTemplate);
    } finally {
        try { db.close(); } catch (_) {}
    }
}

/**
 * Create an empty per-analyst workspace shard
 */
function createEmptyAnalystShard(analystProfile, caseId) {
    var profile = normalizeAuthor(analystProfile);
    var records = {};
    for (var i = 0; i < RECORD_COLLECTIONS.length; i++) {
        records[RECORD_COLLECTIONS[i]] = [];
    }
    return {
        shard_version: 1,
        case_id: caseId || 'XXX',
        analyst: profile,
        created_at: nowISO(),
        updated_at: nowISO(),
        staged_records: records,
        deleted_record_ids: {}
    };
}

/**
 * Load all analyst shards discovered alongside a master case file
 */
function loadAnalystShardsForCase(masterFilePath) {
    var result = {};
    if (!masterFilePath) return result;
    var paths = getCaseWorkspacePaths(masterFilePath, null);
    if (!paths || !fs.existsSync(paths.analystsDir)) return result;

    var prefix = paths.caseSlug + '__';
    var files = fs.readdirSync(paths.analystsDir);
    for (var i = 0; i < files.length; i++) {
        var fname = files[i];
        if (!fname.endsWith('.json')) continue;
        if (fname.indexOf('__') !== -1 && fname.indexOf(prefix) !== 0) continue;
        try {
            var full = path.join(paths.analystsDir, fname);
            var parsed = JSON.parse(fs.readFileSync(full, 'utf8'));
            if (parsed && parsed.analyst && parsed.analyst.id) {
                if (fname.indexOf(prefix) === 0 || !result[parsed.analyst.id]) {
                    result[parsed.analyst.id] = parsed;
                }
            }
        } catch (_) {
            // Ignore transient/partial external files
        }
    }
    return result;
}

/**
 * Save a single analyst's workspace shard atomically without touching or locking Master
 */
function saveAnalystShardToDisk(masterFilePath, shardData, journalAction) {
    if (!masterFilePath || !shardData || !shardData.analyst) return false;
    shardData.updated_at = nowISO();
    var paths = getCaseWorkspacePaths(masterFilePath, shardData.analyst.id);
    atomicWriteJSONSync(paths.analystShard, shardData, 5000);
    // Also mirror `<case_dir>/case_data/analysts/<analyst_id>.json` for direct path inspection
    atomicWriteJSONSync(paths.analystDirectShard, shardData, 5000);
    if (journalAction) {
        appendJournalEntrySync(paths.analystJournal, {
            analyst_id: shardData.analyst.id,
            analyst_name: shardData.analyst.name,
            action: journalAction,
            unmerged_count: countStagedChanges(shardData)
        });
    }
    return true;
}

/**
 * Compose the live grid view for an analyst tab:
 * Combines Master Case records (as read/reference baseline) with the analyst's staged
 * additions and modifications, assigning clean sequential `recid` values for w2ui.
 */
function buildCompositeViewForAnalyst(masterData, analystShard) {
    var composite = {};
    var deletedMap = (analystShard && analystShard.deleted_record_ids) || {};

    for (var c = 0; c < RECORD_COLLECTIONS.length; c++) {
        var col = RECORD_COLLECTIONS[c];
        var masterList = (masterData && masterData[col]) || [];
        var stagedList = (analystShard && analystShard.staged_records && analystShard.staged_records[col]) || [];

        var stagedById = {};
        for (var s = 0; s < stagedList.length; s++) {
            var stRec = stagedList[s];
            if (stRec && stRec.record_id) {
                stagedById[stRec.record_id] = stRec;
            }
        }

        var combined = [];
        var seenIds = {};

        for (var m = 0; m < masterList.length; m++) {
            var mRec = masterList[m];
            if (!mRec) continue;
            ensureRecordMetadata(mRec);
            if (deletedMap[mRec.record_id]) {
                continue;
            }
            if (stagedById[mRec.record_id]) {
                var modClone = deepClone(stagedById[mRec.record_id]);
                modClone.sync_status = 'draft';
                modClone._workspace_op = 'modified';
                combined.push(modClone);
                seenIds[mRec.record_id] = true;
            } else {
                var masterClone = deepClone(mRec);
                masterClone.sync_status = 'merged';
                masterClone._workspace_op = 'master';
                combined.push(masterClone);
                seenIds[mRec.record_id] = true;
            }
        }

        for (var n = 0; n < stagedList.length; n++) {
            var newRec = stagedList[n];
            if (!newRec || seenIds[newRec.record_id]) continue;
            var draftClone = deepClone(newRec);
            draftClone.sync_status = 'draft';
            draftClone._workspace_op = 'added';
            combined.push(draftClone);
        }

        for (var idx = 0; idx < combined.length; idx++) {
            combined[idx].recid = idx + 1;
        }
        composite[col] = combined;
    }

    return composite;
}

/**
 * Compare two records ignoring internal metadata keys to see which user-facing fields changed
 */
function diffRecordFields(masterRec, candidateRec) {
    var diffs = [];
    var keysMap = {};
    var k1 = Object.keys(masterRec || {});
    var k2 = Object.keys(candidateRec || {});
    for (var i = 0; i < k1.length; i++) keysMap[k1[i]] = true;
    for (var j = 0; j < k2.length; j++) keysMap[k2[j]] = true;

    var allKeys = Object.keys(keysMap);
    for (var idx = 0; idx < allKeys.length; idx++) {
        var key = allKeys[idx];
        if (INTERNAL_META_KEYS[key]) continue;
        var v1 = masterRec ? masterRec[key] : undefined;
        var v2 = candidateRec ? candidateRec[key] : undefined;
        var norm1 = v1 === undefined || v1 === null ? '' : String(v1).trim();
        var norm2 = v2 === undefined || v2 === null ? '' : String(v2).trim();
        if (norm1 !== norm2) {
            diffs.push({
                field: key,
                before: norm1,
                after: norm2
            });
        }
    }
    return diffs;
}

/**
 * Extract staged deltas when an analyst edits records inside their personal workspace tab
 */
function extractAnalystDeltaFromComposite(masterData, compositeCollections, analystProfile, existingShard) {
    var profile = normalizeAuthor(analystProfile);
    var shard = existingShard ? deepClone(existingShard) : createEmptyAnalystShard(profile, masterData && masterData.case_id);
    shard.analyst = profile;
    shard.updated_at = nowISO();
    if (!shard.deleted_record_ids) shard.deleted_record_ids = {};

    for (var c = 0; c < RECORD_COLLECTIONS.length; c++) {
        var col = RECORD_COLLECTIONS[c];
        var masterList = (masterData && masterData[col]) || [];
        var liveList = (compositeCollections && compositeCollections[col]) || [];

        var masterById = {};
        for (var m = 0; m < masterList.length; m++) {
            var mr = masterList[m];
            if (mr && mr.record_id) masterById[mr.record_id] = mr;
        }

        var prevStagedById = {};
        var prevList = (shard.staged_records && shard.staged_records[col]) || [];
        for (var p = 0; p < prevList.length; p++) {
            if (prevList[p] && prevList[p].record_id) {
                prevStagedById[prevList[p].record_id] = prevList[p];
            }
        }

        var liveIds = {};
        var nextStaged = [];

        for (var i = 0; i < liveList.length; i++) {
            var rec = deepClone(liveList[i]);
            if (!rec) continue;
            // Apply any pending inline w2ui edits
            if (rec.w2ui && rec.w2ui.changes) {
                var ch = rec.w2ui.changes;
                var chKeys = Object.keys(ch);
                for (var ck = 0; ck < chKeys.length; ck++) {
                    rec[chKeys[ck]] = ch[chKeys[ck]];
                }
                delete rec.w2ui;
            }

            if (!rec.record_id) {
                rec.record_id = generateUUIDv7();
                rec.created_by = profile;
                rec.updated_at = nowISO();
                rec.sync_status = 'draft';
                rec._workspace_op = 'added';
                if (rec.attribution === undefined || rec.attribution === '') {
                    if (col === 'timeline' || col === 'malware' || col === 'compromised_accounts' || col === 'network_indicators' || col === 'exfiltration') {
                        rec.attribution = profile.callsign;
                    }
                }
                nextStaged.push(rec);
                liveIds[rec.record_id] = true;
                continue;
            }

            liveIds[rec.record_id] = true;
            var masterMatch = masterById[rec.record_id];

            if (!masterMatch) {
                // Newly added draft record in analyst workspace
                rec.sync_status = 'draft';
                rec._workspace_op = 'added';
                if (!rec.created_by || rec.created_by.id === 'master') {
                    rec.created_by = profile;
                }
                var prevDraft = prevStagedById[rec.record_id];
                if (!prevDraft || diffRecordFields(prevDraft, rec).length > 0) {
                    rec.updated_at = nowISO();
                }
                nextStaged.push(rec);
            } else {
                // Record exists in Master: check if analyst modified any fields
                var fieldDiffs = diffRecordFields(masterMatch, rec);
                if (fieldDiffs.length > 0) {
                    rec.sync_status = 'draft';
                    rec._workspace_op = 'modified';
                    rec.created_by = profile;
                    rec._base_snapshot = deepClone(masterMatch);
                    var prevMod = prevStagedById[rec.record_id];
                    if (!prevMod || diffRecordFields(prevMod, rec).length > 0) {
                        rec.updated_at = nowISO();
                    }
                    nextStaged.push(rec);
                }
            }
        }

        shard.staged_records[col] = nextStaged;
    }

    return shard;
}

function countStagedChanges(shard) {
    if (!shard || !shard.staged_records) return 0;
    var total = 0;
    for (var i = 0; i < RECORD_COLLECTIONS.length; i++) {
        var list = shard.staged_records[RECORD_COLLECTIONS[i]];
        if (Array.isArray(list)) total += list.length;
    }
    return total;
}

/**
 * Human-readable summary of a record for diff/merge cards
 */
function summarizeRecord(collection, rec) {
    if (!rec) return '(Empty record)';
    switch (collection) {
        case 'timeline':
            return '[' + (rec.date_time || 'No Timestamp') + '] ' + (rec.event_host || 'Host?') + ' — ' + (rec.event_data || rec.notes || 'Timeline Event');
        case 'investigated_systems':
            return (rec.hostname || 'Unknown Host') + ' (' + (rec.verdict || 'Unclassified') + ') — ' + (rec.summary || '');
        case 'malware':
            return (rec.text || 'Unnamed File') + (rec.path_on_disk ? ' @ ' + rec.path_on_disk : '') + (rec.md5 ? ' [' + String(rec.md5).slice(0, 16) + '…]' : '');
        case 'compromised_accounts':
            return (rec.domain ? rec.domain + '\\' : '') + (rec.account_name || 'Unknown Account') + (rec.sid ? ' (' + rec.sid + ')' : '');
        case 'network_indicators':
            return (rec.ip || rec.domainname || 'IOC') + (rec.port ? ':' + rec.port : '') + (rec.context ? ' — ' + rec.context : '');
        case 'systems':
            return (rec.text || 'Unknown System') + (rec.ip ? ' (' + rec.ip + ')' : '') + (rec.os ? ' • ' + rec.os : '');
        case 'actions':
            return (rec.task || 'Action Item') + ' [' + (rec.status || 'Assigned') + ']';
        case 'casenotes':
            return rec.note || 'Case Note';
        case 'evidence':
            return (rec.name || 'Evidence') + (rec.hash ? ' [' + String(rec.hash).slice(0, 12) + '…]' : '');
        case 'exfiltration':
            return (rec.filename || 'Archive') + ' (' + (rec.stagingsystem || '?') + ' → ' + (rec.exfil_to || '?') + ')';
        case 'investigators':
            return (rec.text || '') + ' — ' + (rec.full_name || 'Investigator');
        default:
            return rec.text || rec.name || rec.record_id || 'Record';
    }
}

/**
 * Detect potential IOC/timestamp duplicates or edit conflicts against Master Case
 */
function findPotentialConflictInMaster(collection, candidate, masterList) {
    if (!Array.isArray(masterList) || masterList.length === 0) return null;

    var norm = function (v) { return String(v || '').trim().toLowerCase(); };

    for (var i = 0; i < masterList.length; i++) {
        var m = masterList[i];
        if (!m) continue;
        // Same record_id is handled as direct modification/conflict check
        if (m.record_id && candidate.record_id && m.record_id === candidate.record_id) {
            if (candidate._base_snapshot && m.updated_at && candidate._base_snapshot.updated_at && m.updated_at !== candidate._base_snapshot.updated_at) {
                var concurrentDiffs = diffRecordFields(candidate._base_snapshot, m);
                if (concurrentDiffs.length > 0) {
                    return {
                        reason: 'Concurrent Edit on Same Record (Updated in Master)',
                        matchField: 'record_id',
                        masterRecord: m
                    };
                }
            }
            continue;
        }

        if (collection === 'malware') {
            if (norm(candidate.md5) && norm(candidate.md5) === norm(m.md5)) {
                return { reason: 'Matching File Hash (' + candidate.md5 + ')', matchField: 'md5', masterRecord: m };
            }
            if (norm(candidate.text) && norm(candidate.text) === norm(m.text) && norm(candidate.hostname) === norm(m.hostname) && norm(candidate.hostname) !== '') {
                return { reason: 'Same Filename on Host (' + candidate.text + ' @ ' + candidate.hostname + ')', matchField: 'text', masterRecord: m };
            }
        } else if (collection === 'network_indicators') {
            if (norm(candidate.ip) && norm(candidate.ip) === norm(m.ip) && String(candidate.port || '') === String(m.port || '')) {
                return { reason: 'Duplicate IP/Port IOC (' + candidate.ip + (candidate.port ? ':' + candidate.port : '') + ')', matchField: 'ip', masterRecord: m };
            }
            if (norm(candidate.domainname) && norm(candidate.domainname) === norm(m.domainname)) {
                return { reason: 'Duplicate Domain IOC (' + candidate.domainname + ')', matchField: 'domainname', masterRecord: m };
            }
        } else if (collection === 'compromised_accounts') {
            if (norm(candidate.sid) && norm(candidate.sid) === norm(m.sid)) {
                return { reason: 'Duplicate Account SID (' + candidate.sid + ')', matchField: 'sid', masterRecord: m };
            }
            if (norm(candidate.account_name) && norm(candidate.account_name) === norm(m.account_name) && norm(candidate.domain) === norm(m.domain)) {
                return { reason: 'Duplicate Account (' + (candidate.domain ? candidate.domain + '\\' : '') + candidate.account_name + ')', matchField: 'account_name', masterRecord: m };
            }
        } else if (collection === 'systems') {
            if (norm(candidate.text) && norm(candidate.text) === norm(m.text)) {
                return { reason: 'Duplicate Hostname (' + candidate.text + ')', matchField: 'text', masterRecord: m };
            }
            if (norm(candidate.ip) && norm(candidate.ip) === norm(m.ip)) {
                return { reason: 'Duplicate System IP (' + candidate.ip + ')', matchField: 'ip', masterRecord: m };
            }
        } else if (collection === 'investigated_systems') {
            if (norm(candidate.hostname) && norm(candidate.hostname) === norm(m.hostname)) {
                return { reason: 'Host Already in Investigated Systems (' + candidate.hostname + ')', matchField: 'hostname', masterRecord: m };
            }
        } else if (collection === 'timeline') {
            if (norm(candidate.date_time) && norm(candidate.date_time) === norm(m.date_time) && norm(candidate.event_host) === norm(m.event_host)) {
                return {
                    reason: 'Identical Timestamp & Host (' + candidate.date_time + (candidate.event_host ? ' @ ' + candidate.event_host : '') + ')',
                    matchField: 'date_time',
                    masterRecord: m
                };
            }
        }
    }
    return null;
}

/**
 * Build a complete Merge Review Plan for the Merge Drawer UI
 */
function computeMergePlan(masterData, analystShard) {
    var items = [];
    var counts = { added: 0, modified: 0, conflicts: 0, total: 0 };
    if (!analystShard || !analystShard.staged_records) {
        return { items: items, counts: counts, analyst: analystShard ? analystShard.analyst : null };
    }

    for (var c = 0; c < RECORD_COLLECTIONS.length; c++) {
        var col = RECORD_COLLECTIONS[c];
        var stagedList = analystShard.staged_records[col] || [];
        var masterList = (masterData && masterData[col]) || [];

        var masterById = {};
        for (var m = 0; m < masterList.length; m++) {
            if (masterList[m] && masterList[m].record_id) {
                masterById[masterList[m].record_id] = masterList[m];
            }
        }

        for (var s = 0; s < stagedList.length; s++) {
            var st = stagedList[s];
            if (!st) continue;
            var directMaster = masterById[st.record_id] || null;
            var opType = directMaster ? 'modified' : 'added';
            var fieldDiffs = directMaster ? diffRecordFields(directMaster, st) : diffRecordFields({}, st);
            var conflictInfo = findPotentialConflictInMaster(col, st, masterList);

            if (opType === 'added') counts.added++;
            if (opType === 'modified') counts.modified++;
            if (conflictInfo) counts.conflicts++;
            counts.total++;

            var defaultResolution = 'commit';
            if (conflictInfo) {
                defaultResolution = opType === 'modified' ? 'update_existing' : 'update_existing';
            }

            items.push({
                item_key: col + '::' + st.record_id,
                collection: col,
                collection_label: COLLECTION_LABELS[col] || col,
                record_id: st.record_id,
                op: opType,
                summary: summarizeRecord(col, st),
                staged_record: deepClone(st),
                master_record: directMaster ? deepClone(directMaster) : (conflictInfo ? deepClone(conflictInfo.masterRecord) : null),
                field_diffs: fieldDiffs,
                conflict: conflictInfo ? {
                    reason: conflictInfo.reason,
                    matchField: conflictInfo.matchField,
                    master_record_id: conflictInfo.masterRecord.record_id,
                    master_summary: summarizeRecord(col, conflictInfo.masterRecord),
                    comparison_diffs: diffRecordFields(conflictInfo.masterRecord, st)
                } : null,
                default_resolution: defaultResolution
            });
        }
    }

    return {
        analyst: analystShard.analyst,
        counts: counts,
        items: items
    };
}

/**
 * Commit an analyst's staged work into Master Case according to chosen conflict resolutions:
 * resolution values per `item_key`:
 *   - 'commit' / 'keep_both': append as new record (or apply non-conflicting modification)
 *   - 'update_existing': merge non-empty fields onto matching Master record
 *   - 'skip': leave unstaged / skip committing to Master (removes from merge batch or keeps in draft if desired; `'skip'` keeps Master untouched and clears or retains based on `keepSkippedInDraft`)
 */
function executeMerge(masterData, analystShard, resolutionsMap, options) {
    var opts = options || {};
    var keepSkippedInDraft = opts.keepSkippedInDraft !== false;
    var plan = computeMergePlan(masterData, analystShard);
    var analyst = normalizeAuthor(analystShard && analystShard.analyst);
    var mergedCount = 0;
    var updatedCount = 0;
    var skippedCount = 0;
    var now = nowISO();

    var remainingStaged = {};
    for (var rc = 0; rc < RECORD_COLLECTIONS.length; rc++) {
        remainingStaged[RECORD_COLLECTIONS[rc]] = [];
    }

    for (var i = 0; i < plan.items.length; i++) {
        var item = plan.items[i];
        var choice = (resolutionsMap && resolutionsMap[item.item_key]) || item.default_resolution;
        var col = item.collection;
        if (!Array.isArray(masterData[col])) masterData[col] = [];
        var masterList = masterData[col];

        if (choice === 'skip') {
            skippedCount++;
            if (keepSkippedInDraft) {
                remainingStaged[col].push(deepClone(item.staged_record));
            }
            continue;
        }

        var cleanRec = deepClone(item.staged_record);
        delete cleanRec._workspace_op;
        delete cleanRec._base_snapshot;
        delete cleanRec.w2ui;
        cleanRec.sync_status = 'merged';
        cleanRec.updated_at = now;
        cleanRec.created_by = analyst;
        cleanRec.merged_by = analyst;
        cleanRec.merged_at = now;

        if (choice === 'update_existing' && (item.conflict || item.op === 'modified')) {
            var targetId = item.op === 'modified'
                ? item.record_id
                : (item.conflict && item.conflict.master_record_id);

            var targetIdx = -1;
            for (var m = 0; m < masterList.length; m++) {
                if (masterList[m] && masterList[m].record_id === targetId) {
                    targetIdx = m;
                    break;
                }
            }

            if (targetIdx !== -1) {
                var target = masterList[targetIdx];
                var keys = Object.keys(cleanRec);
                for (var k = 0; k < keys.length; k++) {
                    var key = keys[k];
                    if (key === 'recid' || key === 'record_id') continue;
                    var val = cleanRec[key];
                    if (val !== undefined && val !== null && val !== '') {
                        target[key] = val;
                    }
                }
                target.sync_status = 'merged';
                target.updated_at = now;
                target.merged_by = analyst;
                target.merged_at = now;
                target.created_by = analyst;
                updatedCount++;
                continue;
            }
        }

        if (item.op === 'modified' && choice !== 'keep_both') {
            var modIdx = -1;
            for (var mi = 0; mi < masterList.length; mi++) {
                if (masterList[mi] && masterList[mi].record_id === item.record_id) {
                    modIdx = mi;
                    break;
                }
            }
            if (modIdx !== -1) {
                cleanRec.recid = masterList[modIdx].recid || (modIdx + 1);
                masterList[modIdx] = cleanRec;
                updatedCount++;
                continue;
            }
        }

        // Either 'commit' for a brand-new item or 'keep_both' on a duplicate/conflict
        if (choice === 'keep_both' && item.op === 'modified') {
            cleanRec.record_id = generateUUIDv7();
        }
        cleanRec.recid = masterList.length + 1;
        masterList.push(cleanRec);
        mergedCount++;
    }

    // Re-index recids cleanly across Master collections & sync systems lookup for dropdowns
    for (var c = 0; c < RECORD_COLLECTIONS.length; c++) {
        var cname = RECORD_COLLECTIONS[c];
        var arr = masterData[cname] || [];
        for (var r = 0; r < arr.length; r++) {
            arr[r].recid = r + 1;
        }
    }

    // Ensure analyst is registered in masterData.analysts & masterData.investigators
    if (!Array.isArray(masterData.analysts)) masterData.analysts = [];
    var hasAnalyst = masterData.analysts.some(function (a) { return a && a.id === analyst.id; });
    if (!hasAnalyst) {
        masterData.analysts.push(analyst);
    }

    if (!Array.isArray(masterData.merge_history)) masterData.merge_history = [];
    var mergeEvent = {
        merge_id: generateUUIDv7(),
        analyst: analyst,
        timestamp: now,
        added_count: mergedCount,
        updated_count: updatedCount,
        skipped_count: skippedCount
    };
    masterData.merge_history.unshift(mergeEvent);
    if (masterData.merge_history.length > 100) {
        masterData.merge_history = masterData.merge_history.slice(0, 100);
    }

    analystShard.staged_records = remainingStaged;
    analystShard.updated_at = now;

    return {
        masterData: masterData,
        analystShard: analystShard,
        mergeEvent: mergeEvent,
        mergedCount: mergedCount,
        updatedCount: updatedCount,
        skippedCount: skippedCount
    };
}

module.exports = {
    STORAGE_FORMAT_VERSION: STORAGE_FORMAT_VERSION,
    RECORD_COLLECTIONS: RECORD_COLLECTIONS,
    COLLECTION_LABELS: COLLECTION_LABELS,
    ANALYST_PALETTE: ANALYST_PALETTE,
    generateUUIDv7: generateUUIDv7,
    ensureDirSync: ensureDirSync,
    deepClone: deepClone,
    nowISO: nowISO,
    normalizeAuthor: normalizeAuthor,
    ensureRecordMetadata: ensureRecordMetadata,
    migrateCaseData: migrateCaseData,
    atomicWriteJSONSync: atomicWriteJSONSync,
    appendJournalEntrySync: appendJournalEntrySync,
    getCaseWorkspacePaths: getCaseWorkspacePaths,
    syncCaseToSqliteWAL: syncCaseToSqliteWAL,
    loadCaseFromSqliteWAL: loadCaseFromSqliteWAL,
    createEmptyAnalystShard: createEmptyAnalystShard,
    loadAnalystShardsForCase: loadAnalystShardsForCase,
    saveAnalystShardToDisk: saveAnalystShardToDisk,
    buildCompositeViewForAnalyst: buildCompositeViewForAnalyst,
    extractAnalystDeltaFromComposite: extractAnalystDeltaFromComposite,
    countStagedChanges: countStagedChanges,
    diffRecordFields: diffRecordFields,
    summarizeRecord: summarizeRecord,
    computeMergePlan: computeMergePlan,
    executeMerge: executeMerge
};
