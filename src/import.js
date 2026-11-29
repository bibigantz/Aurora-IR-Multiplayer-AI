import_lines = [];
import_fieldset = [];
import_grid = null;
firstline = [];

function show_import_dialog(grid) {
    if (!isCurrentWorkspaceEditable()) {
        showAuroraToast('Switch to an Analyst Workspace tab before importing CSV data');
        return;
    }

    const { remote } = require('electron');
    const { dialog } = remote;
    var selected = dialog.showOpenDialog({
        title: 'Import CSV Artifacts',
        filters: [{ name: 'CSV File', extensions: ['csv', 'txt'] }]
    });
    var chosen = normalizeDialogPath(selected);
    if (!chosen) return;

    var fs = require('fs');
    var filebuffer = fs.readFileSync(chosen).toString('utf8');

    var fieldset = [];
    import_fieldset = [];
    import_grid = grid;

    for (var i = 0; i < grid.columns.length; i++) {
        var cap = grid.columns[i].caption;
        var fld = grid.columns[i].field;
        if (cap === 'Added' || cap === 'Date added' || fld === 'sync_status') continue;
        fieldset.push(cap);
        import_fieldset.push(fld);
    }

    import_lines = filebuffer.split(/(?:\r\n|\n)+/).filter(function (l) { return l.trim().length > 0; });
    openImportPopup(fieldset, import_lines, import_fieldset);
}

function import_data() {
    if (import_lines.length < 1) {
        w2alert('Could not import: Empty CSV file.');
        w2popup.close();
        return;
    }
    w2ui.grd_import_mapping.save();

    var mappings = [];
    for (var i = 0; i < w2ui.grd_import_mapping.records.length; i++) {
        var rcd = w2ui.grd_import_mapping.records[i];
        if (!rcd.csv) continue;
        mappings.push({ field: rcd.fieldname, column: firstline.indexOf(rcd.csv) });
    }

    // Start at line 1 to skip CSV header row
    var startRow = import_lines.length > 1 ? 1 : 0;
    for (var row = startRow; row < import_lines.length; row++) {
        var fields = CSVtoArray(import_lines[row]) || CSVtoArrayEasy(import_lines[row]);
        if (!fields) continue;
        var rowData = { date_added: Date.now() };
        for (var j = 0; j < mappings.length; j++) {
            rowData[mappings[j].field] = fields[mappings[j].column];
        }
        import_grid.add(createStampedRecord(import_grid, rowData));
    }

    import_grid.refresh();
    syncAllChanges();
    w2popup.close();
}
