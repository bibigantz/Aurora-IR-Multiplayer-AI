function export_csv(grid) {
    const { remote } = require('electron');
    const { dialog } = remote;
    var selected = dialog.showSaveDialog({
        title: 'Export SOC Incident Response (SIR) Grid to CSV',
        defaultPath: 'SIR_' + grid.name.replace(/^grd_/, '') + '.csv',
        filters: [{ name: 'CSV File', extensions: ['csv'] }]
    });
    var selectedPath = normalizeDialogPath(selected);
    if (!selectedPath) {
        return false;
    }

    var exportCols = grid.columns.filter(function (c) { return c.field !== 'sync_status'; });
    var csv = exportCols.map(function (c) { return '"' + String(c.caption || '').replace(/"/g, '""') + '"'; }).join(',') + '\n';

    for (var i = 0; i < grid.records.length; i++) {
        var rowVals = [];
        for (var j = 0; j < exportCols.length; j++) {
            var raw = grid.records[i][exportCols[j].field];
            var clean = raw === undefined || raw === null ? '' : String(raw).replace(/"/g, '""');
            rowVals.push('"' + clean + '"');
        }
        csv += rowVals.join(',') + '\n';
    }

    var fs = require('fs');
    fs.writeFileSync(selectedPath, csv, 'utf8');
    if (typeof showAuroraToast === 'function') {
        showAuroraToast('Exported ' + grid.records.length + ' row(s) to CSV');
    }
    return true;
}
