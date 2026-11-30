function misp_connection_test() {
    var mispserverEl = document.getElementById('cfg-misp-url');
    var mispapikeyEl = document.getElementById('cfg-misp-key');
    var mispeventEl = document.getElementById('cfg-misp-event');
    var statusEl = document.getElementById('cfg-misp-status');

    var mispserver = (mispserverEl ? mispserverEl.value.trim() : (master_case_data.mispserver || '')).replace(/\/+$/, '');
    var mispapikey = mispapikeyEl ? mispapikeyEl.value.trim() : (master_case_data.mispapikey || '');
    var mispeventid = mispeventEl ? mispeventEl.value.trim() : (master_case_data.mispeventid || '');

    if (!mispserver || !mispapikey || !mispeventid) {
        if (statusEl) statusEl.innerHTML = '<span class="hig-pill hig-pill-amber">Enter MISP URL, API Key, and Event ID first.</span>';
        else w2alert('Please enter MISP Server URL, API Key, and Event ID first.');
        return;
    }

    if (statusEl) statusEl.innerHTML = '<span style="color:var(--accent-blue);">Testing MISP connection…</span>';

    $.ajax({
        url: mispserver + '/events/' + mispeventid,
        headers: {
            'Authorization': mispapikey,
            'Accept': 'application/json',
            'Content-Type': 'application/json'
        },
        dataType: 'json',
        timeout: 6000,
        success: function (data) {
            var info = (data && data.Event && data.Event.info) ? data.Event.info : mispeventid;
            if (statusEl) statusEl.innerHTML = '<span class="hig-pill hig-pill-green">✓ Connected to MISP Event: ' + info + '</span>';
            else showAuroraToast('MISP Connected: ' + info);
        },
        error: function (xhr) {
            var msg = 'Connection failed — verify MISP URL and network reachability.';
            if (xhr.status === 403) msg = 'HTTP 403 Forbidden — check MISP API Key.';
            else if (xhr.status === 404) msg = 'HTTP 404 — MISP Event ID/UUID not found.';
            if (statusEl) statusEl.innerHTML = '<span class="hig-pill hig-pill-red">✕ ' + msg + '</span>';
            else w2alert(msg);
        }
    });
}

function add_attributes_misp(grid, selection) {
    grid.save();
    var mispserver = String(master_case_data.mispserver || '').trim().replace(/\/+$/, '');
    var mispapikey = String(master_case_data.mispapikey || '').trim();
    var mispeventid = String(master_case_data.mispeventid || '').trim();

    if (!(mispserver && mispapikey && mispeventid)) {
        w2popup.close();
        openCasePopup('misp');
        showAuroraToast('Configure MISP credentials first');
        return;
    }

    var misp_object = [];
    for (var i = 0; i < selection.length; i++) {
        var record = grid.get(selection[i]);
        if (!record) continue;
        misp_object.push({
            value: String(record.value || ''),
            type: String(record.misp_field_type || 'filename'),
            comment: record.comment ? String(record.comment) : ''
        });
    }

    if (misp_object.length === 0) {
        w2alert('Select at least one indicator row first.');
        return;
    }

    $.ajax({
        url: mispserver + '/attributes/add/' + mispeventid,
        headers: {
            'Authorization': mispapikey,
            'Accept': 'application/json',
            'Content-Type': 'application/json'
        },
        dataType: 'json',
        data: JSON.stringify(misp_object),
        method: 'POST',
        timeout: 6000,
        success: function () {
            w2popup.close();
            showAuroraToast('Pushed ' + misp_object.length + ' attribute(s) to MISP');
        },
        error: function (xhr, _textStatus, errorMessage) {
            if (xhr.status === 403) w2alert('MISP HTTP 403: Invalid API key or insufficient permissions.');
            else if (xhr.status === 404) w2alert('MISP Event ID/UUID not found.');
            else w2alert('MISP Connection Error: ' + (errorMessage || 'Check server address.'));
        }
    });
}
