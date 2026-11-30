function vt_connection_test() {
    var keyEl = document.getElementById('cfg-vt-key');
    var statusEl = document.getElementById('cfg-vt-status');
    var vtapikey = keyEl ? keyEl.value.trim() : (master_case_data.vtapikey || '');

    if (!vtapikey) {
        if (statusEl) statusEl.innerHTML = '<span class="hig-pill hig-pill-amber">Enter a VirusTotal API key first.</span>';
        else w2alert('Please specify a VirusTotal API key first.');
        return;
    }

    if (statusEl) statusEl.innerHTML = '<span style="color:var(--accent-blue);">Testing VirusTotal API…</span>';

    $.ajax({
        url: 'https://www.virustotal.com/vtapi/v2/file/report?apikey=' + encodeURIComponent(vtapikey) + '&resource=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
        headers: { 'Accept': 'application/json', 'Content-Type': 'application/json' },
        dataType: 'json',
        timeout: 6000,
        success: function (_data, _status, xhr) {
            if (xhr && xhr.status === 204) {
                if (statusEl) statusEl.innerHTML = '<span class="hig-pill hig-pill-amber">Rate limit reached (API key reachable).</span>';
                return;
            }
            if (statusEl) statusEl.innerHTML = '<span class="hig-pill hig-pill-green">✓ VirusTotal API Connected</span>';
            else showAuroraToast('VirusTotal API Connected');
        },
        error: function (xhr) {
            var msg = xhr.status === 403 ? 'Invalid VirusTotal API key (HTTP 403).' : 'Could not reach VirusTotal API.';
            if (statusEl) statusEl.innerHTML = '<span class="hig-pill hig-pill-red">✕ ' + msg + '</span>';
            else w2alert(msg);
        }
    });
}

function check_vt(grid, recid) {
    var vtapikey = String(master_case_data.vtapikey || '').trim();
    var rec = grid.get(recid);
    var resource = rec ? String(rec.md5 || '').trim() : '';

    if (!vtapikey) {
        openCasePopup('vt');
        showAuroraToast('Enter your VirusTotal API key first');
        return;
    }
    if (!resource) {
        w2alert('This row has no MD5/SHA1/SHA256 hash to query on VirusTotal.');
        return;
    }

    $.ajax({
        url: 'https://www.virustotal.com/vtapi/v2/file/report?apikey=' + encodeURIComponent(vtapikey) + '&resource=' + encodeURIComponent(resource),
        headers: { 'Accept': 'application/json', 'Content-Type': 'application/json' },
        dataType: 'json',
        timeout: 6000,
        success: function (data, _status, xhr) {
            if (xhr && xhr.status === 204) {
                w2alert('VirusTotal API rate limit exceeded. Try again in a minute.');
                return;
            }
            if (data && data.response_code === 1 && data.positives > 0) {
                grid.set(recid, { vt: 'infected' });
                showAuroraToast('VirusTotal: Malicious (' + data.positives + '/' + data.total + ')');
            } else if (data && data.response_code === 1 && data.positives === 0) {
                grid.set(recid, { vt: 'clean' });
                showAuroraToast('VirusTotal: Clean (0 detections)');
            } else {
                grid.set(recid, { vt: 'noresult' });
                showAuroraToast('VirusTotal: Hash not found in corpus');
            }
            syncAllChanges();
        },
        error: function (xhr) {
            if (xhr.status === 403) w2alert('VirusTotal API key invalid or rate-limited.');
            else w2alert('Connection error querying VirusTotal.');
        }
    });
}
