/**
 * Aurora IR — Row Image & Screenshot Attachments (Clipboard Paste, File Picker, Drag & Drop, Lightbox)
 *
 * Allows SOC analysts to attach evidence screenshots directly to any row in any grid:
 * - Paste directly from Snipping Tool / Clipboard (`Ctrl+V` inside modal or on any selected row)
 * - Select one or more image files from disk (PNG, JPG, GIF, WebP, BMP)
 * - Drag & drop image files onto the dropzone
 * - Smart canvas resizing/compression so `.fox` & `.sqlite` case files stay fast & portable
 * - Multiplayer-safe: stored on `record.attachments` so Analyst Shards & Master Merge sync seamlessly
 */

(function () {
    'use strict';

    var _attGridName = null;
    var _attRecId = null;
    var _quickAddPendingImages = [];

    function esc(str) {
        if (str === null || str === undefined) return '';
        return String(str)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;');
    }

    function getTargetGridAndRecord() {
        if (!_attGridName || !w2ui[_attGridName]) return null;
        var g = w2ui[_attGridName];
        var rec = g.get(_attRecId);
        if (!rec) return null;
        if (!Array.isArray(rec.attachments)) rec.attachments = [];
        return { grid: g, record: rec };
    }

    function getRecordHeadline(rec) {
        if (!rec) return '';
        return rec.event_data || rec.hostname || rec.text || rec.account_name || rec.ip || rec.domainname || rec.filename || rec.task || rec.note || rec.name || ('Row #' + rec.recid);
    }

    /**
     * Render clickable cell badge OR live inline screenshot thumbnail(s) when enabled in Customization Studio
     */
    window.renderAttachmentsCell = function (gridName, record) {
        if (!record) return '';
        var list = Array.isArray(record.attachments) ? record.attachments : [];
        var count = list.length;
        var recid = record.recid;
        var inlineMode = !!(window.auroraStudioConfig && window.auroraStudioConfig.inlineImageThumbnails === true);

        if (count > 0 && inlineMode) {
            var first = list[0];
            var extraBadge = count > 1 ? '<span class="row-att-inline-more">+' + (count - 1) + '</span>' : '';
            return '<div class="row-att-inline-wrap" title="Click to view all ' + count + ' attached image(s)" ' +
                'onclick="event.stopPropagation(); openRowAttachmentsModal(\'' + gridName + '\',' + recid + ')">' +
                '<img class="row-att-inline-thumb" src="' + first.dataUrl + '" alt="Evidence">' +
                extraBadge +
                '</div>';
        }

        if (count > 0) {
            return '<button type="button" class="row-att-pill has-items" title="View or add ' + count + ' attached image(s)" ' +
                'onclick="event.stopPropagation(); openRowAttachmentsModal(\'' + gridName + '\',' + recid + ')">' +
                '<i class="fa fa-image"></i> ' + count + '</button>';
        }
        return '<button type="button" class="row-att-pill empty" title="Paste (Ctrl+V) or attach image to this row" ' +
            'onclick="event.stopPropagation(); openRowAttachmentsModal(\'' + gridName + '\',' + recid + ')">' +
            '<i class="fa fa-camera"></i></button>';
    };

    /* ======================================================================
       Quick-Add Pending Image Staging (Paste Ctrl+V inside Quick-Add Bar!)
       ====================================================================== */

    window.getQuickAddPendingImages = function () {
        return _quickAddPendingImages.slice();
    };

    window.clearQuickAddPendingImages = function () {
        _quickAddPendingImages = [];
        window.renderQuickAddImagePreviewChip();
    };

    window.removeQuickAddPendingImage = function (idx) {
        if (idx >= 0 && idx < _quickAddPendingImages.length) {
            _quickAddPendingImages.splice(idx, 1);
            window.renderQuickAddImagePreviewChip();
        }
    };

    window.renderQuickAddImagePreviewChip = function () {
        var host = document.getElementById('qa-pending-imgs-chip');
        if (!host) return;
        if (_quickAddPendingImages.length === 0) {
            host.innerHTML = '';
            host.style.display = 'none';
            return;
        }
        var lastImg = _quickAddPendingImages[_quickAddPendingImages.length - 1];
        host.style.display = 'inline-flex';
        host.innerHTML =
            '<span class="qa-img-chip" title="' + _quickAddPendingImages.length + ' screenshot(s) ready to attach when you click + Add">' +
            '  <img src="' + lastImg.dataUrl + '" alt="preview">' +
            '  <span>' + _quickAddPendingImages.length + ' img</span>' +
            '  <button type="button" onclick="clearQuickAddPendingImages()" title="Clear staged screenshots">×</button>' +
            '</span>';
    };

    function stageImageForQuickAdd(rawDataUrl, fileName, mimeHint) {
        optimizeImageDataUrl(rawDataUrl, mimeHint || 'image/png', function (optUrl, outMime) {
            var profile = typeof getActiveAnalystProfile === 'function' ? getActiveAnalystProfile() : { callsign: 'SOC' };
            _quickAddPendingImages.push({
                id: 'img_' + Date.now() + '_' + Math.floor(Math.random() * 10000),
                name: fileName || ('quickadd_' + new Date().toISOString().slice(11, 19).replace(/:/g, '-') + (outMime === 'image/jpeg' ? '.jpg' : '.png')),
                caption: '',
                mime: outMime,
                dataUrl: optUrl,
                added_at: new Date().toISOString().slice(0, 19).replace('T', ' ') + ' UTC',
                added_by: profile.callsign || 'SOC'
            });
            window.renderQuickAddImagePreviewChip();
            showAuroraToast('Screenshot attached to Quick-Add (' + _quickAddPendingImages.length + ' ready — press Enter to log)');
        });
    }

    window.pickImageForQuickAdd = function () {
        try {
            var remote = require('electron').remote;
            var fs = require('fs');
            var path = require('path');
            if (remote && remote.dialog && typeof remote.dialog.showOpenDialog === 'function') {
                var picked = remote.dialog.showOpenDialog({
                    title: 'Select Image(s) for Quick-Add Row',
                    properties: ['openFile', 'multiSelections'],
                    filters: [{ name: 'Images', extensions: ['png', 'jpg', 'jpeg', 'gif', 'webp', 'bmp'] }]
                });
                if (picked && picked.length > 0) {
                    for (var i = 0; i < picked.length; i++) {
                        var fp = picked[i];
                        var ext = path.extname(fp).toLowerCase().replace('.', '') || 'png';
                        var mime = ext === 'jpg' || ext === 'jpeg' ? 'image/jpeg' : ('image/' + ext);
                        var rawUrl = 'data:' + mime + ';base64,' + fs.readFileSync(fp).toString('base64');
                        stageImageForQuickAdd(rawUrl, path.basename(fp), mime);
                    }
                    return;
                }
            }
        } catch (_) {}

        var inp = document.getElementById('qa-att-file-input');
        if (inp) {
            inp.value = '';
            inp.click();
        }
    };

    window.handleQuickAddFileInput = function (fileList) {
        if (!fileList || fileList.length === 0) return;
        for (var i = 0; i < fileList.length; i++) {
            (function (file) {
                if (!file || (file.type && file.type.indexOf('image/') !== 0)) return;
                var reader = new FileReader();
                reader.onload = function (ev) {
                    stageImageForQuickAdd(ev.target.result, file.name || 'image.png', file.type || 'image/png');
                };
                reader.readAsDataURL(file);
            })(fileList[i]);
        }
    };

    /**
     * Compress/resize an image dataUrl to keep `.fox` files fast & crisp (max 1600px wide)
     */
    function optimizeImageDataUrl(rawDataUrl, mimeHint, callback) {
        try {
            var img = new Image();
            img.onload = function () {
                try {
                    var maxW = 1600;
                    var maxH = 1200;
                    var w = img.naturalWidth || img.width;
                    var h = img.naturalHeight || img.height;
                    var scale = Math.min(1, maxW / Math.max(w, 1), maxH / Math.max(h, 1));
                    var outW = Math.max(1, Math.round(w * scale));
                    var outH = Math.max(1, Math.round(h * scale));

                    var canvas = document.createElement('canvas');
                    canvas.width = outW;
                    canvas.height = outH;
                    var ctx = canvas.getContext('2d');
                    ctx.fillStyle = '#FFFFFF';
                    ctx.fillRect(0, 0, outW, outH);
                    ctx.drawImage(img, 0, 0, outW, outH);

                    // Use JPEG 0.86 for large screenshots to keep case files compact, PNG for tiny/crisp icons
                    var outMime = (outW * outH > 250000) ? 'image/jpeg' : 'image/png';
                    var compressed = outMime === 'image/jpeg'
                        ? canvas.toDataURL('image/jpeg', 0.86)
                        : canvas.toDataURL('image/png');
                    callback(compressed, outMime);
                } catch (_) {
                    callback(rawDataUrl, mimeHint || 'image/png');
                }
            };
            img.onerror = function () {
                callback(rawDataUrl, mimeHint || 'image/png');
            };
            img.src = rawDataUrl;
        } catch (_) {
            callback(rawDataUrl, mimeHint || 'image/png');
        }
    }

    function appendImageToRecord(gridName, recid, dataUrl, fileName, mimeType, silentOpen) {
        if (!w2ui[gridName]) return;
        if (!isCurrentWorkspaceEditable()) {
            showAuroraToast('Unlock Master or switch to an Analyst Tab to attach images');
            return;
        }
        var g = w2ui[gridName];
        var rec = g.get(recid);
        if (!rec) return;
        if (!Array.isArray(rec.attachments)) rec.attachments = [];

        var profile = typeof getActiveAnalystProfile === 'function' ? getActiveAnalystProfile() : { callsign: 'SOC' };
        var attObj = {
            id: 'img_' + Date.now() + '_' + Math.floor(Math.random() * 10000),
            name: fileName || ('screenshot_' + new Date().toISOString().slice(11, 19).replace(/:/g, '-') + '.png'),
            caption: '',
            mime: mimeType || 'image/png',
            dataUrl: dataUrl,
            added_at: new Date().toISOString().slice(0, 19).replace('T', ' ') + ' UTC',
            added_by: profile.callsign || 'SOC'
        };

        rec.attachments.push(attObj);
        g.refresh();
        syncAllChanges();

        if (_attGridName === gridName && _attRecId === recid) {
            renderRowAttachmentsGallery();
        }
        if (!silentOpen) {
            showAuroraToast('Attached image to row #' + recid + ' (' + rec.attachments.length + ' total)');
        }
    }

    window.openRowAttachmentsModal = function (gridName, recid) {
        if (!w2ui[gridName]) return;
        var g = w2ui[gridName];
        var targetRecId = recid;
        if (targetRecId === undefined || targetRecId === null) {
            var sel = g.getSelection();
            if (!sel || sel.length === 0) {
                showAuroraToast('Select a row in the table first to attach or view images');
                return;
            }
            targetRecId = sel[0];
        }
        var rec = g.get(targetRecId);
        if (!rec) return;

        _attGridName = gridName;
        _attRecId = targetRecId;

        var modal = document.getElementById('modal-row-attachments');
        if (!modal) return;

        var subEl = document.getElementById('row-att-subtitle');
        if (subEl) {
            var headline = String(getRecordHeadline(rec)).slice(0, 95);
            subEl.textContent = gridName.replace(/^grd_/, '').replace(/_/g, ' ').toUpperCase() + ' • Row #' + targetRecId + ' — ' + headline;
        }

        renderRowAttachmentsGallery();
        modal.classList.add('open');
    };

    window.closeRowAttachmentsModal = function () {
        var modal = document.getElementById('modal-row-attachments');
        if (modal) modal.classList.remove('open');
    };

    function renderRowAttachmentsGallery() {
        var host = document.getElementById('row-att-gallery');
        if (!host) return;
        var ctx = getTargetGridAndRecord();
        if (!ctx) {
            host.innerHTML = '';
            return;
        }
        var list = ctx.record.attachments || [];
        var editable = isCurrentWorkspaceEditable();

        var countBadge = document.getElementById('row-att-count-pill');
        if (countBadge) countBadge.textContent = list.length + (list.length === 1 ? ' image' : ' images');

        if (list.length === 0) {
            host.innerHTML =
                '<div style="text-align:center;padding:28px 16px;color:var(--text-tertiary);">' +
                '  <div style="font-size:28px;margin-bottom:6px;">🖼️</div>' +
                '  <div style="font-size:13px;font-weight:600;color:var(--text-secondary);margin-bottom:4px;">No screenshots attached to this row yet</div>' +
                '  <div style="font-size:12px;">Press <strong>Ctrl+V</strong> to paste a screenshot from your clipboard, drop an image above, or click <strong>Select Image File…</strong></div>' +
                '</div>';
            return;
        }

        var html = '<div class="row-att-grid">';
        for (var i = 0; i < list.length; i++) {
            var item = list[i];
            html +=
                '<div class="row-att-card">' +
                '  <div class="row-att-thumb-wrap" onclick="openRowImageLightbox(' + i + ')" title="Click to view full-size">' +
                '    <img src="' + item.dataUrl + '" alt="' + esc(item.name) + '">' +
                '    <span class="row-att-zoom-hint"><i class="fa fa-search-plus"></i> View</span>' +
                '  </div>' +
                '  <div class="row-att-meta">' +
                '    <input type="text" class="hig-input" style="height:26px;font-size:11.5px;margin-bottom:6px;" ' +
                (editable ? '' : 'disabled ') +
                '      placeholder="Add screenshot caption or note…" value="' + esc(item.caption || '') + '" ' +
                '      onchange="updateRowAttachmentCaption(' + i + ', this.value)">' +
                '    <div class="row-att-footer-row">' +
                '      <span class="mono-cell" style="font-size:10.5px;color:var(--text-tertiary);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:155px;" title="' + esc(item.name) + '">' + esc(item.added_by || 'SOC') + ' • ' + esc(item.name) + '</span>' +
                '      <div>' +
                '        <button type="button" class="hig-btn hig-btn-subtle" style="height:22px;padding:0 6px;font-size:11px;" title="Save image to disk" onclick="exportRowAttachmentImage(' + i + ')"><i class="fa fa-download"></i></button>' +
                (editable ? '<button type="button" class="hig-btn hig-btn-subtle" style="height:22px;padding:0 6px;font-size:11px;color:#D70015;" title="Remove image" onclick="deleteRowAttachment(' + i + ')"><i class="fa fa-trash"></i></button>' : '') +
                '      </div>' +
                '    </div>' +
                '  </div>' +
                '</div>';
        }
        html += '</div>';
        host.innerHTML = html;
    }

    window.updateRowAttachmentCaption = function (idx, val) {
        var ctx = getTargetGridAndRecord();
        if (!ctx || !ctx.record.attachments[idx]) return;
        ctx.record.attachments[idx].caption = String(val || '').trim();
        syncAllChanges();
    };

    window.deleteRowAttachment = function (idx) {
        var ctx = getTargetGridAndRecord();
        if (!ctx || !ctx.record.attachments[idx]) return;
        ctx.record.attachments.splice(idx, 1);
        ctx.grid.refresh();
        syncAllChanges();
        renderRowAttachmentsGallery();
        showAuroraToast('Removed image attachment');
    };

    window.exportRowAttachmentImage = function (idx) {
        var ctx = getTargetGridAndRecord();
        if (!ctx || !ctx.record.attachments[idx]) return;
        var item = ctx.record.attachments[idx];
        var ext = (item.mime && item.mime.indexOf('jpeg') !== -1) ? 'jpg' : 'png';
        var baseName = (item.name || ('evidence_' + (idx + 1) + '.' + ext)).replace(/[\\/:*?"<>|]/g, '_');
        if (!/\.(png|jpg|jpeg|gif|webp)$/i.test(baseName)) baseName += '.' + ext;

        try {
            var remote = require('electron').remote;
            var chosen = normalizeDialogPath(remote.dialog.showSaveDialog({
                title: 'Save Attached Evidence Image',
                defaultPath: baseName,
                filters: [{ name: 'Image', extensions: [ext, 'png', 'jpg'] }]
            }));
            if (chosen) {
                var b64 = String(item.dataUrl || '').replace(/^data:image\/[a-zA-Z0-9+.-]+;base64,/, '');
                require('fs').writeFileSync(chosen, Buffer.from(b64, 'base64'));
                showAuroraToast('Saved image: ' + require('path').basename(chosen));
            }
        } catch (_) {
            var a = document.createElement('a');
            a.href = item.dataUrl;
            a.download = baseName;
            a.click();
        }
    };

    window.openRowImageLightbox = function (idx) {
        var ctx = getTargetGridAndRecord();
        if (!ctx || !ctx.record.attachments[idx]) return;
        var item = ctx.record.attachments[idx];
        var lb = document.getElementById('modal-image-lightbox');
        var img = document.getElementById('lightbox-full-img');
        var cap = document.getElementById('lightbox-caption-text');
        if (!lb || !img) return;
        img.src = item.dataUrl;
        if (cap) {
            cap.textContent = (item.caption ? (item.caption + ' — ') : '') + item.name + (item.added_at ? (' (' + item.added_at + ')') : '');
        }
        lb.classList.add('open');
    };

    window.closeRowImageLightbox = function () {
        var lb = document.getElementById('modal-image-lightbox');
        if (lb) lb.classList.remove('open');
    };

    /**
     * Paste image from Electron native clipboard (works with Win+Shift+S / PrintScreen / Copy Image)
     */
    window.pasteImageFromClipboardToActiveRow = function (explicitGrid, explicitRecId) {
        var gName = explicitGrid || _attGridName;
        var rId = explicitRecId !== undefined ? explicitRecId : _attRecId;
        if (!gName || !w2ui[gName]) return false;

        try {
            var electron = require('electron');
            if (electron && electron.clipboard && typeof electron.clipboard.readImage === 'function') {
                var nativeImg = electron.clipboard.readImage();
                if (nativeImg && typeof nativeImg.isEmpty === 'function' && !nativeImg.isEmpty()) {
                    var rawUrl = nativeImg.toDataURL();
                    optimizeImageDataUrl(rawUrl, 'image/png', function (optUrl, outMime) {
                        appendImageToRecord(gName, rId, optUrl, 'clipboard_' + new Date().toISOString().slice(11, 19).replace(/:/g, '-') + (outMime === 'image/jpeg' ? '.jpg' : '.png'), outMime);
                    });
                    return true;
                }
            }
        } catch (_) {}

        if (!explicitGrid) {
            showAuroraToast('No image found on clipboard. Copy a screenshot (Win+Shift+S) and press Ctrl+V.');
        }
        return false;
    };

    /**
     * Select one or more image files from disk (Electron native dialog or HTML file input fallback)
     */
    window.selectImageFilesForActiveRow = function () {
        var ctx = getTargetGridAndRecord();
        if (!ctx) return;
        if (!isCurrentWorkspaceEditable()) {
            showAuroraToast('Unlock Master or switch to an Analyst Tab to attach images');
            return;
        }

        try {
            var remote = require('electron').remote;
            var fs = require('fs');
            var path = require('path');
            if (remote && remote.dialog && typeof remote.dialog.showOpenDialog === 'function') {
                var picked = remote.dialog.showOpenDialog({
                    title: 'Select Evidence Image(s)',
                    properties: ['openFile', 'multiSelections'],
                    filters: [{ name: 'Images', extensions: ['png', 'jpg', 'jpeg', 'gif', 'webp', 'bmp'] }]
                });
                if (picked && picked.length > 0) {
                    var targetG = _attGridName;
                    var targetR = _attRecId;
                    for (var i = 0; i < picked.length; i++) {
                        (function (filePath) {
                            var ext = path.extname(filePath).toLowerCase().replace('.', '') || 'png';
                            var mime = ext === 'jpg' || ext === 'jpeg' ? 'image/jpeg' : ('image/' + ext);
                            var b64 = fs.readFileSync(filePath).toString('base64');
                            var rawUrl = 'data:' + mime + ';base64,' + b64;
                            optimizeImageDataUrl(rawUrl, mime, function (optUrl, outMime) {
                                appendImageToRecord(targetG, targetR, optUrl, path.basename(filePath), outMime);
                            });
                        })(picked[i]);
                    }
                    return;
                }
            }
        } catch (_) {}

        // Browser / fallback file input
        var inp = document.getElementById('row-att-file-input');
        if (inp) {
            inp.value = '';
            inp.click();
        }
    };

    window.handleRowAttachmentFileInput = function (fileList) {
        if (!fileList || fileList.length === 0) return;
        var targetG = _attGridName;
        var targetR = _attRecId;
        if (!targetG) return;

        for (var i = 0; i < fileList.length; i++) {
            (function (file) {
                if (!file || (file.type && file.type.indexOf('image/') !== 0)) return;
                var reader = new FileReader();
                reader.onload = function (ev) {
                    optimizeImageDataUrl(ev.target.result, file.type || 'image/png', function (optUrl, outMime) {
                        appendImageToRecord(targetG, targetR, optUrl, file.name || 'image.png', outMime);
                    });
                };
                reader.readAsDataURL(file);
            })(fileList[i]);
        }
    };

    window.handleRowAttachmentDrop = function (ev) {
        ev.preventDefault();
        ev.stopPropagation();
        var dz = document.getElementById('row-att-dropzone');
        if (dz) dz.classList.remove('drag-over');
        if (ev.dataTransfer && ev.dataTransfer.files && ev.dataTransfer.files.length > 0) {
            window.handleRowAttachmentFileInput(ev.dataTransfer.files);
        }
    };

    function readElectronClipboardImageUrl() {
        try {
            var electron = require('electron');
            if (electron && electron.clipboard && typeof electron.clipboard.readImage === 'function') {
                var nativeImg = electron.clipboard.readImage();
                if (nativeImg && typeof nativeImg.isEmpty === 'function' && !nativeImg.isEmpty()) {
                    return nativeImg.toDataURL();
                }
            }
        } catch (_) {}
        return null;
    }

    function detectFocusedRowRecId(gridObj, activeEl) {
        // 1. If user is editing inline inside a w2ui grid cell, find the row's recid from parent <tr recid="...">
        if (activeEl && typeof activeEl.closest === 'function') {
            var tr = activeEl.closest('tr[recid]');
            if (tr) {
                var attrId = tr.getAttribute('recid');
                if (attrId !== null && attrId !== '') {
                    var numId = Number(attrId);
                    return isNaN(numId) ? attrId : numId;
                }
            }
        }
        // 2. Otherwise use currently selected row in the active grid
        if (gridObj && typeof gridObj.getSelection === 'function') {
            var sel = gridObj.getSelection();
            if (sel && sel.length > 0) return sel[0];
        }
        return null;
    }

    // Global Ctrl+V listener:
    // 1) Inside Attachments Modal -> adds image to that row
    // 2) Inside Quick-Add Bar (Event Summary or any Quick-Add input) -> stages image onto the Quick-Add row
    // 3) Inside ANY Grid Row or Inline Cell Editor -> adds image straight into that row's Imgs column!
    document.addEventListener('paste', function (ev) {
        var modal = document.getElementById('modal-row-attachments');
        var modalOpen = modal && modal.classList.contains('open');

        var ae = document.activeElement;
        var qaBar = document.getElementById('quick-add-bar');
        var inQuickAdd = !!(ae && qaBar && qaBar.contains(ae));
        var mainEl = document.getElementById('main');
        var inMainGrid = !!(ae && mainEl && mainEl.contains(ae));
        var tag = ae ? (ae.tagName || '').toUpperCase() : '';
        var inOtherTextInput = (tag === 'INPUT' || tag === 'TEXTAREA') && !inQuickAdd && !inMainGrid;

        var items = ev.clipboardData && ev.clipboardData.items ? ev.clipboardData.items : [];
        var imageFile = null;
        var hasText = false;
        for (var i = 0; i < items.length; i++) {
            if (items[i].type && items[i].type.indexOf('image/') === 0) {
                imageFile = items[i].getAsFile();
            } else if (items[i].type === 'text/plain') {
                hasText = true;
            }
        }

        // Electron native fallback when Windows clipboard holds a bitmap (e.g. Win+Shift+S) without DOM file item
        var electronImgUrl = (!imageFile && !hasText) ? readElectronClipboardImageUrl() : null;
        if (!imageFile && !electronImgUrl) return;

        // 1. Attachments Modal open
        if (modalOpen) {
            ev.preventDefault();
            if (imageFile) {
                window.handleRowAttachmentFileInput([imageFile]);
            } else if (electronImgUrl) {
                window.pasteImageFromClipboardToActiveRow();
            }
            return;
        }

        // 2. Quick-Add Bar (Event Summary or any Quick-Add field)
        if (inQuickAdd) {
            ev.preventDefault();
            if (imageFile) {
                var qaReader = new FileReader();
                qaReader.onload = function (loadEv) {
                    stageImageForQuickAdd(loadEv.target.result, imageFile.name || 'quickadd_paste.png', imageFile.type || 'image/png');
                };
                qaReader.readAsDataURL(imageFile);
            } else if (electronImgUrl) {
                stageImageForQuickAdd(electronImgUrl, 'quickadd_clipboard.png', 'image/png');
            }
            return;
        }

        // 3. Any Grid Row (selected row OR while typing inside any cell of that row!)
        if (!inOtherTextInput && typeof MODULE_TO_GRID === 'object' && MODULE_TO_GRID[active_module_id]) {
            var gName = MODULE_TO_GRID[active_module_id];
            var g = w2ui[gName];
            var targetRecId = detectFocusedRowRecId(g, ae);
            if (g && targetRecId !== null && targetRecId !== undefined) {
                ev.preventDefault();
                if (imageFile) {
                    var rowReader = new FileReader();
                    rowReader.onload = function (loadEv) {
                        optimizeImageDataUrl(loadEv.target.result, imageFile.type || 'image/png', function (optUrl, outMime) {
                            appendImageToRecord(gName, targetRecId, optUrl, 'pasted_row_' + targetRecId + (outMime === 'image/jpeg' ? '.jpg' : '.png'), outMime);
                        });
                    };
                    rowReader.readAsDataURL(imageFile);
                } else if (electronImgUrl) {
                    optimizeImageDataUrl(electronImgUrl, 'image/png', function (optUrl, outMime) {
                        appendImageToRecord(gName, targetRecId, optUrl, 'pasted_row_' + targetRecId + (outMime === 'image/jpeg' ? '.jpg' : '.png'), outMime);
                    });
                }
            }
        }
    });
})();
