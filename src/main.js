const path = require('path')
const { app, BrowserWindow, Menu, ipcMain } = require('electron')
const llmService = require('./backend/llm_service')

let win

global.Dirty = {
    is_dirty: false
}

function getAIConfigPath() {
    return path.join(app.getPath('userData'), 'aurora_ai_settings.json')
}

function registerIPC() {
    ipcMain.on('aurora:ai:getSettingsSync', function (event) {
        event.returnValue = llmService.loadAIConfig(getAIConfigPath())
    })

    ipcMain.on('aurora:ai:saveSettingsSync', function (event, newConfig) {
        event.returnValue = llmService.saveAIConfig(getAIConfigPath(), newConfig)
    })

    ipcMain.on('aurora:ai:testConnection', function (event, reqId, config) {
        llmService.testConnection(config).then(function (result) {
            if (!event.sender.isDestroyed()) {
                event.sender.send('aurora:ai:response:' + reqId, result)
            }
        })
    })

    ipcMain.on('aurora:ai:fetchModels', function (event, reqId, config) {
        llmService.fetchModels(config).then(function (result) {
            if (!event.sender.isDestroyed()) {
                event.sender.send('aurora:ai:response:' + reqId, result)
            }
        })
    })

    ipcMain.on('aurora:ai:extractPayload', function (event, reqId, payloadText, config, options) {
        llmService.extractPayloadWithLLM(payloadText, config, options).then(function (result) {
            if (!event.sender.isDestroyed()) {
                event.sender.send('aurora:ai:response:' + reqId, result)
            }
        })
    })
}

function sendCommand(cmd) {
    if (win && !win.isDestroyed()) {
        win.webContents.send('aurora:shortcut', cmd)
    }
}

function createWindow() {
    win = new BrowserWindow({
        width: 1640,
        height: 940,
        minWidth: 1120,
        minHeight: 700,
        autoHideMenuBar: true,
        backgroundColor: '#F5F5F7',
        title: 'Aurora Incident Response',
        icon: path.join(__dirname, 'icon/aurora.ico')
    })
    win.setMenuBarVisibility(false)

    win.loadFile('index.html')

    var diagArg = process.argv.find(function (a) { return a.indexOf('--aurora-diag=') === 0; })
    if (diagArg) {
        var diagFile = diagArg.split('=')[1]
        var diagData = { stage: 'init', logs: [] }
        var flushDiag = function () {
            try { require('fs').writeFileSync(diagFile, JSON.stringify(diagData, null, 2)) } catch (_) {}
        }
        flushDiag()
        win.webContents.on('console-message', function (_e, lvl, msg, ln, src) {
            diagData.logs.push({ lvl: lvl, msg: msg, ln: ln, src: src })
            flushDiag()
        })
        win.webContents.on('dom-ready', function () {
            diagData.stage = 'dom-ready'
            flushDiag()
            setTimeout(function () {
                win.webContents.executeJavaScript(
                    '(function(){ var t0=Date.now(); document.getElementById("btn-help-top").click(); var t1=Date.now(); var h=document.getElementById("custom-view-host"); var r=h.getBoundingClientRect(); var title=h.querySelector("h2")?h.querySelector("h2").textContent:"NONE"; document.getElementById("btn-help-top").click(); var t2=Date.now(); var ovTitle=h.querySelector("h2")?h.querySelector("h2").textContent:"NONE"; return { helpMs:t1-t0, ovMs:t2-t1, w:r.width, h:r.height, helpTitle:title, ovTitle:ovTitle, active:active_module_id }; })()',
                    false,
                    function (res) {
                        diagData.stage = 'done'
                        diagData.result = res
                        flushDiag()
                        process.exit(0)
                    }
                )
            }, 900)
        })
    }

    var template = [
        {
            label: 'Aurora IR',
            submenu: [
                { label: 'New Case', accelerator: 'CmdOrCtrl+N', click: function () { sendCommand('new_case'); } },
                { label: 'Open Case…', accelerator: 'CmdOrCtrl+O', click: function () { sendCommand('open_case'); } },
                { label: 'Save Case', accelerator: 'CmdOrCtrl+S', click: function () { sendCommand('save_case'); } },
                { type: 'separator' },
                { label: 'AI Connection Settings…', accelerator: 'CmdOrCtrl+,', click: function () { sendCommand('ai_settings'); } },
                { type: 'separator' },
                { label: 'Quit Aurora', accelerator: 'CmdOrCtrl+Q', click: function () { app.quit(); } }
            ]
        },
        {
            label: 'Edit',
            submenu: [
                { label: 'Undo', accelerator: 'CmdOrCtrl+Z', role: 'undo' },
                { label: 'Redo', accelerator: 'Shift+CmdOrCtrl+Z', role: 'redo' },
                { type: 'separator' },
                { label: 'Cut', accelerator: 'CmdOrCtrl+X', role: 'cut' },
                { label: 'Copy', accelerator: 'CmdOrCtrl+C', role: 'copy' },
                { label: 'Paste', accelerator: 'CmdOrCtrl+V', role: 'paste' },
                { label: 'Select All', accelerator: 'CmdOrCtrl+A', role: 'selectAll' },
                { type: 'separator' },
                { label: 'Global Search', accelerator: 'CmdOrCtrl+K', click: function () { sendCommand('global_search'); } },
                { label: 'Paste Payload (AI Extract)', accelerator: 'CmdOrCtrl+Shift+V', click: function () { sendCommand('paste_payload'); } }
            ]
        },
        {
            label: 'Collaboration',
            submenu: [
                { label: 'Add Analyst Workspace…', accelerator: 'CmdOrCtrl+Shift+A', click: function () { sendCommand('add_analyst'); } },
                { label: 'Merge Work to Master…', accelerator: 'CmdOrCtrl+M', click: function () { sendCommand('merge_work'); } },
                { label: 'Sync From Disk (WAL)', accelerator: 'CmdOrCtrl+R', click: function () { sendCommand('wal_sync'); } }
            ]
        },
        {
            label: 'View',
            submenu: [
                { label: 'Toggle Sidebar', accelerator: 'CmdOrCtrl+B', click: function () { sendCommand('toggle_sidebar'); } },
                { label: 'Toggle Hover Hints', accelerator: 'CmdOrCtrl+Shift+H', click: function () { sendCommand('toggle_hints'); } },
                { type: 'separator' },
                { label: 'Toggle Developer Tools', accelerator: 'CmdOrCtrl+Alt+I', click: function () { if (win) win.webContents.toggleDevTools(); } }
            ]
        },
        {
            label: 'Help',
            submenu: [
                { label: 'Help & Playbook (עברית / English)', accelerator: 'F1', click: function () { sendCommand('open_help'); } },
                { label: 'Help & Playbook (Shortcut)', accelerator: 'CmdOrCtrl+/', click: function () { sendCommand('open_help'); } },
                { type: 'separator' },
                { label: 'About Aurora IR', click: function () { sendCommand('about'); } }
            ]
        }
    ]

    Menu.setApplicationMenu(Menu.buildFromTemplate(template))

    win.on('closed', () => {
        win = null
    })

    win.on('close', function (e) {
        if (global.Dirty.is_dirty) {
            e.preventDefault()
            win.webContents.executeJavaScript('cleanup()')
        }
    })
}

app.on('ready', function () {
    registerIPC()
    createWindow()
})

app.on('window-all-closed', () => {
    app.quit()
})

app.on('certificate-error', (event, webContents, url, error, certificate, callback) => {
    event.preventDefault()
    callback(true)
})

app.on('activate', () => {
    if (win === null) {
        createWindow()
    }
})
