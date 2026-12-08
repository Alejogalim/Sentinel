const { app, BrowserWindow } = require('electron')

app.whenReady().then(() => {
  const win = new BrowserWindow({
    webPreferences: { nodeIntegration: false, contextIsolation: true, sandbox: true },
  })
  win.loadFile('index.html')
})
