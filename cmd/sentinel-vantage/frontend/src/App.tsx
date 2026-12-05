import {useEffect, useState} from 'react'
import {getJSON} from './api'
import Monitor from './screens/Monitor'

function App() {
    const [coreOnline, setCoreOnline] = useState(false)

    useEffect(() => {
        let live = true
        const check = () => {
            getJSON<{ ok: boolean }>('/api/health')
                .then((h) => live && setCoreOnline(h.ok))
                .catch(() => live && setCoreOnline(false))
        }
        check()
        const id = window.setInterval(check, 5000)
        return () => {
            live = false
            window.clearInterval(id)
        }
    }, [])

    return (
        <div className="monitor-app">
            <header className="app-header">
                <h1>Sentinel</h1>
                <p className="app-header-status" role="status">
                    {coreOnline ? 'core online' : 'core offline'}
                </p>
            </header>
            <Monitor/>
        </div>
    )
}

export default App
