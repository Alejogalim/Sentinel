import {useEffect, useState} from 'react'
import {getJSON} from './api'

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
        <main className="vantage-skeleton">
            <h1>Sentinel</h1>
            <p>Vantage — skeleton</p>
            <p style={{color: '#8a8a8a'}}>{coreOnline ? 'core online' : 'core offline'}</p>
        </main>
    )
}

export default App
