import { nextDue } from './lib/scoring'

document.querySelector('#root')!.textContent = String(nextDue(3, 2.5))
