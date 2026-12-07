# Informe de la noche — 2026-12-07

Rama: `overnight/base` (worktree `../Sentinel-overnight`), cortada de `lead/red-team` en `1d9571c`.
No se hizo push, no se tocó `main` ni `lead/red-team`, y el trabajo del agente de Vantage no se interrumpió.
Los 9 slices del plan y 3 slices extra (10, 11 y 12) están fusionados. También fusioné `lead/red-team` (hasta `3635693`) en esta rama. Cada uno tuvo un constructor Haiku (3 como máximo por feature), una sola review con Sonnet y como máximo un pase de fix por cada bloqueante.

## Resultado por slice

| # | slice | estado | Haiku usados | bloqueantes en review |
|---|---|---|---|---|
| 01 | vouch-repair | FUSIONADO | 1 | 0 |
| 02 | overclock-enforce | FUSIONADO | 1 | 0 |
| 03 | maze-default | FUSIONADO | 1 | 0 |
| 04 | mcp-readonly | FUSIONADO | 1 | 0 |
| 05 | mcp-apply-verify | FUSIONADO | 2 | 1 (trampa de verify tras aplicar en una rama) → arreglado |
| 06 | dragnet-proxy-harden | FUSIONADO | 2 | 0 (2 tests viejos actualizados por decisión del planificador) |
| 07 | dragnet-logic-to-server | FUSIONADO | 3 | 0 (F1 subido a bloqueante por el planificador → arreglado) |
| 08 | protect-measure (opcional) | FUSIONADO | 3 | 0 |
| 09 | perimeter-rotation-budget (opcional) | FUSIONADO | 2 | 0 |
| 10 | browser-only-logic (extra) | FUSIONADO | 1 | 0 |
| 11 | witness-tsa-fallback (extra) | FUSIONADO | 1 | 0 |
| 12 | protect-coverage (extra) | FUSIONADO | 1 | 0 |

Verificación de integración final sobre `overnight/base`, ya con `lead/red-team` fusionado: `go build`, `go vet` y `go test ./...` en verde.
Son **24 paquetes ok y 0 fallas, sin tolerar ninguna** (`.plans/run-logs/base-final3.log`).

## Lo que cambió, en una frase cada uno

- **Vouch:** el registro es solo por invitación. Nadie puede tomar un nombre ya registrado. Las firmas solo aceptan `vch1.<payload>`. Cada sesión verificada tiene una cuota de exportación (2), y la tercera responde 429.
- **Overclock:** la licencia ya bloquea de verdad. Lineup y Nightscope responden 402 en Free y la CLI sale con código 3. Nucleus `/license` exige `NUCLEUS_ADMIN_TOKEN`.
- **Maze:** Perimeter ya nunca sirve el bundle de relleno. Carga el bundle firmado más reciente o, si no hay, solo los avisos honestos. Un borrador sin canarios no lleva señuelos. `SENTINEL_MAZE_CONTACT` define el contacto.
- **MCP nuevo** (`sentinel-vantage mcp`), con 12 herramientas:
  - `status`, `add_app`, `scan`, `list_findings`, `get_fix_plan`, `preview_fix`, `apply_fix`, `verify_fix`, `harden_build`, `plant_canaries`, `protect`, `measure`.
  - Solo lee, salvo que se lance con `--write <dir>`.
  - Para escribir el agente sigue este orden: preview → diffHash → dry-run por defecto → rama por defecto → ledger.
  - El ledger se niega a repetir un fix. Dos `still_open` → `needs_human`.
  - `verify_fix` responde `pending_checkout` cuando el fix está en otra rama y `cannot_verify` cuando no puede probar nada. Nunca dice "closed" sin pruebas.
  - Todo queda auditado.
- **Dragnet hace los fixes, no solo los recomienda:**
  - `secret_proxy`: la clave del cliente queda en `""`, la URL base apunta a `/api/sentinel-proxy/<p>` y se genera un proxy Node sin dependencias que guarda la clave en el servidor.
  - `build_harden`: source maps apagados y `console`/`debugger` eliminados del build.
  - `move_to_server`: las funciones con reglas de negocio (umbrales y tasas) pasan a un endpoint Node. Los helpers inofensivos se copian al shim y siguen siendo síncronos. Se entrega la lista exacta de call sites que hay que cambiar.
  - La lógica movida se verifica por alcanzabilidad en el grafo de imports más las constantes numéricas en `dist/`.
  - Hay una regla nueva de "tabla de decisión" que no cambia la salida de los demos actuales.
  - Cada fix se autoverifica sobre una copia temporal antes de ofrecerse.
- **Perimeter:**
  - Presupuesto de cobertura contra la rotación de direcciones (apagado por defecto).
  - Segundos de tarpit medidos.
  - `GenerateConfig` sin rutas personales y sin credenciales.
  - `~/` se expande en la config.
- **Witness:** el texto ya no dice "RFC 8785" y el algoritmo no cambió. Además, ya no depende de un solo servicio gratuito: si FreeTSA falla, prueba con DigiCert y luego con Sectigo. Un token que no sea de FreeTSA se verifica sin red contra el almacén de certificados del sistema, y los bundles viejos se verifican igual que antes.
- **`protect`:** la config que genera activa el presupuesto de cobertura (600/h). Una instalación sin config sigue con el presupuesto apagado.
- **`docs/mcp.md` y `scripts/mcp-demo.sh`:** demo de punta a punta, sin red, sobre copias temporales de StudyForge y Tradequote.

## Números medidos esta noche

Salen solo de las líneas `MEASURE:` de los tests y de la corrida real del demo.

- **Vouch:** cuota de exportación de 2 permitidas; la tercera respondió 429.
- **Overclock:** 2 de 2 rutas bloqueadas responden 402 en una instalación Free.
- **Maze:** la instalación por defecto sirve 0 señuelos, con 0 canarios de relleno.
- **Rotación de direcciones** (10 direcciones contra un catálogo de 2000 registros): 1080 registros con el presupuesto de cobertura frente a 2000 sin él.
- **MCP sobre el fixture:** el self-check del preview cerró, y `verify` dio `closed`.
- **StudyForge, proxy del secreto:** el self-check dio `closed`.
- **`harden_build`:** el self-check dio `closed`.
- **`plant_canaries`:** 6 de 6 marcas decodificadas.
- **Tradequote, mover `pricing`:** 3 followups y `closed` después de simular la edición del agente.
- **Regla de tabla de decisión:** StudyForge da 7 hallazgos con la regla y 7 sin ella, así que no hay regresión.
- **`protect`:** el self-check carga la config y `verify` dio `closed`.
- **Tarpit:** 0.1 s después de 2 peticiones retenidas.
- **Demo MCP sobre una copia de StudyForge** (`.plans/run-logs/mcp-demo-final.txt`): el puntaje de Dragnet pasó de 17 con 7 hallazgos a 52 con 4. Los 5 ítems con autofix quedaron `closed` y ninguno en `needs_human`. También se aplicó y verificó `protect`.
- **Witness en vivo:** FreeTSA rechazó todas las peticiones esta noche. Con el respaldo, el timestamp en vivo lo concedió `http://timestamp.digicert.com`.
- **Config generada por `protect`:** una rotación por 10 direcciones obtuvo 1080 de 2000 registros.
- **Protección contra APIs del navegador (slice 10):** StudyForge pasó de 1 oferta de `move_to_server` (para `lib/db.ts`) a 0.

## Decisiones del planificador durante la noche

1. **09:** una sesión es "pesada" según los registros que tendría después de la respuesta. El límite del test es 600 + 48·10.
2. **05:** `verify_fix` responde `pending_checkout` y no registra veredicto mientras la rama del fix no esté en HEAD. Sin esto, un agente bien portado caía en `needs_human`.
3. **06:** se mantiene el proxy primero para las claves de JS en el cliente. Se actualizaron 2 tests viejos de StudyForge de `secret_env` a `secret_proxy`. `secret_env` sigue para Go y para código de servidor.
4. **07:** las reglas de negocio van al servidor y los helpers se quedan en el navegador. `TestFixNoFixForHumanFindings` ahora espera exactamente un `move_to_server`. Si no hay entrada de cliente, la respuesta es `cannot_verify`, nunca `closed`.
5. **08:** se partió en A (Perimeter y medición) y B (MCP). Se añadió `add_app`, porque sin él un agente no puede registrar el repo donde trabaja. También se añadieron el demo, `docs/mcp.md`, el rechazo de credenciales en el upstream y la expansión de `~/`.
6. **10 (extra):** `move_to_server` nunca se ofrece para un módulo que usa APIs del navegador (`localStorage`, `document`, `window`, ...), porque un servidor no puede ejecutarlo. El hallazgo sigue en el informe para que lo vea una persona.
7. **Fusión de `lead/red-team`:** sin conflictos. Su commit `14b8a0e` borró `cmd/sentinel-vantage/frontend/dist/.gitkeep`, así que **una copia limpia de `lead/red-team` ya no compila** (`pattern all:frontend/dist: no matching files found`). En esta rama conservé el `.gitkeep`. Conviene restaurarlo también en `lead/red-team`.

## Fallas conocidas

Ninguna. `TestVerifyClosesWhatTheFixRemoved` se arregló con los commits nuevos de `lead/red-team`, que fusioné en esta rama. `TestStampAndVerifyLive` pasa gracias al respaldo de timestamps (slice 11), aunque FreeTSA sigue caído.

## Contratos cambiados

Todos son aditivos, salvo dos rechazos nuevos. Los de Vouch, Overclock y Maze son del compañero y hay que avisarle.

- **Vouch:** señal `vouch_quota`, `vouch_exports_per_token: 2` y 429 en la exportación. Tradequote necesita `TRADEQUOTE_VOUCH_INVITES` (el Makefile usa `demo` por defecto).
- **Overclock:** 402 en `POST /api/lineup/run` y en `POST /api/nightscope/run`. Nucleus `/license` exige `Authorization: Bearer $NUCLEUS_ADMIN_TOKEN`.
- **Maze:** regla de lint `placeholder-contact` (solo aviso). Un draft sin canarios no lleva señuelos. Maze stats suma `agentSessions`, `humanSessions`, `absorbedRequests` y `tarpitSeconds`.
- **Perimeter:**
  - Señales nuevas: `vouch_quota` y `coverage`.
  - Claves nuevas de `budget`: `heavy_reader_records` y `coverage_per_hour`.
  - `/sessions.tarpit_seconds`.
  - Un `maze_bundle` vacío ahora significa el bundle verificado más reciente o los avisos honestos.
  - Se expande un `~/` inicial.
- **Dragnet:** kinds nuevos `secret_proxy`, `build_harden` y `move_to_server`. Un fix puede llevar `followups[]`.
- **Store:** migración `0015_mcp_ledger.sql`.
- **MCP:** sección nueva en `WORKFLOW.md`.

## Lo que queda en tus manos (a propósito)

Me pediste no interrumpir al agente de Vantage, que sigue commiteando en `lead/red-team`. Por eso no toqué esa rama, y estos dos pasos quedan para cuando pare:

1. **Fusionar `overnight/base` en `lead/red-team`:**
   ```
   git checkout lead/red-team && git merge --no-ff overnight/base
   ```
   Ya contiene todo `lead/red-team` hasta `3635693`, así que solo traerá los slices.
2. **Restaurar `cmd/sentinel-vantage/frontend/dist/.gitkeep` en `lead/red-team`:** su commit `14b8a0e` lo borró y una copia limpia no compila. Al fusionar el paso 1 vuelve solo.

Antes de grabar la demo:

3. **Activar una licencia Overclock.** Lineup y Nightscope ahora la exigen de verdad (402 sin ella). En esta máquina solo existe `~/.config/sentinel/license.key.unused-rotated`, así que la licencia la tiene que emitir quien tenga la clave de firma actual. Automatizarlo aquí exigiría debilitar Overclock.
4. **Avisar al compañero:** la nota ya está escrita y lista para enviar en `docs/handoff/2026-12-07-lead-to-teammate-overnight.md`.

Valores por defecto (ya decididos):
- `protect` activa `coverage_per_hour: 600`, y una instalación sin config lo deja apagado.
- `vouch_exports_per_token` queda en 2.

## Cómo probarlo en 1 minuto

```bash
cd ../Sentinel-overnight
bash scripts/mcp-demo.sh                 # demo offline de punta a punta
claude mcp add sentinel -- go run ./cmd/sentinel-vantage mcp --write /ruta/a/tu/repo
```

Logs por slice: `.plans/run-logs/` (verify1/verify2/verify3 y `mcp-demo-final.txt`).
Ramas por slice: `overnight/NN-*`.
