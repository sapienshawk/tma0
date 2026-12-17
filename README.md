# TMA-0 | Transformative Memory Archaeology
**From Data to Evolution**

v0.1.0: primo prototipo metadata-only. Codice in `C:\ufd\env\scripts\TMA`, dati in `C:\TMA`, DB `C:\TMA\database\tma0.db`. Nessun upload automatico. I due percorsi sono esclusi anche quando si scansiona una loro directory antenata. Non spostare i percorsi senza aggiornare e verificare la policy. In questa versione Windows il perimetro di scansione è limitato a `C:\ufd` e alle sue sottocartelle; scansioni dell’intero disco non sono consentite.

## Installazione (PowerShell 7 non amministrativa)
Estrarre i file dello ZIP direttamente nella cartella del repository, senza cancellare `.git`, `.gitignore` o `.venv` esistenti.

```powershell
cd C:\ufd\env\scripts\TMA
.\.venv\Scripts\Activate.ps1
python -m pip install -e .
python -m unittest discover -s tests -v
tma0 doctor
```

L'installazione richiede accesso a PyPI per le dipendenze se non già disponibili. Per aprire una shell normale: Win+R, digitare `pwsh`, Invio (da desktop non elevato). Non scansionare in una shell admin.

## Primo test controllato
```powershell
tma0 scan --root 'C:\ufd' --limit 100 --dry-run
tma0 init
tma0 scan --root 'C:\ufd' --limit 100
tma0 status
tma0 report --inventory
```
La radice stessa conta come voce. `complete` indica che la visita delle directory ammesse è terminata, non che tutte le directory cloud/link o inaccessibili siano state esplorate. `limited` indica inventario parziale, non completo. Per una scansione completa serve `--full` esplicito, da usare solo dopo test e revisione. Ogni scansione è indipendente; niente merge/incrementale in questa versione. Ctrl+C marca la scansione interrotta; una chiusura forzata può lasciare `running`.

## Output
- SQLite, scansioni, voci, errori, date in ns, classificazione per estensione e rumore tecnico.
- `reports/tma0_summary.xlsx`, `reports/tma0_inventory.xlsx` (opzionale, diviso in fogli se necessario), `exports/tma0_ai.json` (solo aggregati, nessun percorso/nome host), `logs/tma0_scan_<id>.jsonl` (generato con report). I report Excel sono sostituiti per ogni export; il DB conserva le scansioni.
- I report e log locali contengono percorsi personali; non condividere senza revisione. Le dimensioni sono logiche, non spazio realmente allocato. Le date sono metadati filesystem, non prova dell'effettivo utilizzo.

## Sicurezza e limiti
- Scanner non apre il contenuto dei file; `lstat`/enumerazione soltanto. Non attraversa symlink, junction o directory reparse/offline. Le voci reparse sono registrate senza visitare i figli. I provider cloud possono comunque aggiornare metadati durante l'enumerazione; non possiamo garantire il comportamento di tutti i provider. Cloud classification è euristica, `unknown_or_local` non certifica residenza locale. Le cartelle cloud escluse dalla discesa possono rendere l'inventario incompleto.
- La policy impedisce scansioni elevate, verifica catene di percorsi, esclude codice/dati e blocca output che sono link o hardlink rilevati. Non è un sandbox e non garantisce protezione da modifiche concorrenti malevole dei percorsi; non alterare junction/cartelle durante l'esecuzione.
- SHA-256 sui candidati di uguale dimensione è implementato e testabile su POSIX, ma il comando `fingerprint` è intenzionalmente bloccato su Windows finché non sarà verificata una modalità che non idrati placeholder. Nessun duplicato esatto viene dichiarato da una scansione metadata-only. La scheda duplicati resta vuota su Windows.
- I tre test automatici sono stati eseguiti con Python 3.13 su Linux; sul PC eseguire nuovamente i test con Python 3.14. I test verificano casi sintetici; il runtime Windows, cloud e la scalabilità a un milione di file vanno ancora verificati. Le esclusioni e il rilevamento dei provider non equivalgono a una certificazione.
- Mancano analisi contenuti, dashboard, integrazione Git/Drive/Dropbox via API, scansioni incrementali, esportazioni avanzate tree/duplicates e analisi temporale. Non usare per decisioni di cancellazione.

## Git
Conservare `.gitignore` esistente. Aggiungere solo i sorgenti esplicitamente (`pyproject.toml README.md tma0 tests .gitignore`), mai dati, log, report o `.venv`. Controllare `git diff --cached --stat` prima di ogni commit.
