<div align="center">

<img src="docs/images/logo.png" width="112" alt="Logo di NetProbe">

# NetProbe

**Scanner di porte TCP per Windows con interfaccia grafica, database dei servizi integrato e report PDF.**

Scegli la scheda di rete, inserisci un indirizzo IP e NetProbe controlla tutte le 65.535 porte. Per ogni porta aperta ti dice quale servizio c'è, quanto è rischiosa e cosa fare, poi stima che tipo di dispositivo hai davanti.

[![Release](https://img.shields.io/github/v/release/Emadol/NetProbe?style=for-the-badge&color=F2B33D&labelColor=0E1621)](https://github.com/Emadol/NetProbe/releases/latest)
[![Download](https://img.shields.io/github/downloads/Emadol/NetProbe/total?style=for-the-badge&color=3DDC84&labelColor=0E1621&label=download)](https://github.com/Emadol/NetProbe/releases)
[![Licenza MIT](https://img.shields.io/badge/licenza-MIT-8A9BB0?style=for-the-badge&labelColor=0E1621)](LICENSE)
<br>
[![Windows 10/11](https://img.shields.io/badge/Windows-10%20%7C%2011-0078D4?style=flat-square&logo=windows&logoColor=white)](#-installazione-su-windows)
[![Linux con Wine](https://img.shields.io/badge/Linux-con%20Wine-FCC624?style=flat-square&logo=linux&logoColor=black)](#-installazione-su-linux-con-wine)
[![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB?style=flat-square&logo=python&logoColor=white)](#-avviare-dal-codice-sorgente)
[![Test](https://img.shields.io/badge/test-39%20superati-3DDC84?style=flat-square)](tests)

<br>

<img src="docs/images/scansione-matrix.gif" width="860" alt="Animazione della scansione con pioggia di caratteri stile Matrix">

</div>

---

## Indice

- [Cosa fa](#-cosa-fa)
- [Screenshot](#-screenshot)
- [Installazione su Windows](#-installazione-su-windows)
- [Installazione su Linux (con Wine)](#-installazione-su-linux-con-wine)
- [Come si usa](#-come-si-usa)
- [Esempi di utilizzo](#-esempi-di-utilizzo)
- [Il report PDF](#-il-report-pdf)
- [Come funziona](#-come-funziona)
- [Il database delle porte](#-il-database-delle-porte)
- [Avviare dal codice sorgente](#-avviare-dal-codice-sorgente)
- [Limiti e domande frequenti](#-limiti-e-domande-frequenti)
- [Uso responsabile](#%EF%B8%8F-uso-responsabile)
- [Licenza](#-licenza)

---

## ✨ Cosa fa

| | |
|---|---|
| 🔌 **Scegli la scheda di rete** | Elenca Ethernet, Wi-Fi, schede virtuali e loopback con IP, maschera, MAC e velocità. La scansione parte dalla scheda che scegli. |
| 🎯 **Scansione completa** | Tutte le **65.535 porte TCP**, con timeout che si adatta alla latenza: in genere 15-25 secondi su una rete di casa. |
| 🟩 **Attesa in stile Matrix** | Una pioggia di caratteri mentre scorrono porte controllate, velocità, tempo mancante e porte trovate in diretta. |
| 🗂️ **Risultati in stile Zenmap** | Tabella di porte e servizi, mappa di tutte le 65.535 porte, output testuale in stile Nmap e dettagli dell'host. |
| 🔎 **Dettagli per ogni porta** | Descrizione, software tipici, vulnerabilità note, consigli pratici e avviso se la porta è usata anche da malware. |
| 🖥️ **Stima del dispositivo** | PC Windows, router, NAS, telecamera, stampante e altri 13 tipi, con icona, percentuale di affidabilità e indizi usati. |
| 📄 **Report PDF** | Un documento completo da salvare o condividere, con tutti i dati e una pagina per ogni porta. |
| 📦 **Un solo file** | `NetProbe.exe` non richiede installazione, Python, Nmap né permessi di amministratore. |

---

## 📸 Screenshot

> Le immagini mostrano un dispositivo **di esempio** (un NAS Synology immaginario): nessun dato di rete reale.

<table>
<tr>
<td width="50%"><img src="docs/images/01-scheda-di-rete.png" alt="Scelta della scheda di rete"><br><sub><b>1.</b> Scelta della scheda di rete</sub></td>
<td width="50%"><img src="docs/images/02-indirizzo-ip.png" alt="Inserimento dell'indirizzo IP"><br><sub><b>2.</b> Indirizzo IP con controllo immediato e suggerimenti</sub></td>
</tr>
<tr>
<td><img src="docs/images/03-scansione.png" alt="Scansione in corso"><br><sub><b>3.</b> Scansione in corso</sub></td>
<td><img src="docs/images/04-risultati-porte.png" alt="Tabella porte e servizi"><br><sub><b>4.</b> Risultati: porte, servizi, versioni e rischio</sub></td>
</tr>
<tr>
<td><img src="docs/images/05-mappa-porte.png" alt="Mappa delle porte"><br><sub><b>5.</b> Mappa delle 65.535 porte, colorate per rischio</sub></td>
<td><img src="docs/images/06-output.png" alt="Output testuale"><br><sub><b>6.</b> Output testuale in stile Nmap, copiabile</sub></td>
</tr>
<tr>
<td><img src="docs/images/07-dettagli-host.png" alt="Dettagli dell'host"><br><sub><b>7.</b> Dettagli host: DNS, MAC, produttore, TTL</sub></td>
<td><img src="docs/images/08-dettagli-porta.png" alt="Dettagli di una porta"><br><sub><b>8.</b> Scheda completa di ogni porta con stima del dispositivo</sub></td>
</tr>
</table>

---

## 🪟 Installazione su Windows

**Requisiti:** Windows 10 o 11 a 64 bit. Non servono altri programmi.

1. Apri la pagina [**Releases**](https://github.com/Emadol/NetProbe/releases/latest) e scarica `NetProbe.exe`.
2. Fai doppio clic sul file.
3. Se compare **"Windows ha protetto il PC"** (SmartScreen), clicca **Ulteriori informazioni → Esegui comunque**. L'avviso appare perché l'eseguibile non è firmato digitalmente, non perché sia pericoloso.

Non c'è niente da installare né da disinstallare: per rimuovere NetProbe basta eliminare il file.

<details>
<summary><b>Verificare che il file scaricato sia integro (consigliato)</b></summary>

In PowerShell, nella cartella dove hai scaricato il file:

```powershell
Get-FileHash .\NetProbe.exe -Algorithm SHA256
```

Il valore deve coincidere con lo SHA-256 riportato nelle note della release.

</details>

<details>
<summary><b>L'antivirus blocca il file</b></summary>

Gli eseguibili creati con PyInstaller vengono a volte segnalati per errore (falsi positivi), soprattutto se fanno scansioni di rete. Puoi:

- verificare lo SHA-256 come indicato sopra;
- caricare il file su [VirusTotal](https://www.virustotal.com/);
- oppure avviare NetProbe [dal codice sorgente](#-avviare-dal-codice-sorgente) o compilarlo tu.

</details>

---

## 🐧 Installazione su Linux (con Wine)

NetProbe è un programma Windows, ma puoi avviarlo su Linux con [Wine](https://www.winehq.org/), che esegue i programmi Windows senza una macchina virtuale.

> [!NOTE]
> Il funzionamento con Wine **non è testato ufficialmente**. Scansione delle porte, database dei servizi, stima del dispositivo e report PDF usano solo funzioni standard e dovrebbero funzionare. Le informazioni che NetProbe chiede ai comandi di Windows (`ping`, `arp`, `route`) dipendono da come Wine li implementa: MAC, produttore, TTL o router suggerito potrebbero risultare "non disponibili".

### 1. Installa Wine (versione 8 o successiva)

<details open>
<summary><b>Ubuntu, Linux Mint, Debian</b></summary>

```bash
sudo dpkg --add-architecture i386
sudo apt update
sudo apt install wine64 wine32
```

Per una versione più recente segui la guida ufficiale: <https://gitlab.winehq.org/wine/wine/-/wikis/Download>.

</details>

<details>
<summary><b>Fedora</b></summary>

```bash
sudo dnf install wine
```

</details>

<details>
<summary><b>Arch Linux, Manjaro</b></summary>

Abilita il repository `multilib` in `/etc/pacman.conf`, poi:

```bash
sudo pacman -S wine
```

</details>

### 2. Prepara Wine e avvia NetProbe

```bash
# crea la configurazione di Wine (la prima volta può chiedere di installare Mono: accetta)
winecfg          # nella scheda "Applicazioni" imposta "Windows 10"

# scarica l'ultima versione
wget https://github.com/Emadol/NetProbe/releases/latest/download/NetProbe.exe

# controlla l'integrità e avvia
sha256sum NetProbe.exe
wine NetProbe.exe
```

### 3. (Facoltativo) Font migliori

Wine non include i font Segoe UI e Consolas di Windows. NetProbe usa al loro posto i font disponibili e, nel PDF, un font standard. Per un aspetto più fedele:

```bash
sudo apt install winetricks     # oppure: sudo dnf install winetricks
winetricks corefonts
```

### Risoluzione dei problemi con Wine

| Problema | Soluzione |
|---|---|
| La finestra si apre vuota o lampeggia | Avvia con `WINEDEBUG=-all wine NetProbe.exe` e verifica di avere Wine 8 o successivo (`wine --version`) |
| Testo con caratteri strani | Installa i font con `winetricks corefonts` |
| MAC e produttore "non disponibili" | Limite di Wine: le altre informazioni restano valide |
| Scansione molto lenta | Prova un dispositivo nella stessa rete locale. Le reti virtuali e le VPN rallentano le connessioni |

---

## 🧭 Come si usa

```mermaid
flowchart LR
    A([🔌 Scheda di rete]) --> B([🎯 Indirizzo IP])
    B --> C{{🟩 Scansione<br>65.535 porte}}
    C --> D[🗂️ Risultati<br>stile Zenmap]
    D --> E[🔎 Dettagli porte<br>+ stima dispositivo]
    D --> F[📄 Report PDF]
    E --> F
    E -- Nuova scansione --> A
```

1. **Scegli la scheda di rete** collegata alla rete del dispositivo. Quella attiva principale è già selezionata; doppio clic per proseguire.
2. **Inserisci l'indirizzo IP** oppure usa un suggerimento: *Questo PC*, *Router* (rilevato automaticamente) o *Loopback*. Il campo diventa verde quando l'indirizzo è valido.
3. **Avvia la scansione** e guarda le porte comparire in diretta. Puoi annullarla in qualsiasi momento.
4. **Leggi i risultati.** Doppio clic su una porta della tabella (o su una cella della mappa) per aprirne la scheda.
5. **Apri i dettagli delle porte** con il pulsante giallo; scorri le porte con le frecce ↑ ↓.
6. **Scarica il report PDF** e, quando hai finito, premi **Nuova scansione** in alto a destra.

---

## 💡 Esempi di utilizzo

<details open>
<summary><b>1. Controllare il router di casa</b></summary>

Scegli la scheda collegata a Internet, premi il suggerimento **Router** e avvia la scansione. Un router domestico ben configurato espone di solito solo DNS (53) e l'interfaccia web (80/443). Se compaiono porte come **23 (Telnet)**, **7547 (TR-069)** o **8080** con rischio alto, la scheda della porta spiega come chiuderle.

</details>

<details>
<summary><b>2. Verificare il proprio PC</b></summary>

Premi **Questo PC** per vedere quali servizi il tuo computer offre agli altri dispositivi della rete. Su Windows è normale trovare 135 (RPC) e 445 (SMB); per ogni porta inattesa la scheda indica il comando da usare sul PC per scoprire quale programma l'ha aperta:

```powershell
netstat -ano | findstr :5040
tasklist /FI "PID eq 1234"
```

</details>

<details>
<summary><b>3. Riconoscere un dispositivo sconosciuto</b></summary>

Hai un IP nella rete e non sai cosa sia? NetProbe incrocia porte aperte, banner dei servizi, TTL del ping e produttore della scheda di rete. Ecco il risultato sul NAS di esempio:

```text
Starting NetProbe 1.0 ( TCP connect scan ) at 2026-11-28 18:21 CET
NetProbe scan report for diskstation.local (192.168.1.50)
Host is up (0.0006s latency).
Not shown: 812 closed tcp ports (conn-refused), 64713 filtered tcp ports (no-response)

PORT     STATE SERVICE            VERSION
22/tcp   open  ssh                OpenSSH 8.2
80/tcp   open  http               nginx
|_http-title: Synology DiskStation
443/tcp  open  https              nginx
|_ssl-cert: Subject: CN=synology.local / Issuer: CN=Synology Inc. CA
445/tcp  open  microsoft-ds
873/tcp  open  rsync              rsync 31
5000/tcp open  upnp-http          Synology DSM
5001/tcp open  synology-dsm-https Synology DSM

MAC Address: 00:11:32:AB:CD:EF (Synology)
Device type: NAS / Archiviazione di rete (nas)
OS guess: Synology DSM (Linux) (confidenza 91%)
```

L'output completo è in [`docs/esempio-output.txt`](docs/esempio-output.txt).

</details>

<details>
<summary><b>4. Preparare un report per un cliente o per l'archivio</b></summary>

Dopo la scansione premi **Scarica report PDF**: il file viene proposto nella cartella *Download* con un nome come `NetProbe_192-168-1-50_20261128_1821.pdf`. Vedi un [report di esempio](docs/esempio-report.pdf).

</details>

<details>
<summary><b>5. Controllare un servizio in sviluppo</b></summary>

Usa **Loopback (127.0.0.1)** per verificare che il server che stai sviluppando ascolti davvero sulla porta prevista, e che non ci siano altre porte aperte per errore.

</details>

---

## 📄 Il report PDF

<img src="docs/images/10-report-pdf.png" alt="Anteprima di tre pagine del report PDF">

| Sezione | Contenuto |
|---|---|
| **Copertina** | IP, dispositivo stimato con icona, data, porte aperte, porte controllate, durata, latenza |
| **Esposizione** | Numero di porte per livello di rischio: critico, alto, medio, basso |
| **Dispositivo analizzato** | Nome DNS, MAC, produttore, TTL, famiglia del sistema operativo, scheda usata, orari |
| **Stima del dispositivo** | Tipo, sistema operativo, affidabilità, indizi usati, ipotesi alternative |
| **Porte aperte** | Tabella riassuntiva con servizio, versione, categoria e rischio |
| **Una pagina per porta** | Descrizione, dati rilevati sul dispositivo, software, vulnerabilità, cosa fare, riferimenti |
| **Appendice** | Output testuale completo della scansione |

---

## ⚙️ Come funziona

```mermaid
flowchart TB
    subgraph UI["🖥️ Interfaccia (CustomTkinter)"]
        S1[Scheda di rete] --> S2[Indirizzo IP] --> S3[Scansione Matrix] --> S4[Risultati] --> S5[Dettagli porte]
        S4 & S5 --> PDF[Report PDF · fpdf2]
    end
    subgraph CORE["🧠 Motore"]
        AD[adapters.py<br>schede di rete]
        SC[scanner.py<br>TCP connect asincrono]
        FP[fingerprint.py<br>banner · HTTP · TLS · ping · ARP]
        DG[device_guess.py<br>stima dispositivo]
        RP[report.py<br>output stile Nmap]
    end
    subgraph DATA["📚 Dati incorporati"]
        PJ[(ports.json<br>478 porte)]
        MH[(malware_hints.json)]
        OUI[(oui.json<br>40.564 produttori IEEE)]
    end
    S1 --> AD
    S3 --> SC --> FP --> DG
    S4 --> RP
    DG --> PJ & OUI
    S5 --> PJ & MH
```

**La scansione.** NetProbe apre una connessione TCP completa verso ogni porta (*TCP connect scan*), con fino a 1.500 tentativi contemporanei. Non servono permessi di amministratore né driver di cattura dei pacchetti.

1. Misura la latenza del dispositivo e sceglie il timeout (da 0,35 a 1,5 secondi).
2. Disattiva le ritrasmissioni SYN di Windows sul singolo socket, così una porta chiusa risponde in meno di un millisecondo invece di due secondi.
3. Ricontrolla con un timeout più lungo le ~1.300 porte più comuni che non hanno risposto, per ridurre i falsi negativi.
4. Esclude le porte "intercettate" dall'antivirus: alcuni antivirus fanno sembrare aperte le porte di posta su qualunque indirizzo, e NetProbe le riconosce confrontandole con un indirizzo che non esiste.

**Il riconoscimento dei servizi.** Su ogni porta aperta NetProbe legge il banner che il servizio invia, prova una richiesta HTTP per leggere server e titolo della pagina, e un collegamento TLS per leggere il certificato.

**La stima del dispositivo.** Ogni indizio (porte aperte, banner e titoli dei servizi, produttore della scheda di rete, TTL del ping) aggiunge punti a uno o più tipi di dispositivo. Vince il punteggio più alto; l'affidabilità dipende dal distacco rispetto al secondo.

```mermaid
flowchart LR
    P[Porte aperte] --> S((Punteggio<br>per tipo))
    B[Banner HTTP / SSH / TLS] --> S
    M[Produttore MAC] --> S
    T[TTL del ping] --> S
    G[È il gateway?] --> S
    S --> R[Tipo con punteggio più alto<br>+ affidabilità %<br>+ alternative]
```

| Indizi | Dispositivo stimato |
|---|---|
| 135 + 139 + 445 + 3389 + 5357 | 🖥️ PC Windows |
| 22 + 111 + 2049, banner Ubuntu/Debian, TTL 64 | 🐧 Server Linux |
| 53 + 80/443 + 1900, è il gateway | 📡 Router |
| 5000/5001 + 139/445, banner Synology/QNAP | 💾 NAS |
| 554 + 8000 / 37777 / 34567, banner Hikvision/Dahua | 📷 Telecamera IP / DVR |
| 9100 + 515 + 631 | 🖨️ Stampante di rete |
| 5060, produttore Yealink/Grandstream | ☎️ Telefono VoIP |
| 8008/8009 + 7000 | 📺 Smart TV / Chromecast |
| 1883 / 8883 / 5683 / 6668, produttore Espressif/Tuya | 💡 Dispositivo IoT |

---

## 📚 Il database delle porte

Il database incluso descrive in dettaglio **478 porte**, più 13 avvisi su porte usate anche da malware. Ogni altra porta tra 1 e 65.535 riceve comunque una descrizione basata sull'intervallo IANA e le istruzioni per identificare il programma che la usa.

```mermaid
pie showData title Porte descritte per categoria
    "Messaggistica" : 52
    "Database" : 45
    "Infrastruttura di rete" : 45
    "Sviluppo" : 44
    "Monitoraggio" : 38
    "Accesso remoto" : 32
    "Web" : 28
    "Sicurezza / VPN" : 22
    "Servizi Windows" : 21
    "Malware / backdoor" : 16
    "Altre categorie" : 135
```

```mermaid
xychart-beta
    title "Porte del database per livello di rischio"
    x-axis ["Basso", "Medio", "Alto", "Critico"]
    y-axis "Numero di porte" 0 --> 220
    bar [94, 203, 158, 23]
```

```mermaid
xychart-beta
    title "Porte del database per intervallo IANA"
    x-axis ["Well-known 1-1023", "Registrate 1024-49151", "Dinamiche 49152-65535"]
    y-axis "Numero di porte" 0 --> 360
    bar [120, 339, 19]
```

Ogni voce contiene:

```json
{
  "port": 22,
  "protocol": "tcp",
  "service": "ssh",
  "name": "Secure Shell",
  "description": "SSH fornisce accesso remoto cifrato…",
  "category": "remote-access",
  "risk": "medium",
  "common_software": ["OpenSSH", "Dropbear"],
  "typical_devices": ["linux-server", "router", "nas"],
  "notes": "Attacchi tipici: forza bruta, regreSSHion (CVE-2024-6387)…",
  "recommendations": ["Disabilitare l'accesso con password…"],
  "references": ["RFC 4251", "RFC 4253"]
}
```

> [!WARNING]
> Descrizioni e note di sicurezza sono state scritte con l'assistenza di un'intelligenza artificiale e non sono state tutte verificate. Prima di decisioni importanti controlla CVE e consigli su [NVD](https://nvd.nist.gov/) e sulle fonti del produttore. Correzioni e nuove porte sono benvenute: vedi [Contribuire](#-contribuire).

---

## 🛠️ Avviare dal codice sorgente

**Requisiti:** Windows 10/11 con [Python 3.12](https://www.python.org/downloads/).

```powershell
git clone https://github.com/Emadol/NetProbe.git
cd NetProbe
python -m pip install -r requirements.txt
python -m app.main
```

**Test:**

```powershell
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

**Compilare l'eseguibile** (crea `dist\NetProbe.exe`):

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

<details>
<summary><b>Struttura del progetto</b></summary>

```text
NetProbe/
├── app/
│   ├── main.py              # avvio e navigazione tra le schermate
│   ├── core/                # motore, senza interfaccia
│   │   ├── adapters.py      # schede di rete
│   │   ├── scanner.py       # scansione TCP asincrona
│   │   ├── fingerprint.py   # banner, HTTP, TLS, ping, ARP, DNS
│   │   ├── device_guess.py  # stima del tipo di dispositivo
│   │   ├── portdb.py        # database delle porte
│   │   └── report.py        # output testuale stile Nmap
│   ├── ui/                  # interfaccia CustomTkinter e report PDF
│   └── data/                # ports.json, oui.json, malware_hints.json
├── tools/
│   ├── merge_db.py          # unisce i file di app/data/chunks in ports.json
│   ├── fix_accents.py       # ripristina gli accenti italiani nei testi
│   ├── build_oui.py         # genera oui.json dal registro IEEE
│   └── demo_screenshots.py  # rigenera le immagini di questo README
├── tests/                   # 39 test pytest
└── build.ps1                # compila NetProbe.exe
```

</details>

<details>
<summary><b>Aggiornare i dati</b></summary>

```powershell
# porte: modifica i file in app/data/chunks, poi
python tools\merge_db.py

# produttori MAC: scarica https://standards-oui.ieee.org/oui/oui.csv, poi
python tools\build_oui.py percorso\di\oui.csv
```

</details>

---

## ❓ Limiti e domande frequenti

<details>
<summary><b>Perché alcune porte risultano "filtrate" e non chiuse?</b></summary>

Una porta **chiusa** risponde rifiutando la connessione; una porta **filtrata** non risponde affatto, di solito perché un firewall scarta le richieste. NetProbe mostra solo le porte aperte e riporta il conteggio delle altre nell'output testuale.

</details>

<details>
<summary><b>NetProbe controlla anche le porte UDP?</b></summary>

No: la versione 1.0 controlla solo TCP. Servizi solo UDP, come DHCP o SNMP, non vengono rilevati anche se sono descritti nel database.

</details>

<details>
<summary><b>Perché MAC e produttore sono "non disponibili"?</b></summary>

Il MAC si può leggere solo per i dispositivi nella stessa rete locale della scheda scelta. Per IP remoti, su Internet o dietro un router, non è visibile.

</details>

<details>
<summary><b>La stima del dispositivo è affidabile?</b></summary>

È un'euristica: con molte porte aperte e banner chiari supera spesso il 90%, con un dispositivo protetto da firewall può restare "sconosciuto". Nella scheda trovi sempre gli indizi usati e le ipotesi alternative.

</details>

<details>
<summary><b>La scansione è rilevabile?</b></summary>

Sì. Una scansione completa genera migliaia di connessioni e può essere notata da firewall, antivirus e sistemi di rilevamento delle intrusioni. Usala solo su dispositivi autorizzati.

</details>

---

## ⚖️ Uso responsabile

NetProbe è uno strumento di diagnostica per **le tue reti e i tuoi dispositivi**. Scansionare sistemi di altri senza autorizzazione può essere illegale; in Italia può rientrare, ad esempio, nei reati informatici previsti dal Codice penale. Gli autori non sono responsabili di usi impropri.

---

## 🤝 Contribuire

Segnalazioni e proposte sono benvenute nelle [Issues](https://github.com/Emadol/NetProbe/issues). Per una modifica:

1. fai un fork del repository e crea un branch;
2. per nuove porte, aggiungi le voci in `app/data/chunks/` e lancia `python tools\merge_db.py`;
3. verifica che `python -m pytest -q` passi;
4. apri una Pull Request descrivendo la modifica e, per i dati di sicurezza, le fonti.

---

## 📜 Licenza

Distribuito con licenza **[MIT](LICENSE)**: puoi usarlo, modificarlo e ridistribuirlo liberamente, anche per scopi commerciali, mantenendo l'avviso di copyright.

L'eseguibile include librerie di terze parti con licenze proprie (tra cui fpdf2 con LGPL-3.0): l'elenco completo è in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). I produttori delle schede di rete provengono dal [registro pubblico IEEE](https://standards-oui.ieee.org/).

<div align="center">
<br>
<sub>Fatto con Python, CustomTkinter e molto caffè ☕ · Se NetProbe ti è utile, lascia una ⭐</sub>
</div>
