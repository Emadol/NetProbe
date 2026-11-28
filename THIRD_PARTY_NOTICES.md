# Componenti di terze parti

NetProbe è distribuito con licenza [MIT](LICENSE). L'eseguibile `NetProbe.exe` include anche i componenti elencati qui sotto, ciascuno con la propria licenza.

| Componente | Versione | Licenza | Uso in NetProbe |
|---|---|---|---|
| [Python](https://www.python.org/) | 3.12 | PSF License 2.0 | Interprete incluso nell'eseguibile |
| [Tcl/Tk](https://www.tcl-lang.org/) | 8.6 | Tcl/Tk License (stile BSD) | Toolkit grafico usato da Tkinter |
| [CustomTkinter](https://github.com/TomSchimansky/CustomTkinter) | 6.0.0 | Secondo i metadati del pacchetto: Creative Commons Zero v1.0 (le versioni precedenti usavano MIT) | Widget dell'interfaccia |
| [psutil](https://github.com/giampaolo/psutil) | 7.2.2 | BSD-3-Clause | Elenco delle schede di rete |
| [Pillow](https://python-pillow.github.io/) | 13.0.0 | MIT-CMU (HPND) | Icone e immagini |
| [fpdf2](https://github.com/py-pdf/fpdf2) | 2.9.0 | LGPL-3.0-only | Creazione del report PDF |
| [fontTools](https://github.com/fonttools/fonttools) | 4.69.1 | MIT | Sottoinsiemi dei font nel PDF |
| [PyInstaller](https://pyinstaller.org/) (bootloader) | 6.22.3 | GPL-2.0-or-later con eccezione per il bootloader | Crea l'eseguibile singolo. L'eccezione consente di distribuire il programma prodotto con qualsiasi licenza |

## Note sulla LGPL (fpdf2)

fpdf2 è distribuito con licenza LGPL-3.0. Il codice sorgente completo di NetProbe è pubblico in questo repository, insieme allo script di compilazione [`build.ps1`](build.ps1). Puoi quindi sostituire fpdf2 con un'altra versione e ricompilare l'eseguibile. Il codice sorgente di fpdf2 è disponibile su <https://github.com/py-pdf/fpdf2>.

## Dati

| Dato | Fonte | Note |
|---|---|---|
| `app/data/oui.json` (produttori delle schede di rete) | [Registro pubblico IEEE MA-L](https://standards-oui.ieee.org/oui/oui.csv) | Generato con [`tools/build_oui.py`](tools/build_oui.py). I suggerimenti sul tipo di dispositivo sono di NetProbe |
| `app/data/ports.json` (descrizioni delle porte) | Scritto per NetProbe con l'assistenza di un'intelligenza artificiale | Rilasciato con licenza MIT insieme al progetto. Verifica CVE e note di sicurezza sulle fonti ufficiali |
| Font del report PDF | Segoe UI e Consolas di Windows | **Non** sono inclusi: vengono letti dalla cartella `C:\Windows\Fonts` del PC in uso |
