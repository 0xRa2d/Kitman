<p align="center"><img src="assets/kitman.png" width="200" alt="Kitman"></p>

<h1 align="center">Kitman · كِتمان</h1>

<p align="center">Hide sensitive data before you share it, then get it back.</p>

<p align="center">
  <a href="https://github.com/0xRa2d/Kitman/releases/latest/download/Kitman-Setup.msi"><img src="https://img.shields.io/badge/Download_for_Windows-F47B20?style=for-the-badge&logo=windows&logoColor=white" alt="Download for Windows"></a>
  &nbsp;
  <a href="https://github.com/0xRa2d/Kitman/releases/latest/download/Kitman-source.zip"><img src="https://img.shields.io/badge/For_developers:_source_code-24292F?style=for-the-badge&logo=github&logoColor=white" alt="For developers: source code"></a>
  <br>
  <sub>Windows 10 / 11 · free · works offline</sub>
</p>

---

### Kitman replaces IPs, server names, usernames, names, IDs and secrets in your text with placeholders. You share the safe text with an AI, a vendor or anyone else, and when the reply comes back Kitman puts the real values back in.

### Everything stays on your PC. Kitman can't connect to the internet.

## $\color{#F47B20}{\textsf{How to use it}}$

Copy any text with (CTRL + C) ... A small Kitman button appears next to the mouse.

<p align="center"><img src="docs/images/clipboard-button.png" width="720" alt="The Kitman button next to the cursor"></p>

Click it and you get the safe version, ready to paste.

<p align="center"><img src="docs/images/clipboard-window.png" width="720" alt="The masked text"></p>

When the reply comes back, copy it the same way and Kitman restores the real values.

For longer text, use the main window. Real text on the left, safe text on the right:

<p align="center"><img src="docs/images/mask.png" width="860" alt="Main window"></p>

And the reply with its real values back:

<p align="center"><img src="docs/images/unmask.png" width="860" alt="Unmask tab"></p>

The mapping table shows every placeholder and the real value behind it:

<p align="center"><img src="docs/images/mapping.png" width="860" alt="Mapping table"></p>

## $\color{#F47B20}{\textsf{Hide your own words}}$

Select any word, right-click it and choose **Hide**. Pick **Always** to save it in
your lists, or **Only this time**.

<p align="center"><img src="docs/images/hide-menu.png" width="860" alt="Right-click a word to hide it"></p>

Or add them in the **Settings** tab. Any word you put there is hidden every time:
keywords, project names, your organisation's name and branches, staff names,
servers, usernames, ID and phone numbers. Got a long list? **Import from file**
takes a txt or csv and sorts the values into the right lists.

<p align="center"><img src="docs/images/settings-lists.png" width="860" alt="Your own lists in Settings"></p>

## $\color{#F47B20}{\textsf{Screenshots and files}}$

- **Screenshot:** take one (Win + Shift + S), then click **Clipboard image -> Text**
  in the main window. Kitman reads the text (Arabic and English) and hides what's
  sensitive. Nothing is sent anywhere, the reading happens on your PC.
- **Files:** click **Open file** to load Word, Excel, PowerPoint, PDF or text files,
  and **Export masked file** to save a safe copy in the same format.

## $\color{#F47B20}{\textsf{What it hides}}$

- internal IPs and MAC addresses
- server and device names
- domains and emails
- usernames
- people's names, Arabic and English
- national ID / Iqama, IBAN, phone and card numbers
- passwords, keys and tokens (deleted, not replaced)
- anything you add yourself

The same value always gets the same placeholder, so the text still makes sense.


## $\color{#F47B20}{\textsf{Your data stays with you}}$

- Kitman blocks all network access inside itself the moment it starts, so it
  can't send your text anywhere. `tests/test_offline.py` checks this.
- Want a second lock? The Settings tab can add a Windows Firewall rule for
  Kitman, and "Test the lock" checks that it works.
- The placeholder table is saved in `%LOCALAPPDATA%\Kitman` and locked to your
  Windows account (DPAPI), so another account or PC can't read it. You can keep
  it in memory only, and "Clear session" wipes it.
- Kitman replaces values, it doesn't encrypt them. Look over the safe text before
  you share it, and if something was missed, right-click it or add it to your lists.

## $\color{#F47B20}{\textsf{Install}}$

Download `Kitman-Setup.msi` and run it. No admin rights needed.

Windows may say "Windows protected your PC" the first time because the app isn't
signed yet. Click **More info**, then **Run anyway**.

## $\color{#F47B20}{\textsf{Troubleshooting}}$

- **The button doesn't show up after copying.** It only appears when there's
  something to hide or restore. Check that the Kitman icon is next to the clock
  (under the `^` arrow) and not paused, and that your organisation's names are in Settings.
- **It seems stuck.** Start it again and the running copy is replaced.
- **Something else.** Errors go to `kitman_shortcut.log` next to the app. For more
  detail, put an empty file named `debug.flag` there and restart: it writes
  `kitman_debug.log` (steps only, never the text you copied). Open an issue and
  attach them.

## $\color{#F47B20}{\textsf{For developers}}$

```
git clone https://github.com/0xRa2d/Kitman.git
cd Kitman
python Kitman.py
```

Python 3.10+. The packages in `requirements.txt` are optional (Office/PDF files, OCR).

The source doesn't include Tesseract. For reading screenshots, install it with
`winget install UB-Mannheim.TesseractOCR` and pick Arabic during setup. Kitman finds it on its own
in `C:\Program Files\Tesseract-OCR`. Installed somewhere else? Put the full path to `tesseract.exe`
in `tesseract_cmd` in `kitman_config.json`.
Tests: `python -m unittest discover tests`

| file | what's in it |
| --- | --- |
| `Kitman.py` | the masking engine and the main window |
| `kitman_shortcut.py` | the clipboard button and the tray icon |
| `kitman_lang.py` | interface text, English and Arabic |
| `kitman_bidi.py` | shows Arabic right to left in the text boxes |
| `installer/` | builds `Kitman-Setup.msi` |
| `tests/` | masking, offline and language tests |
| `docs/demo.txt` | made-up data to try it with |

## $\color{#F47B20}{\textsf{License}}$

MIT. Made by Raed Alghamdi.

The installer includes [Tesseract OCR](https://github.com/tesseract-ocr/tesseract)
(Apache 2.0) for reading screenshots. Its licence is in the `Tesseract-OCR` folder of the install.
