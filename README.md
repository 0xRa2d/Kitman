<p align="center"><img src="assets/kitman.png" width="80" alt="Kitman"></p>

<h1 align="center">Kitman · كِتمان</h1>

<p align="center">Hide sensitive data before you share text with anyone outside, then put it back.</p>

<p align="center">
  <a href="https://github.com/0xRa2d/Kitman/releases/latest/download/Kitman-Setup.msi"><img src="https://img.shields.io/badge/Download_for_Windows-F47B20?style=for-the-badge&logo=windows&logoColor=white" alt="Download for Windows"></a>
  &nbsp;
  <a href="https://github.com/0xRa2d/Kitman/releases/latest/download/Kitman-source.zip"><img src="https://img.shields.io/badge/For_developers:_source_code-24292F?style=for-the-badge&logo=github&logoColor=white" alt="For developers: source code"></a>
  <br>
  <sub>Windows 10 / 11 · no admin rights needed · <a href="https://github.com/0xRa2d/Kitman/releases/latest">release notes</a></sub>
</p>

---

I wrote this because I kept needing help from AI tools, vendors and support teams
with logs full of internal IPs, server names, usernames and people's names.

Kitman swaps those for placeholders. You share the safe version, and when the
reply comes back Kitman puts the real values back in. Everything happens on your
PC and the app can't reach the network.

## How it works

**1. Copy any text, anywhere.** A small Kitman button shows up next to the mouse.

<p align="center"><img src="docs/images/clipboard-button.png" width="720" alt="The Kitman button appears next to the cursor after copying"></p>

**2. Click it.** You get the safe version, ready to copy and paste wherever you want.

<p align="center"><img src="docs/images/clipboard-window.png" width="720" alt="The masked text in Kitman's window"></p>

**3. Got a reply?** Copy it the same way. Kitman sees the placeholders and gives
you the reply back with the real values.

For longer text there's also the main window:

<p align="center"><img src="docs/images/mask.png" width="860" alt="Main window: real data on the left, safe text on the right"></p>

Real data on the left, safe text on the right, each kind of value in its own
colour. Ports, times, public IPs and ticket numbers are left alone so the text
still makes sense to whoever reads it.

<p align="center"><img src="docs/images/unmask.png" width="860" alt="Unmask tab: the reply with placeholders becomes the real answer"></p>

Paste the reply on the left, read the real answer on the right.

<p align="center"><img src="docs/images/mapping.png" width="860" alt="Mapping table: every placeholder and the value behind it"></p>

The mapping table shows what was replaced and with what.

## Download

**[Download Kitman-Setup.msi](https://github.com/0xRa2d/Kitman/releases/latest/download/Kitman-Setup.msi)** (always the latest version) and run it.
It installs for your user only, so it doesn't ask for admin rights, and adds Kitman
to the Start menu. OCR for screenshots is included. Windows 10 or 11.

Uninstalling (Settings -> Apps) also removes your lists, logs and the saved
placeholder table.

The first time, Windows may show *"Windows protected your PC"* because the exe
isn't code-signed. Click **More info** -> **Run anyway**. If you'd rather not
run a downloaded file, run it from source (see below), it's the same code.

Want the code instead? **[Kitman-source.zip](https://github.com/0xRa2d/Kitman/releases/latest/download/Kitman-source.zip)** is the source of the same release.

## What it hides

- internal IP addresses (IPv4 and IPv6) and your own public ranges
- MAC addresses
- server and device names (`DC01`, `SW-CORE-01`, `host=srv-web` ...)
- internal domains and email addresses
- usernames in logs, `DOMAIN\user`
- people's names, in Arabic and English
- national ID / Iqama, IBAN, phone and card numbers
- passwords, keys and tokens (these are deleted, not replaced)
- anything you add yourself, like your organisation's name, city, branches or projects

The same value always gets the same placeholder, so the reader can still follow
what happened ("USER1 logged in from HOST1, then HOST1 talked to A.A.A.B").

## Your data stays with you

Kitman blocks every network call inside itself as soon as it starts
(`tests/test_offline.py` checks this). If you want a second lock, the Settings
tab can add a Windows Firewall rule for it, and "Test the lock" checks the rule
without contacting a real server.

The placeholder table is saved in `%LOCALAPPDATA%\Kitman` and sealed to your
Windows account with DPAPI, so another account or PC can't read it. You can
keep it in memory only from Settings, and "Clear session" wipes it.

## Other things

- The interface is Arabic or English depending on your Windows language. The
  button in the top-right corner switches it.
- Ctrl + / Ctrl - (or Ctrl + mouse wheel, or pinch) changes the text size, Ctrl 0 resets it.
- Closing the window leaves it running next to the clock so the clipboard button
  keeps working. Right-click the tray icon to pause it, start it with Windows, or exit.
- It can open .docx, .xlsx, .pptx, .pdf and text files and export a masked copy
  in the same format. Screenshots work too through OCR.

## Your settings

The first time you run Kitman it knows nothing about your organisation. Open the
Settings tab and add your domain keyword, organisation name, internal IP ranges
and staff names, and those get hidden too. You can also right-click any word in the main
window and pick what it is (person, host, user, domain, IP, ID...) to hide it
once or always.

These settings are saved in `kitman_config.json` next to the app. That file
describes your environment, so it's in `.gitignore`; never commit it.

| setting | what it does |
| --- | --- |
| `domain_keywords` | any domain / server / word containing one of these is hidden |
| `internal_domains` | your domains that don't contain a keyword |
| `internal_cidrs` | public IP ranges you own (private ranges are automatic) |
| `identity_terms` | anything that points back to you: organisation name, city, branches |
| `keywords` | project or system names |
| `person_names` | staff names, Arabic or English |
| `host_names` | servers or devices the rules don't catch on their own |
| `user_names` | usernames and accounts, hidden anywhere they appear |
| `id_values` | ID, account or phone numbers that must always be hidden |
| `never_hide` | values that must always stay visible |

## For developers

Kitman 1.0 is built for **Windows 10 and 11** (ARM laptops run it through
Windows' x64 emulation). It needs Python 3.10+ and nothing else. The extras
in `requirements.txt` are optional.

```
git clone https://github.com/0xRa2d/Kitman.git
cd Kitman
python Kitman.py
```

Or double-click `Start Kitman.bat`. The first time it sets up a local `venv` with the
optional extras from `requirements.txt` (Office / PDF files, OCR, encrypted export).

Run the tests:

```
python -m unittest discover tests
```

The installer is built by the GitHub workflow. To publish a version, open
Actions -> build -> Run workflow and type it (e.g. `1.0.1`). GitHub runs the
tests, builds and test-installs it on Windows, and attaches `Kitman-Setup.msi`
and `Kitman-source.zip` to a new release.

| file | what's in it |
| --- | --- |
| `Kitman.py` | the masking engine and the main window |
| `kitman_shortcut.py` | the shortcut: clipboard button, tray icon, single instance |
| `kitman_lang.py` | interface text, English and Arabic |
| `kitman_bidi.py` | shows Arabic lines right to left in the text boxes |
| `installer/` | the WiX script for `Kitman-Setup.msi` |
| `tests/` | masking, offline guard and language tests |
| `docs/demo.txt` | made-up data to try it with (`docs/demo_config.json` has matching settings) |

Linux and macOS aren't supported yet, but the engine is plain Python so it should come later.

## Troubleshooting

- **The shortcut button doesn't show up after copying.** It only appears when there's
  something to hide or to restore; plain text is ignored. Check that the tray icon is
  there (the `^` arrow next to the clock) and not paused, and that your
  organisation's names are in Settings.
- **Nothing happens when I double-click the .bat.** Install Python 3.10+ from
  python.org and tick "Add python.exe to PATH", or use the exe from Releases.
- **It seems stuck.** Start it again and the running copy gets replaced.
- **Something else.** Errors go to `kitman_shortcut.log` next to the app. For a
  step-by-step trace put an empty file named `debug.flag` there and restart, it
  writes `kitman_debug.log` (steps only, never the text you copied). Open an
  issue and attach them.

## Limits

- It replaces values, it doesn't encrypt them. The point is that whoever reads
  the text can't tell whose data it is.
- If something is ambiguous Kitman leaves it alone instead of breaking the text,
  so look over the result before you share it. Anything it missed can be added to
  your lists or right-clicked in the main window.
- The AI name check helps but it can guess wrong. The rules are what you can rely on.

## License

MIT, see `LICENSE`.
