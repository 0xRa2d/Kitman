<p align="center"><img src="assets/kitman.png" width="80" alt="Kitman"></p>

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

Kitman replaces IPs, server names, usernames, names, IDs and secrets in your text
with placeholders. You share the safe text with an AI, a vendor or anyone else,
and when the reply comes back Kitman puts the real values back in.

Everything stays on your PC. Kitman can't connect to the internet.

## How to use it

Copy any text. A small Kitman button appears next to the mouse.

<p align="center"><img src="docs/images/clipboard-button.png" width="720" alt="The Kitman button next to the cursor"></p>

Click it and you get the safe version, ready to paste.

<p align="center"><img src="docs/images/clipboard-window.png" width="720" alt="The masked text"></p>

When the reply comes back, copy it the same way and Kitman restores the real values.

For longer text, use the main window. Real text on the left, safe text on the right:

<p align="center"><img src="docs/images/mask.png" width="860" alt="Main window"></p>

And the reply with its real values back:

<p align="center"><img src="docs/images/unmask.png" width="860" alt="Unmask tab"></p>

## Hide your own words

Select any word, right-click it and choose **Hide**. Pick **Always** to save it in
your lists, or **Only this time**.

<p align="center"><img src="docs/images/hide-menu.png" width="860" alt="Right-click a word to hide it"></p>

You can also add words in the **Settings** tab: your organisation's name, staff
names, servers, usernames, ID numbers, projects. They get hidden every time.

## What it hides

- internal IPs and MAC addresses
- server and device names
- domains and emails
- usernames
- people's names, Arabic and English
- national ID / Iqama, IBAN, phone and card numbers
- passwords, keys and tokens (deleted, not replaced)
- anything you add yourself

The same value always gets the same placeholder, so the text still makes sense.

It also works on Word, Excel, PowerPoint, PDF and text files, and on screenshots (OCR).

## Install

Download `Kitman-Setup.msi` and run it. No admin rights needed.

Windows may say "Windows protected your PC" the first time because the app isn't
signed yet. Click **More info**, then **Run anyway**.

## For developers

```
git clone https://github.com/0xRa2d/Kitman.git
cd Kitman
python Kitman.py
```

Python 3.10+. The packages in `requirements.txt` are optional (Office/PDF files, OCR).
Tests: `python -m unittest discover tests`

## License

MIT. Made by Raed Alghamdi.
