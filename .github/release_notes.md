## Download

**[Kitman-Setup.msi](https://github.com/0xRa2d/Kitman/releases/latest/download/Kitman-Setup.msi)**: run it and Kitman is installed for your user
(no admin rights) and added to the Start menu. OCR for screenshots is included.
Windows 10 / 11.

The first time, Windows may say *"Windows protected your PC"* because the files
aren't code-signed. Click **More info** -> **Run anyway**.

To check the download wasn't changed on the way, compare its SHA-256 with the one
shown next to it below:

```
certutil -hashfile Kitman-Setup.msi SHA256
```

## What it does

Copy any text, click the small Kitman button that appears, and share the safe
version. IPs, hostnames, users, domains, IDs and names are replaced with
placeholders. Paste the reply back and Kitman restores the real values.
Everything stays on your PC and Kitman can't reach the network.

**[Kitman-source.zip](https://github.com/0xRa2d/Kitman/releases/latest/download/Kitman-source.zip)**: the source code of this release, for developers.
