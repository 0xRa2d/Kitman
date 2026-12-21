# Security

Kitman handles sensitive text, so security reports are welcome.

## Reporting a problem

Please don't open a public issue for a security problem. Use
**Security -> Report a vulnerability** on this repository (private reporting),
and include:

- what you found and how to reproduce it
- the Kitman version (it's in the window title)
- whether real data could leave the machine or show up unmasked

I'll reply as soon as I can, and you'll get credit in the release notes if you want.

## What counts

- any way Kitman sends data over the network
- sensitive values that stay visible after masking
- the saved mapping (`%LOCALAPPDATA%\Kitman\session.dat`) being readable by
  another Windows account
- a placeholder restoring to the wrong value

## Supported versions

Only the latest release gets fixes.
