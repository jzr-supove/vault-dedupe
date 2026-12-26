# Vault Dedupe

Finds duplicate logins in a Bitwarden export and helps you decide which to keep. It is one HTML file that runs
offline in your browser.

Unofficial: not made by or connected to Bitwarden.

## Privacy

- The page makes no network requests. Its content security policy blocks them, so the browser enforces this too.
- Nothing is stored, and your export file is never changed.
- Passwords stay hidden until you choose to show them.

An unencrypted export holds every password in plain text. Delete it permanently when you are done.

## Use

1. In Bitwarden, export your vault as `.json` (not the encrypted kind).
2. Download `vault-dedupe.html`, open it and drop the export on it. There is also a made-up sample to try first.
3. Review the groups. Exact duplicates can be approved in one go. For the rest, choose what to keep and which
   details to copy across.
4. Pick a result:
   - **A PowerShell script and a checklist** for changing your existing vault.
   - **A cleaned `.json`** for importing into an empty vault. Importing it into the same vault adds everything again.

## Run the script

The script uses the [Bitwarden command-line app](https://bitwarden.com/help/cli/). It needs PowerShell 7 if it
copies website addresses. Windows blocks downloaded scripts, so unblock it first:

```powershell
bw login
$env:BW_SESSION = bw unlock --raw
Unblock-File .\bitwarden-delete-duplicates.ps1
.\bitwarden-delete-duplicates.ps1          # shows what it would do
.\bitwarden-delete-duplicates.ps1 -Apply   # does it
bw lock
```

- Removed logins go to the Bitwarden trash, where they stay for 30 days.
- A login that changed after the export, or a duplicate with file attachments, is skipped.
- Website addresses are the only detail the script copies. It checks that they arrived before removing the
  duplicate. Anything else to copy is in the checklist, to do by hand.
- Logins owned by an organization are never scripted.

Try it with one or two logins first.

## Development

No dependencies. The tests need Node.js; the script tests also need PowerShell 7 on Windows, and use a fake `bw`.

```sh
npm test
npm run build   # writes vault-dedupe.html from src/
```

[SPEC.md](SPEC.md) describes the matching rules and the script's safety checks.

## License

[MIT](LICENSE)
