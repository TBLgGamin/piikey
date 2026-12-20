# piikey 0.2.0 privacy notice

**Effective December 20, 2026.** This notice covers the piikey Windows app version 0.2.0, published by TBLgGamin. It does not describe later versions.

## What piikey reads and why

- **Masking.** Masking is off by default. When you enable it for supported sites or programs, piikey checks the text you type or paste and supported files you upload. It reads focused fields through Windows accessibility features and reads the clipboard when you paste. The focused-field reader skips password fields. If the accessibility reader is unavailable, piikey can check the whole protected request instead. It tries to replace detected values with stand-ins before forwarding the request and can restore known stand-ins in the response on your PC. Detection can miss information.
- **Highlighting.** If you turn on highlighting, piikey checks the focused field to show whether it may contain personal data. Highlighting itself does not save the contents of the field.
- **File scanning.** You can scan files on demand. Background inventory is off by default. If you turn it on without choosing folders, piikey checks existing Documents, Desktop and Downloads folders under your Windows profile and applicable local OneDrive Documents and Desktop folders. You can choose or exclude locations.

Depending on the input, piikey may encounter names, contact details, account or government identifiers, credentials, financial details, or sensitive information such as health information. Detection runs on your PC.

## What is stored

The encrypted local vault holds original values and their stand-ins so piikey can reuse and restore them. The local activity history records stand-ins, sites or programs, and times. The local inventory records file paths, sizes, modification times, and counts by category, not the detected original values. Paths and stand-ins can still identify people in context. App data is stored under `%LOCALAPPDATA%\piikey`.

## What is transmitted or shared

The app does not require a piikey account or use a piikey-hosted service for detection, the vault, or inventory. It requests a detection model from Hugging Face when needed and checks the downloaded model before using it. Hugging Face receives the normal network information associated with the download; piikey does not send the text or files being scanned as part of that download.

The site or program you choose still receives your outgoing request, including any stand-ins and any content that piikey leaves unchanged or misses. Traffic outside protection is not masked. Destinations handle requests under their own privacy policies. If you export vault records, the exported file can contain original values. You control where those exports are stored or shared.

## Retention and deletion

Vault records stay on your PC unless you remove them with **Forget** or **Wipe**, or delete the local app data. Forget and Wipe also remove corresponding activity entries but do not erase exports, backups, or copies already held by a destination. Excluding a folder removes its entries from the inventory. The interactive uninstaller offers to delete local app data. Declining that option, or uninstalling silently, keeps the data.

## Security

The vault is encrypted, and Windows DPAPI protects its key and the private key for the local certificate used by masking. Masking HTTPS traffic requires trusting that certificate for your Windows user. The uninstaller removes it from that user's trust store. The optional HTTP API is off by default, listens only on the local machine, and requires a token when enabled.

## Contact

For questions about this notice, use the [piikey support tracker](https://github.com/TBLgGamin/piikey/issues). It is public: do not include personal data, real examples, vault exports, or logs containing sensitive information. Report security vulnerabilities through [GitHub private vulnerability reporting](https://github.com/TBLgGamin/piikey/security/advisories/new).
