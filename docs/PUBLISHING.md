# Upload to GitHub

Suggested repository name: `oke-upgrade-assessor`. This is a source export, not a clone of oci-log-mover. It contains no .git history and has not been published.

1. Extract the ZIP and open the `oke-upgrade-assessor` directory in a terminal.
2. Create an empty GitHub repository under your account named `oke-upgrade-assessor`. Do not initialize it with a separate README, license or .gitignore.
3. Review the files and run tests:

```bash
python3.12 -m unittest discover -s tests -v
```

4. Initialize and push from the extracted repository root:

```bash
git init -b main
git add .
git status --short
git commit -m "Initial OKE upgrade assessor export"
git remote add origin https://github.com/Umashankar-S/oke-upgrade-assessor.git
git push -u origin main
```

Replace the remote if you choose a different account/name. GitHub authentication uses your existing credential manager or SSH configuration. Do not embed access tokens in remote URLs.

Alternatively, use GitHub's Upload files interface to upload the extracted contents. Include hidden `.github/` and `.gitignore` files. Do not upload only the ZIP: its contents should become the repository files.

`SHA256SUMS` pins the unchanged exported script. If you intentionally change the script later, review the changes, update this checksum, and update provenance; otherwise the CI checksum check fails.
