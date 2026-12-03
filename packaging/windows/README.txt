PARRIER FOR WINDOWS
==================

Parrier is a security testing console for authorized engagements. This package
contains the prebuilt Parrier and proxy images, the Windows launcher, and an
image-only Compose file. It contains no source code. The public sandbox image is
downloaded by the installer.

REQUIREMENTS

- Windows 10 or 11, 64-bit.
- Docker Desktop with the Linux containers engine (WSL 2 backend).
- Windows Terminal is recommended; the console is a full TUI.
- Internet access during install to download the public sandbox image (~6 GB).
- At least ~10 GB free in Docker Desktop for the loaded images.

INSTALL (PORTABLE)

1. Extract the ZIP with Windows Explorer, Expand-Archive, or 7-Zip:

   Expand-Archive .\Parrier-<version>-windows-amd64.zip -DestinationPath .

2. Open PowerShell in the extracted folder and run:

   powershell -ExecutionPolicy Bypass -File .\Install-Parrier.ps1

   The extracted folder is the installation. Nothing is copied to
   %LOCALAPPDATA%. The installer verifies the checksums, loads the Parrier/proxy
   images, downloads ichioda/parrier-sandbox:0.1.1 if it is not already
   present (~6 GB), creates parrier.cmd here, and adds this folder to your user
   PATH. A reinstall with the sandbox already present skips the download.

3. Open a new terminal and run:

   parrier chat

   If PATH has not refreshed yet, close and reopen the terminal. Until then,
   .\parrier.cmd chat also works from the extracted folder.

The folder must stay at this path. If you move it, run Install-Parrier.ps1 again
from the new location so PATH points to the new copy.

RUN

   parrier
   parrier chat
   parrier -t https://example.lab --scan-mode quick
   parrier apk .\app.apk

With no arguments, Parrier opens chat. CLI arguments are passed through.

On first use, open /model in the TUI and enter your own provider credentials.
The provider key is stored in the local Docker volume parrier-home, not in this
package.

DATA

   <extracted folder>\data\runs      scan output
   <extracted folder>\data\targets   app files mounted read-only into the sandbox
   Docker volume parrier-home          provider settings and proxy pool

Runs stay inside the portable folder. Moving the folder moves the runs with
it; deleting the folder deletes them. Back up `data\runs` if you need the scan
artifacts. The provider volume is separate.

UPDATE

Extract the new release over the same folder and run Install-Parrier.ps1 again.
The images and launcher are replaced; runs, targets, the PATH entry, and the
parrier-home volume are preserved.

If you extract to a different folder, run the new installer there and remove
the old folder from the user PATH.

REMOVE

Delete the extracted folder and remove it from the user PATH. This also deletes
`data\runs` and `data\targets`. To remove local provider settings too:

   docker volume rm parrier-home

PRIVACY

- The Parrier/proxy images contain the compiled binary, runtime dependencies, and the skill catalog.
- The sandbox image is pulled from the public upstream registry during install.
- No source tree, Git history, build cache, provider key, proxy credential, or
  scan output is included.
- Images are built with trimmed paths and without VCS metadata.
- The bundle archive contains only relative paths and no local metadata.
- Do not share `<extracted folder>\data` or the parrier-home volume; they
  contain your engagement data and credentials.

LICENSE

Apache License 2.0. See LICENSE.
