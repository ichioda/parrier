# Building the Windows release

Run this on a trusted Windows machine with Docker Desktop (Linux containers)
and the source checkout. Collaborators receive only the generated bundle.

```powershell
powershell -ExecutionPolicy Bypass -File .\Build-Release.ps1 -Version 0.1.3
```

Options:

- `-IncludeSandbox` — default `$false`. The installer downloads the public
  sandbox image on the collaborator machine. Use
  `-IncludeSandbox:$true` for a fully offline bundle.
- `-IncludeLab` — also build and include the Android lab image. Large.
- `-OutDir <path>` — output directory, default `dist`.
- `-Version <value>` — image tag and bundle name.

The script:

1. Builds `parrier:local` and `parrier-docker-proxy:local` for `linux/amd64`.
2. Audits the images for `.go`, `go.mod`, `.git`, provider/proxy configs,
   `/home/parrier/.parrier` files, secret-looking environment variables, source
   control labels, and build-history host paths.
3. Saves the Parrier/proxy images (and the sandbox only with
   `-IncludeSandbox:$true`) and stages the image-only Compose file, installer,
   launcher, README, LICENSE, and `SHA256SUMS`.
4. Creates `dist\Parrier-<version>-windows-amd64.zip` as a portable archive.

The source tree, Dockerfile, build cache, `.git`, provider store, proxy pool,
and run data never enter the bundle. Do not commit `dist/`.

## Distribution

Send the `.zip` through a private channel, or sign `SHA256SUMS` with your
team key and publish the signature next to the archive. The installer verifies
every checksum before loading images.

The collaborators need Docker Desktop with Linux containers and, preferably,
Windows Terminal. The installer is portable: the extracted folder is the
installation and is added to the user PATH automatically; nothing is copied to
`%LOCALAPPDATA%`.
