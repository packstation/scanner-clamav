# Packstation ClamAV scanner

[![Test](https://github.com/packstation/scanner-clamav/actions/workflows/release.yml/badge.svg?branch=main)](https://github.com/packstation/scanner-clamav/actions/workflows/release.yml?query=branch%3Amain)
[![License](https://img.shields.io/github/license/packstation/scanner-clamav)](LICENSE)

Scans files for [Packstation](https://github.com/packstation/packstation) with [ClamAV](https://www.clamav.net). A Packstation worker sends files to this service over HTTP, and the service scans them with `clamd`.

```text
Packstation  <-- mTLS --  worker  -- HTTP -->  scanner-clamav  -- Unix socket -->  clamd
                                               \______ one container ______________/
```

The service implements [api/scanner.yaml](api/scanner.yaml), the API for all scanners of Packstation. To connect a different scanner, start with [scanner-base](https://github.com/packstation/scanner-base).

It also contains what ClamAV needs so that `CLEAN` means that the whole file was scanned:

- **Settings** that report encrypted content and files above the limits of ClamAV.
- **Rules** for [archives that ClamAV can't open](FORMATS.md). Without them, ClamAV reports these files as clean.
- **A test** after each start, after each update of the signatures and after a failed scan. If ClamAV fails the test, the service returns `503` and the worker sends no files.

## Run it

The image of this repository doesn't contain ClamAV. It copies the service to a volume, and the official ClamAV image runs it from there. You can use your own ClamAV image, but only the one in [clamav/Containerfile](clamav/Containerfile) is tested.

The image is `ghcr.io/packstation/scanner-clamav`, for amd64 and arm64. Its tag is the version of the [release](https://github.com/packstation/scanner-clamav/releases), for example `0.1.0`.

These steps start it for a test on your computer. You need a copy of this repository, Podman and 6 GB of free memory. For Docker, replace `podman` with `docker`.

1. **Copy the service to a volume.** Replace `0.1.0` with the newest version:

    ```bash
    podman run --rm -v scanner:/scanner ghcr.io/packstation/scanner-clamav:0.1.0
    ```

2. **Start the updates of the signatures:**

    ```bash
    CLAMAV=$(test/image.sh)
    podman run -d --name signatures --user clamav -v scanner:/scanner:ro -v signatures:/var/lib/clamav \
      --entrypoint sh "$CLAMAV" /scanner/current/signatures.sh
    ```

3. **Start ClamAV with the service:**

    ```bash
    podman run -d --name clamav --user clamav --memory 6g --read-only --cap-drop all \
      -e TMPDIR=/var/log/clamav -v scanner:/scanner:ro -v signatures:/var/lib/clamav:ro -v scanning:/var/log/clamav \
      -p 127.0.0.1:8000:8000 --entrypoint sh "$CLAMAV" /scanner/current/clamav.sh
    ```

4. **Check it.** The first request takes up to a few minutes, because ClamAV loads its signatures and the service tests it:

    ```bash
    curl -fsS --retry 60 --retry-delay 5 --retry-all-errors http://127.0.0.1:8000/v1/version
    ```

    You should see the version of ClamAV and of its signatures.

> [!WARNING]
> The service has no password and no TLS. In production, run it in a private network that only the worker can reach. ClamAV itself needs no internet access, only the updates do.

To update the service, repeat step 1 with the new version and restart both containers. A running container keeps its old version until then.

### Check the image

Every image has an attestation: a signed record of the commit and the workflow that built it. To check it, you need the [GitHub CLI](https://cli.github.com):

```bash
gh attestation verify oci://ghcr.io/packstation/scanner-clamav:0.1.0 --repo packstation/scanner-clamav \
  --signer-workflow packstation/scanner-clamav/.github/workflows/release.yml
```

The command also shows the digest. To run exactly the image that you checked, use `ghcr.io/packstation/scanner-clamav@sha256:...`.

## Settings

Environment variables of the ClamAV container:

| Variable | Default | Description |
|---|---|---|
| `PARALLEL` | `1` | Number of files to scan at the same time. The Packstation setups for Compose, Podman and Kubernetes set it for you. If you run the scanner on its own, use the same value as `worker.parallel` of the worker. |
| `MAX_SCAN_TIME` | `1200000` | Time limit for a scan in milliseconds. If you increase it, keep `jobs.maxScanTime` of Packstation more than twice as long. |
| `TMPDIR` | `/tmp` | Directory for unpacked files. Set it to the volume `/var/log/clamav`, as in the example. |
| `PORT` | `8000` | Port of the service |

Environment variables of the container with the updates:

| Variable | Default | Description |
|---|---|---|
| `CLAMAV_MIRROR` | `database.clamav.net` | Address of a mirror, for example `https://mirror.example.com` |
| `HTTPS_PROXY`, `HTTP_PROXY` | None | Address of a proxy |
| `HTTPS_PROXY_FILE` | None | File with the address of the proxy, if it contains a password |

If the mirror or the proxy uses a private CA, mount its certificate in `/etc/packstation/ca`.

ClamAV needs this much memory and disk space:

- **Memory:** 2 GB, and 4 GB for each file that is scanned at the same time. The size after unpacking counts. With less, a small archive can stop ClamAV.
- **Disk:** 6 GB in `TMPDIR` for each file that is scanned at the same time. Use a disk, not a `tmpfs`.

## Run it without containers

1. **Install the files.** They are in `/opt/scanner-clamav/current` after that:

    ```bash
    CGO_ENABLED=0 go build -o scanner-clamav .
    sudo ./scanner-clamav install /opt/scanner-clamav
    ```

2. **Set up ClamAV** with the settings in `clamd.conf`. Copy `packstation.ldb` and `packstation.yar` to the directory with the signatures. Set `TZ=UTC` in the environment of `clamd`, and empty its temporary directory before each start.

3. **Start the service** with the address of `clamd`:

    ```bash
    CLAMD_ADDRESS=unix:///run/clamav/clamd.sock /opt/scanner-clamav/current/scanner-clamav serve
    ```

    `tcp://127.0.0.1:3310` works too. If you add a command, as in `serve clamd --config-file=/etc/clamav/clamd.conf`, the service starts `clamd` with it.

## Results

| ClamAV | Result |
|---|---|
| Nothing found | `CLEAN` |
| A virus or other malware | `MALICIOUS` |
| Something that only looks dangerous, for example a link that hides its real address | `SUSPICIOUS` |
| Encrypted content, more than 2 GB after unpacking, or an archive that ClamAV can't open | `UNKNOWN`, with the part that was not scanned |

See [Formats](FORMATS.md) for the archives that ClamAV can't open, and for files that are `CLEAN` or `UNKNOWN` although you may not expect it.

Without a result, the service returns an error:

| Status | Reason |
|---|---|
| `503` | ClamAV is loading its signatures or failed its test. The response contains the reason. |
| `504` | The scan took longer than `MAX_SCAN_TIME`. |
| `500` | ClamAV reported an error for this file. |
| Closed connection | ClamAV stopped during the scan. The container then ends, so that it can start again. |

## Tests

You need Go, Podman and Python 3.11 or newer. The scripts use up to 2 GB of memory each.

```bash
python3 -m venv .venv
.venv/bin/pip install -r test/requirements.txt

go test ./...
test/release.sh                                   # the image and the script of a release, needs Docker
test/formats.sh                                   # all kinds of archives, with a real ClamAV
test/signatures.sh                                # updates in a closed network, through a mirror and a proxy
PYTHON=.venv/bin/python test/container.sh         # start, crash, update and stop
```

`test/container.sh` also runs with `ENGINE=docker`.

To test a change with the steps in [Run it](#run-it), build the image with `podman build -t scanner-clamav -f Containerfile .` and use `scanner-clamav` in step 1.

## Releases

Every push to `main` that passes the tests publishes a new version if its commits have a feature or a fix. The [commit messages](https://www.conventionalcommits.org) decide the version:

| Message | Version |
|---|---|
| `fix: ...`, `perf: ...` | `0.1.0` to `0.1.1` |
| `feat: ...` | `0.1.0` to `0.2.0` |
| `feat!: ...` or `BREAKING CHANGE: ...` | `0.1.0` to `0.2.0`, and from `1.0.0` on to the next major version |
| `docs`, `test`, `ci`, `chore`, `build`, `refactor`, `style` | No release |

`api/scanner.yaml` is a copy from the Packstation repository, and `api/ref` names the release that it is from. Don't edit it here. To update it, run `api/update.sh` with the tag of a release, for example `v0.1.0`. A weekly test fails if the latest release of Packstation has another one.

## License

Apache 2.0, see [LICENSE](LICENSE). ClamAV is a separate program with its own license (GPL 2.0), and is not part of the image of this repository.
