# Formats that ClamAV can't open

ClamAV reports these files as clean without checking their content. The rules in [packstation.ldb](files/packstation.ldb) and [packstation.yar](files/packstation.yar) make them `UNKNOWN`, also inside other archives. If ClamAV finds a virus in the same file, the result is `MALICIOUS` or `UNKNOWN`, because ClamAV can stop at the first match.

| Kind | Formats |
|---|---|
| Archives | 7z, ARJ, ACE, WIM. ClamAV opens some 7z and ARJ files, but doesn't report when it fails. |
| Packages | `.deb` and other `ar` archives, `.rpm` |
| Compressed files | zstd, LZ4, lzop, lzip, `.lzma`, `.Z`, bzip2 files with several parts, for example from `pbzip2`, or with an empty one |
| ZIP | ZIP files with LZMA, PPMd, XZ or zstd, ZIP64 files, streamed ZIP files behind other data, and ZIP files whose entries and directory do not match |
| tar | Tar files in the old v7 format, and all that ClamAV reads differently from other programs: with sizes in extended headers, in binary or from 2 GB, sparse files, extended headers above 1024 bytes, and entry types that ClamAV skips |
| Disks | SquashFS, ext, FAT, NTFS, XFS and Btrfs file systems, qcow2, VMDK, VHD, VHDX and VDI images, and all disks with a GUID partition table (GPT) |

## Files that are still `CLEAN`

ClamAV treats every format that it doesn't recognize as normal data. The rules can't match these files:

- **Formats without a marker,** for example Brotli. `.lzma` files have no marker either. The rules match the ones that common programs write, but not all with a changed header.
- **A streamed ZIP file with other data in front of it and more data behind it,** if the file begins like a tar, ISO, OLE, cab, cpio, RAR or ZIP file. It looks like a normal archive with a ZIP file inside.
- **A second tar file behind the end mark of the first one.** ClamAV doesn't scan its files as files of their own. `tar` unpacks them only with `--ignore-zeros`.
- **A tar file behind other data.** `tar` unpacks it with an error.

In HTML and script files above 500 MB, ClamAV doesn't detect obfuscated code.

## Normal files that are `UNKNOWN`

- Bootable ISO images. They contain a FAT or SquashFS image, and many also have a GPT.
- Self-extracting programs that contain one of these formats.
- ZIP files that a program wrote with ZIP64 sizes although they are small, for example `.npz` files from NumPy.
- Tar files with sparse files, very long names or many extended attributes.
- Tar files in the old v7 format. Today's programs write newer ones.
- A few files of numbers that begin like an `.lzma` file, for example some `.mat` files.
- Files with more than a million ZIP entries.
- Archives with broken ZIP files inside, for example the source code of Go with its tests.
