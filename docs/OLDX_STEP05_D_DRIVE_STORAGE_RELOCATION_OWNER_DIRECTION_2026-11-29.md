# BAJUTO Step05 — Owner directs D: drive for all four candidate builds

2026-11-29 ~21:38 IST. Owner explicitly directed: **"d drive no upyog karo tema sari jagya chhe"**. This is a storage-location preference/instruction, NOT authorization for destructive WSL export/unregister, Docker data moves, local build, external registry operations, or a new image push.

Latest owner WSL screenshot verified:
- WSL `/root`: `/dev/sdd` size1007G, used28G, avail929G, mounted `/`.
- Docker RootDir `/var/lib/docker`: **same** `/dev/sdd` filesystem, avail929G.
- Windows C: DrvFs `/mnt/c`: size131G, used106G, **25G available**, 81% used.
- Owner says Windows D: has ample space; actual D: free and current WSL VHDX backing Windows volume UNKNOWN.

**Key caution:** Linux WSL virtual device reporting 929G is a filesystem quota, not proof that the Windows volume hosting sparse VHDX has 929G physical free. C: with 25G is barely above the four-role admission floor (24 GiB Linux side) and has inadequate comfort margin for builds. Merely changing project working directory to `/mnt/d` DOES NOT move `/root` and `/var/lib/docker` layers; DO NOT move Docker's overlay2 data-root onto raw NTFS/DrvFS (`/mnt/d/...`) or copy existing `/var/lib/docker` files.

**Next action (read-only):** WSL root inspect `df -h /mnt/d`, current `WSL_DISTRO_NAME`, Windows per-distro registry `HKCU:\Software\Microsoft\Windows\CurrentVersion\Lxss\*\{DistributionName,BasePath}` but emit only **distro name + BasePath drive letter**, never full paths/private content. After confirming D free and distro currently on C, choose supported WSL version's **native distro VHDX move** or nondestructive backup-first export/import, ensuring /root, Docker state and receipts persist. Before migration verify Docker is truly resident inside that WSL distro, back up, close relevant processes, don't issue `wsl --unregister` or stop/move until exact distro and supported method known; then check full postmove Docker state and image IDs read-only. Microsoft official WSL FAQ warns `wsl --unregister` destroys distro data; use only after verified recoverable backup and separate explicit owner consent, preferably avoid it entirely. References: https://learn.microsoft.com/en-us/windows/wsl/faq ; https://learn.microsoft.com/en-us/windows/wsl/basic-commands .

Original consolidated source remains `e1df69f822f98b45666628a6c1a13ed3e33a5e21`. Existing Stage A GitHub command pinning that commit requires clean fixed HEAD, so new documentation commits on `security-hardening-review` make that exact command's `git rev-parse HEAD` check fail; before approved A run, prepare an immutable pinned-source checkout/appropriate guard preserving correctness, NOT weaken clean/checksum. The storage investigation **does not constitute A local four-image build+OFF smoke approval**.

Maintain old H2AU four manifest proofs, frozen Mediator 57-match scan, old one-shot marker/evidence, user's dirty files and production OFF. Step05 ACTIVE; security/hosted HOLD.
