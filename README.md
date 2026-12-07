# SogouPromise-Kernel-Build

Independent public build and reproducibility work for the open-source Rockchip RK3308 Linux kernel family, in support of experimental USB Audio Class 2 (UAC2) development.

## Current milestone: source and historical toolchain preflight

- Kernel candidate: [Radxa Linux](https://github.com/radxa/kernel/tree/7ed61b60d17606756890fcab816f1789a7fabec6), pinned to `7ed61b60d17606756890fcab816f1789a7fabec6` (Linux 4.4.143).
- Target architecture: ARM64 (AArch64).
- Historical cross-compiler: Linaro GCC 6.3.1 (2017.05), from the [Arm legacy toolchain archive](https://developer.arm.com/Downloads/-/Legacy%20Linaro%20GNU%20Toolchains).
- The first workflow checks out the exact candidate and downloads the official historical compiler package to calculate fingerprints. It does not extract or execute the compiler until trustworthy provenance and its SHA-256 pin have been reviewed.
- This repository contains public-source build tooling only. It does not contain or fetch original device firmware, private data, credentials, or proprietary binaries. No binary firmware is distributed.
- The candidate is **not** a verified vendor kernel. Passing a build is not proof of device ABI compatibility; no device access, installation, or flashing is part of this workflow.

## Running

Open **Actions → Kernel source and toolchain preflight → Run workflow**. The workflow uses a standard Linux GitHub-hosted runner, performs preflight only, has a fixed timeout, and does not upload artifacts or use a cache. A push affecting the workflow itself also triggers preflight.

The full candidate build and USB/ALSA ABI review are subsequent milestones, not yet completed. Upstream Linux source and toolchain retain their respective licenses; they are downloaded from their upstream distributions rather than vendored here.
