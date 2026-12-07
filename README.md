# SogouPromise-Kernel-Build

Independent public build and reproducibility work for the open-source Rockchip RK3308 Linux kernel family, in support of experimental USB Audio Class 2 (UAC2) development.

## Current milestone: candidate ABI diagnostics

- Kernel candidate: [Radxa Linux](https://github.com/radxa/kernel/tree/7ed61b60d17606756890fcab816f1789a7fabec6), pinned to `7ed61b60d17606756890fcab816f1789a7fabec6` (Linux 4.4.143).
- Target architecture: ARM64 (AArch64).
- Historical cross-compiler: Linaro GCC 6.3.1 (2017.05), from the [Arm legacy toolchain archive](https://developer.arm.com/Downloads/-/Legacy%20Linaro%20GNU%20Toolchains).
- [Preflight #1](https://github.com/mike126126/SogouPromise-Kernel-Build/actions/runs/47773563916) passed: source checkout verified and official historical compiler archive downloaded; both SHA-256 and MD5 were recorded without executing the compiler.
- Candidate build requires a matching checksum from Arm's separate historic `.asc` file and the previously observed SHA-256 before extracting or executing the compiler. The 44-option experimental Kconfig profile must resolve without differences before compilation. A clean build will produce `vmlinux` and `Module.symvers` and record their fingerprints in the run log.
- This repository contains public-source build tooling only. It does not contain or fetch original device firmware, private data, credentials, or proprietary binaries. No binary firmware is distributed.
- The candidate is **not** a verified vendor kernel. Passing a build is not proof of device ABI compatibility; no device access, installation, or flashing is part of this workflow.

## Running

Open **Actions → Kernel source and toolchain preflight → Run workflow**. The workflow uses a standard Linux GitHub-hosted runner, performs preflight only, has a fixed timeout, and does not upload artifacts or use a cache. A push affecting the workflow itself also triggers preflight.

To run the second workflow, open **Actions → RK3308 candidate kernel build → Run workflow**. It also starts on pushes that change only its workflow path, has a 120-minute timeout, and uses no cache or artifact upload. [Build #2](https://github.com/mike126126/SogouPromise-Kernel-Build/actions/runs/47774016846) passed all steps: `vmlinux` (ELF64 AArch64), `Module.symvers` (10,891 rows), 775 modules, 44/44 configuration constraints. Build #3 adds public candidate DWARF diagnostics, module metadata, and selected USB/ALSA export records. It does not access any original firmware, save binary artifacts, or claim original device ABI compatibility. USB/ALSA ABI validation remains pending. Upstream Linux source and toolchain retain their respective licenses; they are downloaded from their upstream distributions rather than vendored here.
