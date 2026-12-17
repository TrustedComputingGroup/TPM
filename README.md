# Official TPM 2.0 Reference Implementation #

## Public Preview Release Notes

This is the Public Preview of the TPM reference code associated with v185 of the
[TPM specification](https://www.trustedcomputinggroup.org/resources/documents/tpm-library-specification).

It contains a number of important changes to previous versions of this code:

- Removal of autotools support in favor of CMake
- Support for Post-Quantum Cryptography (specifically, (Pure)ML-DSA and ML-KEM)
- Introduction of crypto interfaces to
  TPMCmd/tpm/cryptolibs/interfaces
  - This is designed to make it easier to replace the crypto backend for a TPM
    implementation (e.g., incorporate specialized hardware drivers).
- Introduction of new Symcrypt bindings for crypto
  (TPMCmd/tpm/cryptolibs/implementations/SymCrypt)
- Introduction of streamlined OpenSSL bindings for crypto
  (TPMCmd/tpm/cryptolibs/implementations/Ossl)
  - The previous OpenSSL RSA and ECC implementations are preserved as EccRef and
    RsaRef (TPMCmd/tpm/cryptolibs/implementations/EccRef,
    TPMCmd/tpm/cryptolibs/implementations/RsaRef), to help with migrations.
    They may become deprecated and/or be removed in a future version of this
    codebase. However, part of the purpose of the crypto interface indirection
    is to allow users of this codebase to maintain their own crypto backend
    (and users are free to maintain one based on EccRef or RsaRef).
- Removal of CertifyX509 and Attached Components, which were deprecated in v184
  of the spec.
- Updates to marshaling and command dispatch to reduce code size and unify
  competing solutions.
- Introduction of several unit tests in TPMCmd/tpm_tests. The test vectors for
  these tests may be of interest to TPM software stack maintainers (e.g., to
  validate implementations of ML-KEM EK protocols).

Publication of the final version of the v185 reference code is targeted for
February 28, 2027. We do not expect to make major structural changes to the code
seen here in this Public Preview, but we do expect to:

- Fix bugs
- Complete many changes marked `// TODO` (some more important ones are marked `// 185TODO`)
- Improve crypto interfaces further (assume we may improve some interface types over time as these were extracted from existing internal function declarations)
- Add even more unit tests and test vectors

The new `Ossl` ECC and RSA backends are not the default. An easy way to use
them is to use a CMake preset similar to the below:

```json
            "name": "DebugOssl",
            "displayName": "DebugOssl",
            "description": "Debug build with all (clean) OpenSSL",
            "binaryDir": "${sourceDir}/out/build/${presetName}",
            "cacheVariables": {
                "CMAKE_C_FLAGS": "-Wall -Oz -fno-asynchronous-unwind-tables",
                "CMAKE_EXE_LINKER_FLAGS": "",
                "CMAKE_BUILD_TYPE": "Debug",
                "CMAKE_TOOLCHAIN_FILE": "",
                "CMAKE_INSTALL_PREFIX": "${sourceDir}/out/install/${presetName}",
                "cryptoLib_RSA": "Ossl",
                "cryptoLib_ECC": "Ossl"
            }
```

- [Official TPM 2.0 Reference Implementation](#official-tpm-20-reference-implementation)
  - [Build Status](#build-status)
  - [Introduction](#introduction)
  - [Architecture Introduction](#architecture-introduction)
  - [Build Instructions](#build-instructions)

## Introduction
This is the official TCG reference implementation of the [TPM 2.0 Specification](https://trustedcomputinggroup.org/tpm-library-specification). The project contains complete source code of the reference implementation with various [Build Options](#build-instructions).

This repository includes a  [TPM 2.0 simulator](TPMCmd/Simulator) that emulates a TPM 2.0 device and can be accessed via a custom TCP based protocol.  This allows experimentation and testing of the reference code.  The simplest way to work with the simulator is to use a [TSS library](https://github.com/Microsoft/TSS.MSR) for the programming language of your choice - C#/.Net, C++, Java, Python, JavaScript/Node.js are currently supported. The C language TSS implementing the TCG's TSS API specification is available [here](https://github.com/tpm2-software/tpm2-tss).

## Architecture Introduction
An explanation of the architecture for the TPM Reference Code.

See [Architecture Intro](docs/architecture/Introduction.md)

## Build Instructions
The supported build environments are not guaranteed and subject to change.

See [Build Intro](docs/BuildSystems/BuildIntro.md)
