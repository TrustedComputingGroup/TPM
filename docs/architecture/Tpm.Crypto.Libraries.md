# TPM Reference Code - TPM Crypto Library Introduction

* [TPM Reference Code - TPM Crypto Library Introduction](#tpm-reference-code---tpm-crypto-library-introduction)
  * [See Also](#see-also)
  * [Background](#background)
  * [Architecture Diagram](#architecture-diagram)
  * [Common Library](#common-library)
  * [Implementation-Specific Libraries](#implementation-specific-libraries)
    * [RSA](#RSA)
    * [ECC](#ECC)
    * [Math](#Math)
    * [Hash](#Hash)
    * [KDF](#KDF)
    * [Sym](#Sym)
    * [Random](#Random)
  * [Specifying the libraries](#specifying-the-libraries)

## See Also

* [Introduction](Introduction.md)
* [Library Architecture](Library.Architecture.md)
* [Tpm BigNum Library](Tpm.BigNum.Library.md)
* [Tpm Crypto Libraries](Tpm.Crypto.Libraries.md)
* [Tpm Math Library](Tpm.Math.Library.md)
* [Tpm Platform API](Tpm.Platform.Api.md)

## Background

As mentioned in [Library Architecture](Library.Architecture.md), any TPM
implementation using this Core library is expected to provide several additional
libraries or components. This document describes the Crypto support libraries at
a high level.

A typical TPM implementation might replace some of the crypto routines provided
in the TPM reference code (for example, to hook up hardware-specific crypto
acceleration drivers, or to use a preferred software library). While any
function in the reference implementation can be replaced using a patch, the
crypto library architecture is designed to enable the vast majority of use cases
for custom crypto without resorting to patches.

At run-time, a simulator can provide information about its crypto libraries via
the `GetCrypto{Sym,Hash,Math}Impl` RPCs on the platform port.

NOTE: The `GetCrypto*Impl` RPCs may not cover every crypto interface yet.

## Architecture Diagram

<!-- created in https://app.diagrams.net/ -->

![image](cryptolibs.drawio.png)

The crypto libraries and interfaces in the reference code are depicted in the
above diagram. There is a large common library, and a set of smaller
crypto-specific interfaces that can be easily replaced by an implementation.
The Math and BnMath libraries are not always required (depending on the choice
of other libraries).

## Common Library

Crypto common library APIs have the prefix `CryptoCommon_`.

[Tpm_CryptoLib_Common](/TPMCmd/tpm/cryptolibs/common/CMakeLists.txt) provides
utility crypto functions that are not assumed to be likely to be replaced by an
implementation. It is still separated out from the Core library in order to
distinguish business logic from crypto code in the core library, and to avoid
the other crypto code having to call back into the core library for common
crypto helpers.

Example functions include:

- `CryptoCommon_CreateObject` calls the implementation-specific libraries
  (e.g., `CryptoRsa_GenerateKey`, `CryptoEcc_GenerateKey`) to create various
  types of objects.
- `CryptoCommon_HmacStart2B` and similar helpers wrap calls to `CryptoHash_`
  APIs for various common types.
- `CryptoCommon_TicketComputeVerified` creates a ticket by calling the above
  helpers to create an HMAC over the correct data.

## Implementation-Specific Libraries

Each interface includes some common functions:

- `Crypto*_LibInit`, which is called on _TPM_Init (i.e., power-on).
  Example: `CryptoRand_LibInit` reads its initial entropy and performs
  self-testing.
- `Crypto*_LibStartup`, which is called on TPM2_Startup().
  Example: `CryptoRand_LibStartup` instantiates the DRBG.
- `Crypto*_LibSimulationEnd`, which is for simulation only and is intended for
  printing statistics or other debug information.
  Note: None of the reference libraries currently print anything here.

An implementation library can implement multiple interfaces. For example,
`Ossl` implements `HASH_LIB`, `SYM_LIB`, and `BN_MATH_LIB`.

### RSA

Controlled by: `RSA_LIB`. Default:
[RsaRef](/TPMCmd/tpm/cryptolibs/implementations/RsaRef/CMakeLists.txt).

RSA library APIs are defined in
[CryptoRsa_Interface.h](/TPMCmd/tpm/cryptolibs/interfaces/CryptoRsa_Interface.h)
and have the prefix `CryptoRsa_`.

RsaRef uses the [Math](#Math) library internally (see below).

Example functions include:

- `CryptoRsa_GenerateKey`
- `CryptoRsa_Decrypt`
- `CryptoRsa_Sign`

### ECC

Controlled by: `ECC_LIB`. Default:
[EccRef](/TPMCmd/tpm/cryptolibs/implementations/EccRef/CMakeLists.txt).

ECC library APIs are defined in
[CryptoEcc_Interface.h](/TPMCmd/tpm/cryptolibs/interfaces/CryptoEcc_Interface.h)
and have the prefix `CryptoEcc_`.

EccRef uses the [Math](#Math) library internally (see below).

Example functions include:

- `CryptoEcc_GenerateKey`
- `CryptoEcc_GetParameters`
- `CryptoEcc_Sign`
- `CryptoEcc_Commit`
- `CryptoEcc_PointMultiply`

### Math

Controlled by: `MATH_LIB`. The Math library is also described in
[Math Library](Tpm.Math.Library.md).

Default:
[TpmBigNum](/TPMCmd/tpm/cryptolibs/implementations/TpmBigNum/CMakeLists.txt),
which is also described in [TPM BigNum Library](Tpm.BigNum.Library.md).

Math library APIs are defined in
[CryptoMath_Interface.h](/TPMCmd/tpm/cryptolibs/interfaces/CryptoMath_Interface.h)
and have the prefix `CryptoMath_`.

The line:

```c
#include LIB_INCLUDE(MATH_LIB, MathTypes.h)
```

indicates that the math interface has associated types that must be provided by
the implementation at the path `$MATH_LIB/MathTypes.h`. 

Example functions include:

- `CryptoMath_GCD`, which performs greatest-common-divisor calculations on big
  integers (`Crypt_Int`s)
- `CryptoMath_ModExp`, which performs modular exponentiation on big integers

By design, there are no callers of the Math library from the Core library, or
anywhere else outside of RsaRef and EccRef. This means that if an implementation
replaced both RsaRef and EccRef with implementations that do not rely on
the Math library, a "placeholder" math library that just implements the
initialization routines could be used.

#### BnMath

Controlled by: `BN_MATH_LIB`. Default:
[Ossl](TPMCmd/tpm/cryptolibs/implementations/Ossl/CMakeLists.txt).

TpmBigNum (see [Math](#Math) above) uses the BnMath library under the hood to
actually perform mathematical operations. BnMath doesn't currently have a
clean interface header; it is implicit in the implementation of TpmBigNum.

### Hash

Controlled by: `HASH_LIB`. Default:
[Ossl](TPMCmd/tpm/cryptolibs/implementations/Ossl/CMakeLists.txt).

Hash library APIs are defined in
[CryptoHash_Interface.h](/TPMCmd/tpm/cryptolibs/interfaces/CryptoHash_Interface.h)
and have the prefix `CryptoHash_`.

The line:

```c
#include LIB_INCLUDE(HASH_LIB, HashTypes.h)
```

indicates that the hash interface has associated types that must be provided by
the implementation at the path `$HASH_LIB/HashTypes.h`. 

The hash interface includes hashing, XOF (eXtendable Output Function) and MAC
(Message Authentication Code) algorithms.

Example functions include:

- `CryptoHash_HashStart`
- `CryptoHash_ExportState`
- `CryptoHash_HmacStart`
- `CryptoHash_MacStart`

Note that the [Common Library](#common-library) includes many helpers that wrap
`CryptoHash_` functions for use with common types such as integers and `2B`
buffers.

### KDF

Controlled by: `KDF_LIB`. Default:
[KdfRef](TPMCmd/tpm/cryptolibs/implementations/KdfRef/CMakeLists.txt).

KDF library APIs are defined in
[CryptoKdf_Interface.h](/TPMCmd/tpm/cryptolibs/interfaces/CryptoKdf_Interface.h)
and have the prefix `CryptoKdf_`.

Example functions include:

- `CryptoKdf_MGF_KDF`
- `CryptoKdf_KDFa`
- `CryptoKdf_KDFe`

### Sym

Controlled by: `SYM_LIB`. Default:
[Ossl](TPMCmd/tpm/cryptolibs/implementations/Ossl/CMakeLists.txt).

Symmetric library APIs are defined in
[CryptoSym_Interface.h](/TPMCmd/tpm/cryptolibs/interfaces/CryptoSym_Interface.h)
and have the prefix `CryptoSym_`.

The line:

```c
#include LIB_INCLUDE(SYM_LIB, SymTypes.h)
```

indicates that the sym library has associated types that must be provided by the
implementation at the path `$SYM_LIB/SymTypes.h`. 

The symmetric interface includes symmetric block ciphers. 

Example functions include:

- `CryptoSym_Encrypt`
- `CryptoSym_Decrypt`

### Random

Controlled by: `RAND_LIB`. Default:
[RandRef](TPMCmd/tpm/cryptolibs/implementations/RandRef/CMakeLists.txt).

Random library APIs are defined in
[CryptoRand_Interface.h](/TPMCmd/tpm/cryptolibs/interfaces/CryptoRand_Interface.h)
and have the prefix `CryptoRand_`.

The line:

```c
#include LIB_INCLUDE(RAND_LIB, RandTypes.h)
```

indicates that the random interface has associated types that must be provided
by the implementation at the path `$RAND_LIB/RandTypes.h`. 

The random interface includes RNG (Random Number Generation) and DRBG
(Deterministic Random Bit Generation) functions.

Example functions include:

- `CryptoRand_Generate`
- `CryptoRand_DRBG_Instantiate`
- `CryptoRand_DRBG_AdditionalData`

## Specifying the libraries

The build system can be provided with additional paths to crypto libraries
using the `user_cryptoLib_Dir` flag from
[tpm_support.cmake](/TPMCmd/tpm/cmake/tpm_support.cmake). This allows selecting
default or custom implementations of the crypto interfaces using `HASH_LIB`,
`RSA_LIB`, etc easily using command-line options.
