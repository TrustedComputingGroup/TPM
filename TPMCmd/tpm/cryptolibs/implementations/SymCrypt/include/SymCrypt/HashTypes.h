#ifndef _CRYPTOLIBS_SYMCRYPT_HASHTYPES_H_
#define _CRYPTOLIBS_SYMCRYPT_HASHTYPES_H_

#define HASH_LIB_SYMCRYPT

#include <SymCrypt/TpmToSymCrypt.h>

#if ALG_SM3_256
#  error "SymCrypt does not support SM3"
#endif

// TPM-internal aliases for SymCrypt per-algorithm state types. These
// need to be visible TPM-wide so ANY_HASH_STATE can size itself.
#define tpmHashStateSHA1_t   SYMCRYPT_SHA1_STATE
#define tpmHashStateSHA256_t SYMCRYPT_SHA256_STATE
#define tpmHashStateSHA384_t SYMCRYPT_SHA384_STATE
#define tpmHashStateSHA512_t SYMCRYPT_SHA512_STATE

// Method dispatch macros use the SYMCRYPT_CALL ABI.
#define HASH_START_METHOD_DEF \
    void(SYMCRYPT_CALL HASH_START_METHOD)(PANY_HASH_STATE state)
#define HASH_START(hashState) ((hashState)->def->method.start)(&((hashState)->state))

#define HASH_DATA_METHOD_DEF              \
    void(SYMCRYPT_CALL HASH_DATA_METHOD)( \
        PANY_HASH_STATE state, PCBYTE buffer, size_t size)
#define HASH_DATA(hashState, dInSize, dIn) \
    ((hashState)->def->method.data)(&(hashState)->state, dIn, dInSize)

// SymCrypt Result() order is (state, buffer)
#define HASH_END_METHOD_DEF \
    void(SYMCRYPT_CALL HASH_END_METHOD)(PANY_HASH_STATE state, BYTE * buffer)
#define HASH_END(hashState, buffer) \
    ((hashState)->def->method.end)(&(hashState)->state, buffer)

#define HASH_STATE_COPY_METHOD_DEF                                    \
    void(SYMCRYPT_CALL HASH_STATE_COPY_METHOD)(PCANY_HASH_STATE from, \
                                               PANY_HASH_STATE  to)
#define HASH_STATE_COPY(hashStateOut, hashStateIn) \
    ((hashStateIn)->def->method.copy)(&(hashStateIn)->state, &(hashStateOut)->state)

#define HASH_STATE_EXPORT_METHOD_DEF \
    void(SYMCRYPT_CALL HASH_STATE_EXPORT_METHOD)(PCANY_HASH_STATE state, BYTE * blob)

#define HASH_STATE_EXPORT(exportBuffer, hashStateFrom) \
    ((hashStateFrom)->def->method.copyOut)(            \
        &(hashStateFrom)->state, ((EXPORT_HASH_STATE*)(exportBuffer))->u.hash.blob)

// Return SYMCRYPT_ERROR on malformed blob so CryptoHash_ImportState can
// fail closed. Discarding it would leave undefined hash state.
#define HASH_STATE_IMPORT_METHOD_DEF                                              \
    SYMCRYPT_ERROR(SYMCRYPT_CALL HASH_STATE_IMPORT_METHOD)(PANY_HASH_STATE state, \
                                                           const BYTE*     blob)
#define HASH_STATE_IMPORT(hashStateTo, exportBuffer) \
    ((hashStateTo)->def->method.copyIn)(             \
        &(hashStateTo)->state,                       \
        ((const EXPORT_HASH_STATE*)(exportBuffer))->u.hash.blob)

// SymCrypt exposes no CMAC state-export API, so SMAC serialization is a
// direct POD copy of tpmCmacState_t. smacMethods / def are rebuilt on
// import from running-process addresses. CryptCmacData/End must be
// visible at the macro call site.
#define SMAC_STATE_EXPORT(exportBuffer, hashStateFrom)   \
    (((EXPORT_HASH_STATE*)(exportBuffer))->u.smac.cmac = \
         (hashStateFrom)->state.smac.state.cmac)

#define SMAC_STATE_IMPORT(hashStateTo, exportBuffer)                 \
    do                                                               \
    {                                                                \
        (hashStateTo)->def                         = NULL;           \
        (hashStateTo)->state.smac.smacMethods.data = CryptCmacData;  \
        (hashStateTo)->state.smac.smacMethods.end  = CryptCmacEnd;   \
        (hashStateTo)->state.smac.state.cmac =                       \
            ((const EXPORT_HASH_STATE*)(exportBuffer))->u.smac.cmac; \
    } while(0)

#define tpmHashStart_SHA1       SymCryptSha1Init
#define tpmHashData_SHA1        SymCryptSha1Append
#define tpmHashEnd_SHA1         SymCryptSha1Result
#define tpmHashStateCopy_SHA1   SymCryptSha1StateCopy
#define tpmHashStateExport_SHA1 SymCryptSha1StateExport
#define tpmHashStateImport_SHA1 SymCryptSha1StateImport

#define tpmHashStart_SHA256       SymCryptSha256Init
#define tpmHashData_SHA256        SymCryptSha256Append
#define tpmHashEnd_SHA256         SymCryptSha256Result
#define tpmHashStateCopy_SHA256   SymCryptSha256StateCopy
#define tpmHashStateExport_SHA256 SymCryptSha256StateExport
#define tpmHashStateImport_SHA256 SymCryptSha256StateImport

#define tpmHashStart_SHA384       SymCryptSha384Init
#define tpmHashData_SHA384        SymCryptSha384Append
#define tpmHashEnd_SHA384         SymCryptSha384Result
#define tpmHashStateCopy_SHA384   SymCryptSha384StateCopy
#define tpmHashStateExport_SHA384 SymCryptSha384StateExport
#define tpmHashStateImport_SHA384 SymCryptSha384StateImport

#define tpmHashStart_SHA512       SymCryptSha512Init
#define tpmHashData_SHA512        SymCryptSha512Append
#define tpmHashEnd_SHA512         SymCryptSha512Result
#define tpmHashStateCopy_SHA512   SymCryptSha512StateCopy
#define tpmHashStateExport_SHA512 SymCryptSha512StateExport
#define tpmHashStateImport_SHA512 SymCryptSha512StateImport

#define HashLibSimulationEnd()

union SMAC_STATES;

typedef void (*SMAC_DATA_METHOD)(
    union SMAC_STATES* state, UINT32 size, const BYTE* buffer);

typedef UINT16 (*SMAC_END_METHOD)(
    union SMAC_STATES* state, UINT32 size, BYTE* buffer);

typedef struct sequenceMethods
{
    SMAC_DATA_METHOD data;
    SMAC_END_METHOD  end;
} SMAC_METHODS;

#define SMAC_IMPLEMENTED (CC_MAC || CC_MAC_Start)

typedef struct tpmCmacState
{
    TPM_ALG_ID    symAlg;
    UINT16        keySizeBits;
    INT16         bcount;  // bytes accumulated in iv
    TPM2B_IV      iv;
    TPM2B_SYM_KEY symKey;
} tpmCmacState_t;

typedef union SMAC_STATES
{
#if ALG_CMAC
    tpmCmacState_t cmac;
#endif
    UINT64 pad;
} SMAC_STATES;

typedef struct SMAC_STATE
{
    SMAC_METHODS smacMethods;
    SMAC_STATES  state;
} SMAC_STATE;

#if ALG_SHA1
#  define IF_IMPLEMENTED_SHA1(op) op(SHA1, Sha1)
#else
#  define IF_IMPLEMENTED_SHA1(op)
#endif
#if ALG_SHA256
#  define IF_IMPLEMENTED_SHA256(op) op(SHA256, Sha256)
#else
#  define IF_IMPLEMENTED_SHA256(op)
#endif
#if ALG_SHA384
#  define IF_IMPLEMENTED_SHA384(op) op(SHA384, Sha384)
#else
#  define IF_IMPLEMENTED_SHA384(op)
#endif
#if ALG_SHA512
#  define IF_IMPLEMENTED_SHA512(op) op(SHA512, Sha512)
#else
#  define IF_IMPLEMENTED_SHA512(op)
#endif
#if ALG_SM3_256
#  define IF_IMPLEMENTED_SM3_256(op) op(SM3_256, Sm3_256)
#else
#  define IF_IMPLEMENTED_SM3_256(op)
#endif
#if ALG_SHA3_256
#  define IF_IMPLEMENTED_SHA3_256(op) op(SHA3_256, Sha3_256)
#else
#  define IF_IMPLEMENTED_SHA3_256(op)
#endif
#if ALG_SHA3_384
#  define IF_IMPLEMENTED_SHA3_384(op) op(SHA3_384, Sha3_384)
#else
#  define IF_IMPLEMENTED_SHA3_384(op)
#endif
#if ALG_SHA3_512
#  define IF_IMPLEMENTED_SHA3_512(op) op(SHA3_512, Sha3_512)
#else
#  define IF_IMPLEMENTED_SHA3_512(op)
#endif

#define FOR_EACH_HASH(op)       \
    IF_IMPLEMENTED_SHA1(op)     \
    IF_IMPLEMENTED_SHA256(op)   \
    IF_IMPLEMENTED_SHA384(op)   \
    IF_IMPLEMENTED_SHA512(op)   \
    IF_IMPLEMENTED_SM3_256(op)  \
    IF_IMPLEMENTED_SHA3_256(op) \
    IF_IMPLEMENTED_SHA3_384(op) \
    IF_IMPLEMENTED_SHA3_512(op)

// SymCrypt export blobs are LARGER than the raw state (e.g. SHA-384:
// ~216 B state vs 236 B blob) — can't reuse the "exported <= internal"
// assumption. Sized as max-of per-algorithm blob sizes via a union.
#define HASH_EXPORT_BLOB_MEMBER(HASH, Hash) \
    BYTE Hash##_blob[SYMCRYPT_##HASH##_STATE_EXPORT_SIZE];
typedef union
{
    FOR_EACH_HASH(HASH_EXPORT_BLOB_MEMBER)
    char _at_least_one_member;
} HASH_EXPORT_BLOB_SIZER;
#define HASH_EXPORT_BLOB_SIZE sizeof(HASH_EXPORT_BLOB_SIZER)

#define HASH_TYPE(HASH, Hash) tpmHashState##HASH##_t Hash;
typedef union
{
    FOR_EACH_HASH(HASH_TYPE)
#if SMAC_IMPLEMENTED
    SMAC_STATE smac;
#endif
} ANY_HASH_STATE;

typedef ANY_HASH_STATE*       PANY_HASH_STATE;
typedef const ANY_HASH_STATE* PCANY_HASH_STATE;
typedef ANY_HASH_STATE        ALIGNED_HASH_STATE;

// Placeholder method types for TUs that don't compile CryptHash.c /
// CryptSmac.c (where the real signatures are defined above).
#ifndef HASH_START_METHOD_DEF
#  define HASH_START_METHOD_DEF void(HASH_START_METHOD)(void)
#endif
#ifndef HASH_DATA_METHOD_DEF
#  define HASH_DATA_METHOD_DEF void(HASH_DATA_METHOD)(void)
#endif
#ifndef HASH_END_METHOD_DEF
#  define HASH_END_METHOD_DEF void(HASH_END_METHOD)(void)
#endif
#ifndef HASH_STATE_COPY_METHOD_DEF
#  define HASH_STATE_COPY_METHOD_DEF void(HASH_STATE_COPY_METHOD)(void)
#endif
#ifndef HASH_STATE_EXPORT_METHOD_DEF
#  define HASH_STATE_EXPORT_METHOD_DEF void(HASH_STATE_EXPORT_METHOD)(void)
#endif
#ifndef HASH_STATE_IMPORT_METHOD_DEF
#  define HASH_STATE_IMPORT_METHOD_DEF void(HASH_STATE_IMPORT_METHOD)(void)
#endif

typedef HASH_START_METHOD_DEF;
typedef HASH_DATA_METHOD_DEF;
typedef HASH_END_METHOD_DEF;
typedef HASH_STATE_COPY_METHOD_DEF;
typedef HASH_STATE_EXPORT_METHOD_DEF;
typedef HASH_STATE_IMPORT_METHOD_DEF;

typedef struct _HASH_METHODS
{
    HASH_START_METHOD*        start;
    HASH_DATA_METHOD*         data;
    HASH_END_METHOD*          end;
    HASH_STATE_COPY_METHOD*   copy;
    HASH_STATE_EXPORT_METHOD* copyOut;
    HASH_STATE_IMPORT_METHOD* copyIn;
} HASH_METHODS, *PHASH_METHODS;

#define HASH_TPM2B(HASH, Hash) TPM2B_TYPE(HASH##_DIGEST, HASH##_DIGEST_SIZE);

FOR_EACH_HASH(HASH_TPM2B)

typedef const struct HASH_DEF_STRUCT
{
    HASH_METHODS method;
    uint16_t     blockSize;
    uint16_t     digestSize;
    uint16_t     contextSize;
    uint16_t     hashAlg;
} HASH_DEF, *PHASH_DEF;

#define HASH_DEF_TEMPLATE(HASH, Hash)                               \
    HASH_DEF Hash##_Def =                                           \
        {{                                                          \
             (HASH_START_METHOD*)&tpmHashStart_##HASH,              \
             (HASH_DATA_METHOD*)&tpmHashData_##HASH,                \
             (HASH_END_METHOD*)&tpmHashEnd_##HASH,                  \
             (HASH_STATE_COPY_METHOD*)&tpmHashStateCopy_##HASH,     \
             (HASH_STATE_EXPORT_METHOD*)&tpmHashStateExport_##HASH, \
             (HASH_STATE_IMPORT_METHOD*)&tpmHashStateImport_##HASH, \
         },                                                         \
         HASH##_BLOCK_SIZE,                                         \
         HASH##_DIGEST_SIZE,                                        \
         sizeof(tpmHashState##HASH##_t),                            \
         TPM_ALG_##HASH};

// Explicit-width tag so HASH_STATE.type size is stable across builds.
typedef BYTE HASH_STATE_TYPE;
#define HASH_STATE_EMPTY ((HASH_STATE_TYPE)0)
#define HASH_STATE_HASH  ((HASH_STATE_TYPE)1)
#define HASH_STATE_HMAC  ((HASH_STATE_TYPE)2)
#if SMAC_IMPLEMENTED
#  define HASH_STATE_SMAC ((HASH_STATE_TYPE)3)
#endif

// Running context carrying hash, HMAC, or SMAC state. SMAC dispatch
// lives on state.smac.smacMethods, so SMAC reuses this struct without a
// separate HASH_DEF.
typedef struct _HASH_STATE
{
    HASH_STATE_TYPE type;
    TPM_ALG_ID      hashAlg;
    PHASH_DEF       def;
    ANY_HASH_STATE  state;
} HASH_STATE, *PHASH_STATE;
typedef const HASH_STATE* PCHASH_STATE;

typedef struct hmacState
{
    HASH_STATE       hashState;
    TPM2B_HASH_BLOCK hmacKey;
} HMAC_STATE, *PHMAC_STATE;
typedef const HMAC_STATE* PCHMAC_STATE;

// Per-branch typed export payloads. `type` / `hashAlg` live once on the
// envelope below. Distinct names prevent hash and symmetric-MAC
// state from aliasing through a shared field.

typedef struct
{
    BYTE blob[HASH_EXPORT_BLOB_SIZE];
} HASH_EXPORT_BLOB;

#if SMAC_IMPLEMENTED
// _STATE not _BLOB: hash/HMAC are serialized byte streams, but SymCrypt
// has no CMAC export primitive, so the POD tpmCmacState_t is preserved
// directly.
typedef struct
{
    tpmCmacState_t cmac;
} SMAC_EXPORT_STATE;
#endif

// Platform-facing envelope for CryptoHash_ExportState / ImportState.
// Type name preserved so callers in src/crypt/ and src/command/Context/
// stay unchanged. Dispatch is by the `type` tag.
typedef struct
{
    HASH_STATE_TYPE type;
    TPM_ALG_ID      hashAlg;
    union
    {
        HASH_EXPORT_BLOB hash;
#if SMAC_IMPLEMENTED
        SMAC_EXPORT_STATE smac;
#endif
    } u;
} EXPORT_HASH_STATE, *PEXPORT_HASH_STATE;

typedef const EXPORT_HASH_STATE* PCEXPORT_HASH_STATE;

// Platform-facing envelope for CryptoHash_ExportHmacState / ImportHmacState.
typedef struct
{
    EXPORT_HASH_STATE hashState;
    TPM2B_HASH_BLOCK  hmacKey;
} EXPORT_HMAC_STATE, *PEXPORT_HMAC_STATE;

typedef const EXPORT_HMAC_STATE* PCEXPORT_HMAC_STATE;

#if ALG_SHA1
MUST_BE(SYMCRYPT_SHA1_STATE_EXPORT_SIZE <= HASH_EXPORT_BLOB_SIZE);
#endif
#if ALG_SHA256
MUST_BE(SYMCRYPT_SHA256_STATE_EXPORT_SIZE <= HASH_EXPORT_BLOB_SIZE);
#endif
#if ALG_SHA384
MUST_BE(SYMCRYPT_SHA384_STATE_EXPORT_SIZE <= HASH_EXPORT_BLOB_SIZE);
#endif
#if ALG_SHA512
MUST_BE(SYMCRYPT_SHA512_STATE_EXPORT_SIZE <= HASH_EXPORT_BLOB_SIZE);
#endif

#endif  // _CRYPTOLIBS_SYMCRYPT_HASHTYPES_H_
