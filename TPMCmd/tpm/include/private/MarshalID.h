#ifndef TPM_INCLUDE_PRIVATE_MARSHAL_ID_H
#define TPM_INCLUDE_PRIVATE_MARSHAL_ID_H

#include "Tpm.h"

// This file defines some useful #defines and enums for marshalling.
// It uses the "X macro" pattern (https://en.wikipedia.org/wiki/X_macro) in
// order to maintain a single authoritative listing of marshal IDs.
// See the comment at the top of CommandDispatch.inl for a deeper discussion.
// The X macro for MARSHAL_ID is "DO_MARSHAL_ID".

// MARSHAL_ID is a compact unique identifier for a type that appears in a TPM
// command input or output (i.e., a type that appears in Part 3 of the spec).

// When adding new types that appear in the command interface, add them here.

// The "_Plus" suffixed values refer to the "conditional types" in Part 2 of the
// spec. These are indicated by a "+" in the type name (e.g., "TPM2B_PUBLIC+",
// which is used by TPM2_LoadExternal). In general, these refer to values where
// the "optional" value (e.g., TPM_RH_NULL or TPM_ALG_NULL) is permitted.

// This list is alphabetized, just for convenience and tidiness.
// Note that this explicitly breaks any guarantee that the values of MARSHAL_ID
// are not stable and may change from version to version. MARSHAL_ID should not
// be referenced outside of marshalling code.

// Collect command-gated types so MARSHAL_IDs only exist when at least one
// command using them is compiled in.
#if CC_ACT_SetTimeout
#  define MARSHAL_ID_ACT_VALUES DO_MARSHAL_ID(TPMI_RH_ACT)
#else
#  define MARSHAL_ID_ACT_VALUES
#endif  // CC_ACT_SetTimeout

#if CC_Commit
#  define MARSHAL_ID_ECC_COMMIT_VALUES DO_MARSHAL_ID(TPM2B_ECC_PARAMETER)
#else
#  define MARSHAL_ID_ECC_COMMIT_VALUES
#endif  // CC_Commit

#if CC_Commit || CC_ECC_Decrypt || CC_ECC_Encrypt || CC_ECDH_KeyGen || CC_ECDH_ZGen \
    || CC_EC_Ephemeral || CC_ZGen_2Phase
#  define MARSHAL_ID_ECC_POINT_VALUES DO_MARSHAL_ID(TPM2B_ECC_POINT)
#else
#  define MARSHAL_ID_ECC_POINT_VALUES
#endif  // ECC point commands

#if CC_ECC_Parameters || CC_EC_Ephemeral
#  define MARSHAL_ID_ECC_CURVE_VALUES DO_MARSHAL_ID(TPMI_ECC_CURVE)
#else
#  define MARSHAL_ID_ECC_CURVE_VALUES
#endif  // ECC curve commands

#if CC_ZGen_2Phase
#  define MARSHAL_ID_ECC_2PHASE_VALUES DO_MARSHAL_ID(TPMI_ECC_KEY_EXCHANGE)
#else
#  define MARSHAL_ID_ECC_2PHASE_VALUES
#endif  // CC_ZGen_2Phase

#if CC_ECC_Parameters
#  define MARSHAL_ID_ECC_PARMS_VALUES DO_MARSHAL_ID(TPMS_ALGORITHM_DETAIL_ECC)
#else
#  define MARSHAL_ID_ECC_PARMS_VALUES
#endif  // CC_ECC_Parameters

#if CC_ECC_Decrypt || CC_ECC_Encrypt
#  define MARSHAL_ID_ECC_KDF_VALUES DO_MARSHAL_ID(TPMT_KDF_SCHEME_Plus)
#else
#  define MARSHAL_ID_ECC_KDF_VALUES
#endif  // CC_ECC_Decrypt || CC_ECC_Encrypt

#if ALG_ECC
#  define MARSHAL_ID_ECC_VALUES    \
      MARSHAL_ID_ECC_COMMIT_VALUES \
      MARSHAL_ID_ECC_POINT_VALUES  \
      MARSHAL_ID_ECC_CURVE_VALUES  \
      MARSHAL_ID_ECC_2PHASE_VALUES \
      MARSHAL_ID_ECC_PARMS_VALUES  \
      MARSHAL_ID_ECC_KDF_VALUES
#else
#  define MARSHAL_ID_ECC_VALUES
#endif  // ALG_ECC

#if ALG_RSA && (CC_RSA_Decrypt || CC_RSA_Encrypt)
#  define MARSHAL_ID_RSA_VALUES           \
      DO_MARSHAL_ID(TPM2B_PUBLIC_KEY_RSA) \
      DO_MARSHAL_ID(TPMT_RSA_DECRYPT_Plus)
#else
#  define MARSHAL_ID_RSA_VALUES
#endif  // ALG_RSA && (CC_RSA_Decrypt || CC_RSA_Encrypt)

#if CC_FieldUpgradeData
#  define MARSHAL_ID_FIELD_UPGRADE_VALUES \
      DO_MARSHAL_ID(TPMT_HA)              \
      DO_MARSHAL_ID(TPMT_HA_Plus)
#else
#  define MARSHAL_ID_FIELD_UPGRADE_VALUES
#endif  // CC_FieldUpgradeData

#if CC_MAC || CC_MAC_Start
#  define MARSHAL_ID_MAC_VALUES DO_MARSHAL_ID(TPMI_ALG_MAC_SCHEME_Plus)
#else
#  define MARSHAL_ID_MAC_VALUES
#endif  // CC_MAC || CC_MAC_Start

#if CC_SetCapability
#  define MARSHAL_ID_SET_CAPABILITY_VALUES DO_MARSHAL_ID(TPM2B_SET_CAPABILITY_DATA)
#else
#  define MARSHAL_ID_SET_CAPABILITY_VALUES
#endif  // CC_SetCapability

#define MARSHAL_ID_VALUES                    \
    MARSHAL_ID_ACT_VALUES                    \
    MARSHAL_ID_ECC_VALUES                    \
    MARSHAL_ID_FIELD_UPGRADE_VALUES          \
    MARSHAL_ID_MAC_VALUES                    \
    MARSHAL_ID_RSA_VALUES                    \
    MARSHAL_ID_SET_CAPABILITY_VALUES         \
    DO_MARSHAL_ID(TPM_CAP)                   \
    DO_MARSHAL_ID(TPM_CC)                    \
    DO_MARSHAL_ID(TPM_CLOCK_ADJUST)          \
    DO_MARSHAL_ID(TPM_EO)                    \
    DO_MARSHAL_ID(TPM_SE)                    \
    DO_MARSHAL_ID(TPM_SU)                    \
    DO_MARSHAL_ID(TPM2B_ATTEST)              \
    DO_MARSHAL_ID(TPM2B_AUTH)                \
    DO_MARSHAL_ID(TPM2B_CREATION_DATA)       \
    DO_MARSHAL_ID(TPM2B_DATA)                \
    DO_MARSHAL_ID(TPM2B_DIGEST)              \
    DO_MARSHAL_ID(TPM2B_ENCRYPTED_SECRET)    \
    DO_MARSHAL_ID(TPM2B_EVENT)               \
    DO_MARSHAL_ID(TPM2B_ID_OBJECT)           \
    DO_MARSHAL_ID(TPM2B_IV)                  \
    DO_MARSHAL_ID(TPM2B_KEM_CIPHERTEXT)      \
    DO_MARSHAL_ID(TPM2B_MAX_BUFFER)          \
    DO_MARSHAL_ID(TPM2B_MAX_NV_BUFFER)       \
    DO_MARSHAL_ID(TPM2B_NAME)                \
    DO_MARSHAL_ID(TPM2B_NONCE)               \
    DO_MARSHAL_ID(TPM2B_NV_PUBLIC_2)         \
    DO_MARSHAL_ID(TPM2B_NV_PUBLIC)           \
    DO_MARSHAL_ID(TPM2B_PRIVATE)             \
    DO_MARSHAL_ID(TPM2B_PUBLIC)              \
    DO_MARSHAL_ID(TPM2B_PUBLIC_Plus)         \
    DO_MARSHAL_ID(TPM2B_SENSITIVE_CREATE)    \
    DO_MARSHAL_ID(TPM2B_SENSITIVE_DATA)      \
    DO_MARSHAL_ID(TPM2B_SENSITIVE)           \
    DO_MARSHAL_ID(TPM2B_SHARED_SECRET)       \
    DO_MARSHAL_ID(TPM2B_SIGNATURE_CTX)       \
    DO_MARSHAL_ID(TPM2B_SIGNATURE_HINT)      \
    DO_MARSHAL_ID(TPM2B_TEMPLATE)            \
    DO_MARSHAL_ID(TPM2B_TIMEOUT)             \
    DO_MARSHAL_ID(TPMA_LOCALITY)             \
    DO_MARSHAL_ID(TPMI_ALG_CIPHER_MODE_Plus) \
    DO_MARSHAL_ID(TPMI_ALG_HASH)             \
    DO_MARSHAL_ID(TPMI_ALG_HASH_Plus)        \
    DO_MARSHAL_ID(TPMI_DH_CONTEXT)           \
    DO_MARSHAL_ID(TPMI_DH_ENTITY)            \
    DO_MARSHAL_ID(TPMI_DH_ENTITY_Plus)       \
    DO_MARSHAL_ID(TPMI_DH_OBJECT)            \
    DO_MARSHAL_ID(TPMI_DH_OBJECT_Plus)       \
    DO_MARSHAL_ID(TPMI_DH_PARENT_Plus)       \
    DO_MARSHAL_ID(TPMI_DH_PCR)               \
    DO_MARSHAL_ID(TPMI_DH_PCR_Plus)          \
    DO_MARSHAL_ID(TPMI_DH_PERSISTENT)        \
    DO_MARSHAL_ID(TPMI_RH_BASE_HIERARCHY)    \
    DO_MARSHAL_ID(TPMI_RH_CLEAR)             \
    DO_MARSHAL_ID(TPMI_RH_ENABLES)           \
    DO_MARSHAL_ID(TPMI_RH_ENDORSEMENT)       \
    DO_MARSHAL_ID(TPMI_RH_HIERARCHY_AUTH)    \
    DO_MARSHAL_ID(TPMI_RH_HIERARCHY)         \
    DO_MARSHAL_ID(TPMI_RH_HIERARCHY_POLICY)  \
    DO_MARSHAL_ID(TPMI_RH_LOCKOUT)           \
    DO_MARSHAL_ID(TPMI_RH_NV_AUTH)           \
    DO_MARSHAL_ID(TPMI_RH_NV_DEFINED_INDEX)  \
    DO_MARSHAL_ID(TPMI_RH_NV_INDEX)          \
    DO_MARSHAL_ID(TPMI_RH_PLATFORM)          \
    DO_MARSHAL_ID(TPMI_RH_PROVISION)         \
    DO_MARSHAL_ID(TPMI_SH_AUTH_SESSION)      \
    DO_MARSHAL_ID(TPMI_SH_HMAC)              \
    DO_MARSHAL_ID(TPMI_SH_POLICY)            \
    DO_MARSHAL_ID(TPMI_YES_NO)               \
    DO_MARSHAL_ID(TPML_ALG)                  \
    DO_MARSHAL_ID(TPML_CC)                   \
    DO_MARSHAL_ID(TPML_DIGEST)               \
    DO_MARSHAL_ID(TPML_DIGEST_VALUES)        \
    DO_MARSHAL_ID(TPML_PCR_SELECTION)        \
    DO_MARSHAL_ID(TPMS_CAPABILITY_DATA)      \
    DO_MARSHAL_ID(TPMS_CONTEXT)              \
    DO_MARSHAL_ID(TPMS_TIME_INFO)            \
    DO_MARSHAL_ID(TPMT_PUBLIC_PARMS)         \
    DO_MARSHAL_ID(TPMT_SIG_SCHEME_Plus)      \
    DO_MARSHAL_ID(TPMT_SIGNATURE)            \
    DO_MARSHAL_ID(TPMT_SIGNATURE_Plus)       \
    DO_MARSHAL_ID(TPMT_SYM_DEF_OBJECT_Plus)  \
    DO_MARSHAL_ID(TPMT_SYM_DEF_Plus)         \
    DO_MARSHAL_ID(TPMT_TK_AUTH)              \
    DO_MARSHAL_ID(TPMT_TK_CREATION)          \
    DO_MARSHAL_ID(TPMT_TK_HASHCHECK)         \
    DO_MARSHAL_ID(TPMT_TK_VERIFIED)          \
    DO_MARSHAL_ID(UINT16)                    \
    DO_MARSHAL_ID(UINT32)                    \
    DO_MARSHAL_ID(UINT64)

// Expand the list of IDs to the enum as e.g., {
//     MARSHAL_ID_TPM_CAP,
//     MARSHAL_ID_TPM_CC,
//     ...
// };
#define DO_MARSHAL_ID(_id_) MARSHAL_ID_##_id_,
typedef PACKED_ENUM_BEGIN         _MARSHAL_ID{
    // This is a special value for indicating separators in dispatch tables.
    MARSHAL_ID_DISPATCH_TABLE_SEPARATOR,
    MARSHAL_ID_VALUES} MARSHAL_ID PACKED_ENUM_END;
#undef DO_MARSHAL_ID

// Generic MarshalUnmarshal handler for any type with a MARSHAL_ID.
TPM_RC MarshalUnmarshalByID(
    void* target, BYTE** buffer, INT32* size, BOOL marshal, MARSHAL_ID id);

#endif  // TPM_INCLUDE_PRIVATE_MARSHAL_ID_H
