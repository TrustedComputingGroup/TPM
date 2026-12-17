
// clang-format off
// clang-format off to preserve define alignment breaking sections.

// this file defines the common optional selections for the TPM library build
// Requires basic YES/NO defines are already set (by TpmBuildSwitches.h)
// Less frequently changed items are in other TpmProfile Headers.

#ifndef _TPM_PROFILE_COMMON_H_
#define _TPM_PROFILE_COMMON_H_
// YES & NO defined by TpmBuildSwitches.h
#if (YES != 1 || NO != 0)
#  error YES or NO incorrectly set
#endif

// Defines according to the processor being built for.
// Are building for a BIG_ENDIAN processor?
#define  BIG_ENDIAN_TPM             NO
#define  LITTLE_ENDIAN_TPM          !BIG_ENDIAN_TPM
// Does processor support Auto align?
#define  AUTO_ALIGN                 NO

//***********************************************
// Defines for Symmetric Algorithms
//***********************************************

#define ALG_AES                     YES

#define     AES_128                     (YES * ALG_AES)
#define     AES_192                     (NO  * ALG_AES)
#define     AES_256                     (YES * ALG_AES)

#define ALG_SM4                     NO

#define     SM4_128                     (NO  * ALG_SM4)

#define ALG_CAMELLIA                YES

#define     CAMELLIA_128                (YES * ALG_CAMELLIA)
#define     CAMELLIA_192                (NO  * ALG_CAMELLIA)
#define     CAMELLIA_256                (YES * ALG_CAMELLIA)

// must be yes if any above are yes.
#define ALG_SYMCIPHER               (ALG_AES || ALG_SM4 || ALG_CAMELLIA)
#define ALG_CMAC                    (YES * ALG_SYMCIPHER)

// block cipher modes
#define ALG_CTR                     YES
#define ALG_OFB                     YES
#define ALG_CBC                     YES
#define ALG_CFB                     YES
#define ALG_ECB                     YES

//***********************************************
// Defines for RSA Asymmetric Algorithms
//***********************************************
#define ALG_RSA                     YES
#define     RSA_1024                        (NO * ALG_RSA)
#define     RSA_2048                        (YES * ALG_RSA)
#define     RSA_3072                        (YES * ALG_RSA)
#define     RSA_4096                        (YES * ALG_RSA)
#define     RSA_16384                       (NO  * ALG_RSA)

#define     ALG_RSASSA                      (YES * ALG_RSA)
#define     ALG_RSAES                       (YES * ALG_RSA)
#define     ALG_RSAPSS                      (YES * ALG_RSA)
#define     ALG_OAEP                        (YES * ALG_RSA)

// RSA Implementation Styles
#define RSA_DEFAULT_PUBLIC_EXPONENT     0x00010001

//***********************************************
// Defines for ECC Asymmetric Algorithms
//***********************************************
#define ALG_ECC                     YES
#define     ALG_ECDH                        (YES * ALG_ECC)
#define     ALG_ECDSA                       (YES * ALG_ECC)
#define     ALG_ECDAA                       (YES * ALG_ECC)
#define     ALG_SM2                         (YES * ALG_ECC)
#define     ALG_ECSCHNORR                   (YES * ALG_ECC)
#define     ALG_ECMQV                       (YES * ALG_ECC)
#define     ALG_KDF1_SP800_56A              (YES * ALG_ECC)
#define     ALG_EDDSA                       (NO  * ALG_ECC)
#define     ALG_EDDSA_PH                    (NO  * ALG_ECC)

// "For legacy use only", per
// https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-186.pdf
#define     ECC_NIST_P192                   (NO * ALG_ECC)
#define     ECC_NIST_P224                   (YES * ALG_ECC)
#define     ECC_NIST_P256                   (YES * ALG_ECC)
#define     ECC_NIST_P384                   (YES * ALG_ECC)
#define     ECC_NIST_P521                   (YES * ALG_ECC)
#define     ECC_BN_P256                     (YES * ALG_ECC)
#define     ECC_BN_P638                     (YES * ALG_ECC)
#define     ECC_SM2_P256                    (YES * ALG_ECC)

#define     ECC_BP_P256_R1                  (NO * ALG_ECC)
#define     ECC_BP_P384_R1                  (NO * ALG_ECC)
#define     ECC_BP_P512_R1                  (NO * ALG_ECC)
#define     ECC_CURVE_25519                 (NO * ALG_ECC)
#define     ECC_CURVE_448                   (NO * ALG_ECC)

//***********************************************
// Defines for ML-KEM
//***********************************************

#define ALG_MLKEM                           YES
#define     MLKEM_512                       (YES * ALG_MLKEM)
#define     MLKEM_768                       (YES * ALG_MLKEM)
#define     MLKEM_1024                      (YES * ALG_MLKEM)

//***********************************************
// Defines for ML-DSA
//***********************************************

#define ALG_MLDSA                           YES
#define     MLDSA_44                        (YES * ALG_MLDSA)
#define     MLDSA_65                        (YES * ALG_MLDSA)
#define     MLDSA_87                        (YES * ALG_MLDSA)
#define     MLDSA_EXT_MU                    (YES * ALG_MLDSA)

//***********************************************
// Defines for Hash/XOF Algorithms
//***********************************************
#define ALG_MGF1                            YES
#define ALG_SHA1                            YES
#define ALG_SHA256                          YES
#define ALG_SHA256_192                      NO
#define ALG_SHA384                          YES
#define ALG_SHA512                          YES

#define ALG_SHA3_256                        NO
#define ALG_SHA3_384                        NO
#define ALG_SHA3_512                        NO

#define ALG_SM3_256                         NO

#define ALG_SHAKE256_192                    NO
#define ALG_SHAKE256_256                    NO
#define ALG_SHAKE256_512                    NO

//***********************************************
// Defines for Stateful Signature Algorithms
//***********************************************
#define ALG_LMS                             NO
#define ALG_XMSS                            NO

//***********************************************
// Defines for Keyed Hashes
//***********************************************
#define ALG_KEYEDHASH                       YES
#define ALG_HMAC                            YES

//***********************************************
// Defines for KDFs
//***********************************************
#define ALG_KDF2                            YES
#define ALG_KDF1_SP800_108                  YES

//***********************************************
// Defines for Obscuration/MISC/compatibility
//***********************************************
#define ALG_XOR                             YES

//***********************************************
// Defines controlling ACT
//***********************************************
#define ACT_SUPPORT                         YES
#define RH_ACT_0                                (YES * ACT_SUPPORT)
#define RH_ACT_1                                ( NO * ACT_SUPPORT)
#define RH_ACT_2                                ( NO * ACT_SUPPORT)
#define RH_ACT_3                                ( NO * ACT_SUPPORT)
#define RH_ACT_4                                ( NO * ACT_SUPPORT)
#define RH_ACT_5                                ( NO * ACT_SUPPORT)
#define RH_ACT_6                                ( NO * ACT_SUPPORT)
#define RH_ACT_7                                ( NO * ACT_SUPPORT)
#define RH_ACT_8                                ( NO * ACT_SUPPORT)
#define RH_ACT_9                                ( NO * ACT_SUPPORT)
#define RH_ACT_A                                ( NO * ACT_SUPPORT)
#define RH_ACT_B                                ( NO * ACT_SUPPORT)
#define RH_ACT_C                                ( NO * ACT_SUPPORT)
#define RH_ACT_D                                ( NO * ACT_SUPPORT)
#define RH_ACT_E                                ( NO * ACT_SUPPORT)
#define RH_ACT_F                                ( NO * ACT_SUPPORT)

// number of vendor properties, must currently be 1.
#define MAX_VENDOR_PROPERTY                 (1)
// max size of a TPM2B_VENDOR_PROPERTY
#define MAX_VENDOR_PROPERTY_2B_SIZE (512)

//***********************************************
// Enable VENDOR_PERMANENT_AUTH_HANDLE?
//***********************************************
#define VENDOR_PERMANENT_AUTH_ENABLED       NO
// if YES, this must be valid per Part2 (TPM_RH_AUTH_00 - TPM_RH_AUTH_FF)
// if NO, this must be #undef
#undef  VENDOR_PERMANENT_AUTH_HANDLE

//***********************************************
// Defines controlling optional implementation
//***********************************************
#define FIELD_UPGRADE_IMPLEMENTED           NO

//***********************************************
// Buffer Sizes based on implementation
//***********************************************
// NOTE:
// When using PC CRB, the page size for both commands and
// control registers is 4k.  The command buffer starts at
// offset 0x80, so the net size available is:
// PQC will overrun these sizes, so systems targeting PC CRB
// need to use the new chunked CRB interface in PC Client PTP 1.07+
#define  MAX_COMMAND_SIZE               (8192)
#define  MAX_RESPONSE_SIZE              (8192)
//***********************************************
// Vendor Info
//***********************************************
// max buffer for vendor commands
// Max data buffer leaving space for TPM2B size prefix
#define VENDOR_COMMAND_COUNT          0
#define MAX_VENDOR_BUFFER_SIZE         (MAX_RESPONSE_SIZE-2)
#define PRIVATE_VENDOR_SPECIFIC_BYTES RSA_PRIVATE_SIZE

//***********************************************
// Defines controlling Firmware- and SVN-limited objects
//***********************************************
#define FW_LIMITED_SUPPORT                    YES
#define SVN_LIMITED_SUPPORT                   YES

//***********************************************
// Defines controlling External NV
//***********************************************
// This is a software reference implementation of the TPM: there is no
// "external NV" as such. This #define configures the TPM to implement
// "external NV" that is stored in the same place as "internal NV."
// NOTE: enabling this doesn't necessarily mean that the expanded
// (external-NV-specific) attributes are supported.
#define EXTERNAL_NV                           YES

//***********************************************
// Defines controlling secure channel functionality
//***********************************************
#define SEC_CHANNEL_SUPPORT                   YES

#endif // _TPM_PROFILE_COMMON_H_
