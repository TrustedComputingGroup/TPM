
// this file defines the desired command list that should be built into the
// Tpm Core Lib.

#ifndef _TPM_PROFILE_COMMAND_LIST_H_
#define _TPM_PROFILE_COMMAND_LIST_H_

#if (YES != 1 || NO != 0)
#  error YES and NO must be correctly set before including TpmProfile_CommandList.h
#endif

// Note: Some macros in the code depend on CC_SomeCommand being either YES or
// NO. Setting the macro to some expression (e.g., "(YES && ALG_ECC)") will
// break these macros.

// do not format automatically - the comments confuse clang-format.
// clang-format off

// Defines for Implemented Commands

// Commands that are defined in the spec, but not implemented for various
// reasons:

// The TPM reference implementation does not implement firmware upgrade.
#define CC_FieldUpgradeData           NO
#define CC_FieldUpgradeStart          NO
#define CC_FirmwareRead               NO

// Normal commands:

#define CC_ActivateCredential         YES
#define CC_Certify                    YES
#define CC_CertifyCreation            YES
#define CC_ChangeEPS                  YES
#define CC_ChangePPS                  YES
#define CC_Clear                      YES
#define CC_ClearControl               YES
#define CC_ClockRateAdjust            YES
#define CC_ClockSet                   YES
#define CC_ContextLoad                YES
#define CC_ContextSave                YES
#define CC_Create                     YES
#define CC_CreateLoaded               YES
#define CC_CreatePrimary              YES
#define CC_DictionaryAttackLockReset  YES
#define CC_DictionaryAttackParameters YES
#define CC_Duplicate                  YES
#define CC_EncryptDecrypt             YES
#define CC_EncryptDecrypt2            YES
#define CC_EventSequenceComplete      YES
#define CC_EvictControl               YES
#define CC_FlushContext               YES
#define CC_GetCapability              YES
#define CC_GetCommandAuditDigest      YES
#define CC_GetRandom                  YES
#define CC_GetSessionAuditDigest      YES
#define CC_GetTestResult              YES
#define CC_GetTime                    YES
#define CC_Hash                       YES
#define CC_HashSequenceStart          YES
#define CC_HierarchyChangeAuth        YES
#define CC_HierarchyControl           YES
#define CC_Import                     YES
#define CC_IncrementalSelfTest        YES
#define CC_Load                       YES
#define CC_LoadExternal               YES
#define CC_MakeCredential             YES
#define CC_NV_Certify                 YES
#define CC_NV_ChangeAuth              YES
#define CC_NV_DefineSpace             YES
#define CC_NV_Extend                  YES
#define CC_NV_GlobalWriteLock         YES
#define CC_NV_Increment               YES
#define CC_NV_Read                    YES
#define CC_NV_ReadLock                YES
#define CC_NV_ReadPublic              YES
#define CC_NV_SetBits                 YES
#define CC_NV_UndefineSpace           YES
#define CC_NV_UndefineSpaceSpecial    YES
#define CC_NV_Write                   YES
#define CC_NV_WriteLock               YES
#define CC_ObjectChangeAuth           YES
#define CC_PCR_Allocate               YES
#define CC_PCR_Event                  YES
#define CC_PCR_Extend                 YES
#define CC_PCR_Read                   YES
#define CC_PCR_Reset                  YES
#define CC_PCR_SetAuthPolicy          YES
#define CC_PCR_SetAuthValue           YES
#define CC_PP_Commands                YES
#define CC_PolicyAuthValue            YES
#define CC_PolicyAuthorize            YES
#define CC_PolicyAuthorizeNV          YES
#define CC_PolicyCapability           YES
#define CC_PolicyCommandCode          YES
#define CC_PolicyCounterTimer         YES
#define CC_PolicyCpHash               YES
#define CC_PolicyDuplicationSelect    YES
#define CC_PolicyGetDigest            YES
#define CC_PolicyLocality             YES
#define CC_PolicyNV                   YES
#define CC_PolicyNameHash             YES
#define CC_PolicyNvWritten            YES
#define CC_PolicyOR                   YES
#define CC_PolicyPCR                  YES
#define CC_PolicyPassword             YES
#define CC_PolicyParameters           YES
#define CC_PolicyPhysicalPresence     YES
#define CC_PolicyRestart              YES
#define CC_PolicySecret               YES
#define CC_PolicySigned               YES
#define CC_PolicyTemplate             YES
#define CC_PolicyTicket               YES
#define CC_Quote                      YES
#define CC_ReadClock                  YES
#define CC_ReadPublic                 YES
#define CC_Rewrap                     YES
#define CC_SelfTest                   YES
#define CC_SequenceComplete           YES
#define CC_SequenceUpdate             YES
#define CC_SetAlgorithmSet            YES
#define CC_SetCommandCodeAuditStatus  YES
#define CC_SetPrimaryPolicy           YES
#define CC_Shutdown                   YES
#define CC_Sign                       YES
#define CC_StartAuthSession           YES
#define CC_Startup                    YES
#define CC_StirRandom                 YES
#define CC_TestParms                  YES
#define CC_Unseal                     YES
#define CC_VerifySignature            YES
#define CC_NV_DefineSpace2            YES
#define CC_NV_ReadPublic2             YES
// Disabled because there are no settable capabilities for this simulator.
#define CC_SetCapability              NO
#define CC_ReadOnlyControl            YES
#define CC_PolicyTransportSPDM        YES
#define CC_VerifySequenceStart        YES
#define CC_SignSequenceStart          YES
#define CC_VerifySequenceComplete     YES
#define CC_SignSequenceComplete       YES
#define CC_VerifyDigestSignature      YES
#define CC_SignDigest                 YES
#define CC_Encapsulate                YES
#define CC_Decapsulate                YES


// Commands that depend on ACT support:

#if ACT_SUPPORT
#define CC_ACT_SetTimeout             YES
#else
#define CC_ACT_SetTimeout             NO
#endif

// Commands that depend on ECC:

#if ALG_ECC
#define CC_ECC_Parameters             YES
#define CC_ECDH_KeyGen                YES
#define CC_ECDH_ZGen                  YES
#define CC_EC_Ephemeral               YES
#define CC_ZGen_2Phase                YES
#else
#define CC_ECC_Parameters             NO
#define CC_ECDH_KeyGen                NO
#define CC_ECDH_ZGen                  NO
#define CC_EC_Ephemeral               NO
#define CC_ZGen_2Phase                NO
#endif

// Commands that depend on both ECC and ECDAA.
#if ALG_ECC && ALG_ECDAA
#define CC_Commit                     YES
#else
#define CC_Commit                     NO
#endif

// Commands that depend on both ECC and SM2.
#if ALG_ECC && ALG_SM2
#define CC_ECC_Decrypt                YES
#define CC_ECC_Encrypt                YES
#else
#define CC_ECC_Decrypt                NO
#define CC_ECC_Encrypt                NO
#endif

// Commands that depend on RSA:

#if ALG_RSA
#define CC_RSA_Decrypt                YES
#define CC_RSA_Encrypt                YES
#else
#define CC_RSA_Decrypt                NO
#define CC_RSA_Encrypt                NO
#endif

// Only one of (CMAC, MAC) are allowed because they share a command code:
#if ALG_CMAC
#define CC_MAC                        YES
#define CC_MAC_Start                  YES
#define CC_HMAC                       NO
#define CC_HMAC_Start                 NO
#else
#define CC_MAC                        NO
#define CC_MAC_Start                  NO
#define CC_HMAC                       YES
#define CC_HMAC_Start                 YES
#endif

// clang-format on

#include <TpmConfiguration/VendorCommands/VendorCommandList.h>

#endif  // _TPM_PROFILE_COMMAND_LIST_H_
