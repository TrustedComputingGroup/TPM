#ifndef _CRYPTOLIBS_COMMON_LABELEDKEM_H_
#define _CRYPTOLIBS_COMMON_LABELEDKEM_H_

#include "Tpm.h"

#if ALG_RSA

//*** LabeledKemRsa_Encapsulate()
// This function performs RSA Labeled KEM encapsulation.
//
// 185TODO: pub should be a TPM2B_PUBLIC_KEY_RSA*, plus UINT32 for the exponent,
// but the crypto interfaces need to be refactored first so that they do not
// require OBJECT*.
//
// Inputs:
//   pub: RSA public key to use
//   nameAlg: Name algorithm of the key
//   keyScheme: Scheme of the key
//   label: The label indicating the higher-level protocol this is part of.
//     185TODO: Update KDF functions so this can be, but doesn't have to be, null-terminated.
//   outSharedSecret: The resulting symmetric shared secret.
//   outCiphertext: The resulting ciphertext.
//
TPM_RC LabeledKemRsa_Encapsulate(OBJECT*                 pub,
                                 TPMI_ALG_HASH           nameAlg,
                                 TPMT_RSA_SCHEME*        keyScheme,
                                 const TPM2B*            label,
                                 TPM2B_DATA*             outSharedSecret,
                                 TPM2B_ENCRYPTED_SECRET* outCiphertext);

//*** LabeledKemRsa_Decapsulate()
// This function performs RSA Labeled KEM decapsulation.
//
// 185TODO: priv should be a TPM2B_PRIVATE_KEY_RSA* and TPM2B_PUBLIC_KEY_RSA*,
// plus UINT32 for the exponent, but the crypto interfaces need to be refactored
// first so that they do not require OBJECT*.
//
// Inputs:
//   priv: RSA private key to use
//   nameAlg: Name algorithm of the key
//   keyScheme: Scheme of the key
//   label: The label indicating the higher-level protocol this is part of.
//     185TODO: Update KDF functions so this can be, but doesn't have to be, null-terminated.
//   ciphertext: The ciphertext to decapsulate.
//   outSharedSecret: The resulting symmetric shared secret.
//
TPM_RC LabeledKemRsa_Decapsulate(OBJECT*                 priv,
                                 TPMI_ALG_HASH           nameAlg,
                                 TPMT_RSA_SCHEME*        keyScheme,
                                 const TPM2B*            label,
                                 TPM2B_ENCRYPTED_SECRET* ciphertext,
                                 TPM2B_DATA*             outSharedSecret);

//*** LabeledKemRsa_Internal_EncapsulateDerandomized()
// Declared for testability. Do not use this outside of tests.
TPM_RC LabeledKemRsa_Internal_EncapsulateDerandomized(
    OBJECT*                 pub,
    TPMT_RSA_DECRYPT*       overrideScheme,
    const TPM2B*            label,
    TPM2B_DATA*             sharedSecret,
    TPM2B_ENCRYPTED_SECRET* outCiphertext);

#endif  // ALG_RSA

#if ALG_ECC

//*** LabeledKemEcc_Encapsulate()
// This function performs ECC Labeled KEM encapsulation.
//
// 185TODO: pub should be a TPMS_ECC_POINT*, but the crypto interfaces need to
// be refactored first so that they do not require OBJECT*.
//
// Inputs:
//   pub: ECC public key to use
//   curveID: ECC curve associated with pub
//   nameAlg: Name algorithm of the key
//   label: The label indicating the higher-level protocol this is part of.
//     185TODO: Update KDF functions so this can be, but doesn't have to be, null-terminated.
//   outSharedSecret: The resulting symmetric shared secret.
//   outCiphertext: The resulting ciphertext.
//
TPM_RC LabeledKemEcc_Encapsulate(OBJECT*                 pub,
                                 TPMI_ECC_CURVE          curveID,
                                 TPMI_ALG_HASH           nameAlg,
                                 const TPM2B*            label,
                                 TPM2B_DATA*             outSharedSecret,
                                 TPM2B_ENCRYPTED_SECRET* outCiphertext);

//*** LabeledKemEcc_Decapsulate()
// This function performs ECC Labeled KEM decapsulation.
//
// 185TODO: priv should be a TPM2B_ECC_PARAMETER*, but the crypto interfaces
// need to be refactored first so that they do not require OBJECT*.
//
// Inputs:
//   priv: ECC private key to use
//   curveID: ECC curve associated with priv
//   nameAlg: Name algorithm of the key
//   label: The label indicating the higher-level protocol this is part of.
//     185TODO: Update KDF functions so this can be, but doesn't have to be, null-terminated.
//   ciphertext: The ciphertext to decapsulate.
//   outSharedSecret: The resulting symmetric shared secret.
//
TPM_RC LabeledKemEcc_Decapsulate(OBJECT*                 priv,
                                 TPMI_ECC_CURVE          curveID,
                                 TPMI_ALG_HASH           nameAlg,
                                 const TPM2B*            label,
                                 TPM2B_ENCRYPTED_SECRET* ciphertext,
                                 TPM2B_DATA*             outSharedSecret);

//*** LabeledKemEcc_Internal_EncapsulateDerandomized()
// Declared for testability. Do not use this outside of tests.
TPM_RC LabeledKemEcc_Internal_EncapsulateDerandomized(
    OBJECT*                 pub,
    TPMI_ECC_CURVE          curveID,
    TPMI_ALG_HASH           nameAlg,
    const TPM2B*            label,
    TPMS_ECC_POINT*         ephemeralPub,
    TPM2B_ECC_PARAMETER*    ephemeralPriv,
    TPM2B_DATA*             outSharedSecret,
    TPM2B_ENCRYPTED_SECRET* outCiphertext);

#endif  // ALG_ECC

#if ALG_MLKEM

//*** LabeledKemMlkem_Encapsulate()
// This function performs ECC Labeled KEM encapsulation.
//
// Inputs:
//   pub: ML-KEM public key to use
//   parms: parameter set associated with pub
//   nameAlg: Name algorithm of the key
//   label: The label indicating the higher-level protocol this is part of.
//     185TODO: Update KDF functions so this can be, but doesn't have to be, null-terminated.
//   outSharedSecret: The resulting symmetric shared secret.
//   outCiphertext: The resulting ciphertext.
//
TPM_RC LabeledKemMlkem_Encapsulate(TPM2B_PUBLIC_KEY_MLKEM* pub,
                                   TPMI_MLKEM_PARMS        parms,
                                   TPMI_ALG_HASH           nameAlg,
                                   const TPM2B*            label,
                                   TPM2B_DATA*             outSharedSecret,
                                   TPM2B_ENCRYPTED_SECRET* outCiphertext);

//*** LabeledKemMlkem_Decapsulate()
// This function performs ML-KEM Labeled KEM decapsulation.
//
// Inputs:
//   priv: ECC private key to use
//   parms: parameter set associated with priv
//   nameAlg: Name algorithm of the key
//   label: The label indicating the higher-level protocol this is part of.
//     185TODO: Update KDF functions so this can be, but doesn't have to be, null-terminated.
//   ciphertext: The ciphertext to decapsulate.
//   outSharedSecret: The resulting symmetric shared secret.
//
TPM_RC LabeledKemMlkem_Decapsulate(TPM2B_PRIVATE_KEY_MLKEM* priv,
                                   TPM2B_PUBLIC_KEY_MLKEM*  pub,
                                   TPMI_MLKEM_PARMS         parms,
                                   TPMI_ALG_HASH            nameAlg,
                                   const TPM2B*             label,
                                   TPM2B_ENCRYPTED_SECRET*  ciphertext,
                                   TPM2B_DATA*              outSharedSecret);

//*** LabeledKemMlkem_Internal_EncapsulateDerandomized()
// Declared for testability. Do not use this outside of tests.
TPM_RC LabeledKemMlkem_Internal_EncapsulateDerandomized(
    TPM2B_PUBLIC_KEY_MLKEM* pub,
    TPMI_MLKEM_PARMS        parms,
    TPMI_ALG_HASH           nameAlg,
    const TPM2B*            label,
    TPM2B*                  randomness,
    TPM2B_DATA*             outSharedSecret,
    TPM2B_ENCRYPTED_SECRET* outCiphertext);

#endif  // ALG_MLKEM
#endif  // _CRYPTOLIBS_COMMON_LABELEDKEM_H_
