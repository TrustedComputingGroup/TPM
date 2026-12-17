#ifndef _CRYPTOLIBS_OSSL_DETERMINISTICRSA_H_
#define _CRYPTOLIBS_OSSL_DETERMINISTICRSA_H_

#include "Tpm.h"

//*** DeterministicRsa_GenerateKeypair()
// Generates an RSA keypair from a provided seed according to https://c2sp.org/det-keygen#rsa
//  Return Type: TPM_RC
//      TPM_RC_CANCELED     operation was canceled
//      TPM_RC_RANGE        public exponent is not supported
//
// entropy should (and must, if FIPS 186-5 and SP 800-90A Rev. 1 compliance is required) be at least:
//   168 bits (21 bytes) for 2048-bit+ RSA keys
//   192 bits (24 bytes) for 3072-bit+ RSA keys
//   288 bits (36 bytes) for 7680-bit+ RSA keys
//   384 bits (48 bytes) for 15360-bit+ RSA keys
//   This corresponds to 3/2 of the claimed security strength of the key.
// keyBits must be:
//   a multiple of 16
//   at least 2048
//   at most 65520
//   not too big for publicKey or privateKey's buffers
//
//   See discussion in https://c2sp.org/det-keygen#nist-fips-186-5-compliance-1.
//
TPM_RC DeterministicRsa_GenerateKeypair(
    TPM2B* entropy,  // IN: random secret used to generate the expanded keypair
    TPMI_RSA_KEY_BITS     keyBits,  // IN: the size (in bits) of the requested keypair
    TPM2B_PUBLIC_KEY_RSA* publicKey,   // OUT: the generated public key
    TPM2B_PRIVATE_KEY_RSA* privateKey  // OUT: the generated private key
);

#endif  // _CRYPTOLIBS_OSSL_DETERMINISTICRSA_H_
