#include "Tpm.h"
#include <CryptoEcc_Interface.h>
#include <SymCrypt/SymCryptEccInternal.h>

#if ALG_ECC

#  if ALG_ECSCHNORR == YES
#    error TPM_ALG_ECSCHNORR is not supported.
#  endif

#  if ALG_SM2 == YES
#    error TPM_ALG_SM2 is not supported.
#  endif

#  if SIMULATION
//*** CryptoEcc_LibSimulationEnd()
// Called when the simulator shuts down. There is no simulation-only state to
// tear down.
//
LIB_EXPORT void CryptoEcc_LibSimulationEnd(void)
{
}
#  endif  // SIMULATION

//*** CryptoEcc_LibInit()
// One-time process initialization for the ECC library. Initializes SymCrypt.
//  Return Type: BOOL
//      TRUE(1)         initialization succeeded
//
LIB_EXPORT BOOL CryptoEcc_LibInit(void)
{
    SymCryptInit();
    return TRUE;
}

//*** CryptoEcc_LibStartup()
// Per-TPM2_Startup initialization for the ECC library. There is no state to
// reset.
//  Return Type: BOOL
//      TRUE(1)         startup succeeded
//
LIB_EXPORT BOOL CryptoEcc_LibStartup(void)
{
    return TRUE;
}

#endif  // ALG_ECC
