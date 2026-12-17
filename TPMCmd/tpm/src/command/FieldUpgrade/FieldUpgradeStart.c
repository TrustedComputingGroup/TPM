#include "Tpm.h"
#include "FieldUpgradeStart_fp.h"
#if CC_FieldUpgradeStart  // Conditional expansion of this file

/*(See part 3 specification)
// FieldUpgradeStart
*/
TPM_RC
TPM2_FieldUpgradeStart(FieldUpgradeStart_In* in,    // IN: input parameter list
                       FieldUpgradeStart_Out* out)  // OUT: Empty
{
    // Not implemented
    
    // Neither parameter is referenced in command action
    NOT_REFERENCED(in);
    NOT_REFERENCED(out);

    return TPM_RC_SUCCESS;
}
#endif
