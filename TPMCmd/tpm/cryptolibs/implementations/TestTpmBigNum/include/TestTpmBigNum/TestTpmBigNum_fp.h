
#ifndef _CRYPTOLIBS_TESTTPMBIGNUM_TESTTPMBIGNUM_FP_H_
#define _CRYPTOLIBS_TESTTPMBIGNUM_TESTTPMBIGNUM_FP_H_

//*** BnFromHex()
// Convert a hex string into a bigNum. This is primarily used in debugging.
LIB_EXPORT bigNum BnFromHex(bigNum      bn,  // OUT:
                            const char* hex  // IN:
);

// helper for BigNum hex handling
// load hex string into buffer
// colons and white space in hex string
// are skipped
// buffer is always loaded in little endian order
// and is expected to be size aligned to crypt words
BOOL HexToBuf(BYTE*       buf,      // OUT:
              size_t      bufSize,  // IN
              const char* hex       // IN:
);

#endif  // _CRYPTOLIBS_TESTTPMBIGNUM_TESTTPMBIGNUM_FP_H_
