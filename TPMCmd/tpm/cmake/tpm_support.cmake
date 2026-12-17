include(${CMAKE_CURRENT_LIST_DIR}/package_utilities.cmake)
include(${CMAKE_CURRENT_LIST_DIR}/misc_utilities.cmake)
disallow_in_source_builds()

set(default_cryptoLib_Dir "${CMAKE_CURRENT_LIST_DIR}/../cryptolibs/implementations")

function(generate_tpm_crypto_options)
    # Create cmake-gui variables that can be used to set the various crypto options.
    # the exact values here are expected to be provided by the calling script, except
    # TpmBigNum, which is currently the only supported Math option.
    # the other values are not set here, but are customized in the calling script.
    # must use PARENT_SCOPE since this is a function

    # https://cmake.org/pipermail/cmake/2016-October/064342.html
    #
    # option() is a handy shortcut for boolean options, but it's little more than
    # syntactic sugar for a cache variable of type BOOL. To create a tristate
    # variable, you can do this:
    #
    #   set(ENABLE_SOMETHING AUTO CACHE STRING "Enable SOMETHING support")  # create the variable
    #   set_property(CACHE ENABLE_SOMETHING PROPERTY STRINGS AUTO ON OFF)  # define list of values GUI will offer for the variable
    #
    # Then, you can test the variable like this:
    #
    #   if(ENABLE_SOMETHING STREQUAL "AUTO")
    #     # AUTO was used
    #   elseif(ENABLE_SOMETHING)
    #     # a true value (such as ON) was used
    #   else()
    #     # a false value (such as OFF) was used
    #   endif()

    # Regular cache variable which holds the path of the consumer's own customized crypto libs.
    set(user_cryptoLib_Dir "${default_cryptoLib_Dir}" CACHE PATH "Directory containing custom crypto implementations")

    if (NOT cryptoLibOptions_Hash)
        message(FATAL_ERROR "No cryptoLibOptions_Hash was provided.")
    endif()
    if (NOT cryptoLibOptions_Symmetric)
        message(FATAL_ERROR "No cryptoLibOptions_Symmetric was provided.")
    endif()
    if (NOT cryptoLibOptions_Random)
        message(FATAL_ERROR "No cryptoLibOptions_Random was provided.")
    endif()
    if (NOT cryptoLibOptions_Kdf)
        message(FATAL_ERROR "No cryptoLibOptions_Kdf was provided.")
    endif()
    if (NOT cryptoLibOptions_MLKEM)
        message(FATAL_ERROR "No cryptoLibOptions_MLKEM was provided.")
    endif()
    if (NOT cryptoLibOptions_MLDSA)
        message(FATAL_ERROR "No cryptoLibOptions_MLDSA was provided.")
    endif()

    # each of these pairs does 3 things:
    # 1. create a value in the cache (set to NULL) so we can attach a property to it (the option list)
    # 2. define the option list in a separate variable in parent scope so visible to related functions for processing selection results
    # 3. set the option list as a property of the value in the cache that can be used in a CMake_Gui
    set(cryptoLib_Symmetric NULL CACHE STRING "Choose Crypto Symmetric Library" )  # create the variable
    set_property(CACHE cryptoLib_Symmetric PROPERTY STRINGS ${cryptoLibOptions_Symmetric} )  # define list of values GUI will offer for the variable

    set(cryptoLib_Hash NULL CACHE STRING "Choose Crypto Hash Library" )  # create the variable
    set_property(CACHE cryptoLib_Hash PROPERTY STRINGS ${cryptoLibOptions_Hash})  # define list of values GUI will offer for the variable

    set(cryptoLib_Random NULL CACHE STRING "Choose Crypto Random Library" )  # create the variable
    set_property(CACHE cryptoLib_Hash PROPERTY STRINGS ${cryptoLibOptions_Random})  # define list of values GUI will offer for the variable

    set(cryptoLib_Kdf NULL CACHE STRING "Choose Crypto KDF Library" )  # create the variable
    set_property(CACHE cryptoLib_Hash PROPERTY STRINGS ${cryptoLibOptions_Kdf})  # define list of values GUI will offer for the variable

    set(cryptoLib_RSA NULL CACHE STRING "Choose Crypto RSA Library" )  # create the variable
    set_property(CACHE cryptoLib_RSA PROPERTY STRINGS ${cryptoLibOptions_RSA} )  # define list of values GUI will offer for the variable

    set(cryptoLib_ECC NULL CACHE STRING "Choose Crypto ECC Library" )  # create the variable
    set_property(CACHE cryptoLib_ECC PROPERTY STRINGS ${cryptoLibOptions_ECC} )  # define list of values GUI will offer for the variable

    set(cryptoLib_MLKEM NULL CACHE STRING "Choose Crypto ML-KEM Library" )  # create the variable
    set_property(CACHE cryptoLib_MLKEM PROPERTY STRINGS ${cryptoLibOptions_MLKEM} )  # define list of values GUI will offer for the variable

    set(cryptoLib_MLDSA NULL CACHE STRING "Choose Crypto ML-DSA Library" )  # create the variable
    set_property(CACHE cryptoLib_MLDSA PROPERTY STRINGS ${cryptoLibOptions_MLDSA} )  # define list of values GUI will offer for the variable

endfunction()

function(tpm_process_crypto_defaults)
    # promote TPM crypto options
    # NULL is the default cache value set by generate_tpm_crypto_options
    # if nothing has been set from the command line, use defaults
    if (cryptoLib_Symmetric STREQUAL "NULL")
        set(cryptoLib_Symmetric ${cryptoLibDefault_Symmetric} PARENT_SCOPE)
    endif()
    if (cryptoLib_Hash STREQUAL "NULL")
        set(cryptoLib_Hash      ${cryptoLibDefault_Hash} PARENT_SCOPE)
    endif()
    if (cryptoLib_Random STREQUAL "NULL")
        set(cryptoLib_Random    ${cryptoLibDefault_Random} PARENT_SCOPE)
    endif()
    if (cryptoLib_Kdf STREQUAL "NULL")
        set(cryptoLib_Kdf       ${cryptoLibDefault_Kdf} PARENT_SCOPE)
    endif()
    if (cryptoLib_RSA STREQUAL "NULL")
        set(cryptoLib_RSA      ${cryptoLibDefault_RSA} PARENT_SCOPE)
    endif()
    if (cryptoLib_ECC STREQUAL "NULL")
        set(cryptoLib_ECC      ${cryptoLibDefault_ECC} PARENT_SCOPE)
    endif()
    if (cryptoLib_MLKEM STREQUAL "NULL")
        set(cryptoLib_MLKEM    ${cryptoLibDefault_MLKEM} PARENT_SCOPE)
    endif()
    if (cryptoLib_MLDSA STREQUAL "NULL")
        set(cryptoLib_MLDSA    ${cryptoLibDefault_MLDSA} PARENT_SCOPE)
    endif()
endfunction()

function(verify_tpm_crypto_options_allowed)
    # Validate choices are in the allowed lists.
    if(NOT cryptoLib_Symmetric IN_LIST cryptoLibOptions_Symmetric)
        message(FATAL_ERROR "cryptoLib_Symmetric must be one of ${cryptoLibOptions_Symmetric}")
    else()
        message(STATUS "Selected cryptoLib_Symmetric=${cryptoLib_Symmetric}")
    endif()

    if(NOT cryptoLib_RSA IN_LIST cryptoLibOptions_RSA)
        message(FATAL_ERROR "cryptoLib_RSA must be one of ${cryptoLibOptions_RSA}")
    else()
        message(STATUS "Selected cryptoLib_RSA=${cryptoLib_RSA}")
    endif()

    if(NOT cryptoLib_ECC IN_LIST cryptoLibOptions_ECC)
        message(FATAL_ERROR "cryptoLib_ECC must be one of ${cryptoLibOptions_ECC}")
    else()
        message(STATUS "Selected cryptoLib_ECC=${cryptoLib_ECC}")
    endif()

    if(NOT cryptoLib_Hash IN_LIST cryptoLibOptions_Hash)
        message(FATAL_ERROR "cryptoLib_Hash must be one of ${cryptoLibOptions_Hash}")
    else()
        message(STATUS "Selected cryptoLib_Hash=${cryptoLib_Hash}")
    endif()

    if(NOT cryptoLib_Random IN_LIST cryptoLibOptions_Random)
        message(FATAL_ERROR "cryptoLib_Random must be one of ${cryptoLibOptions_Random}")
    else()
        message(STATUS "Selected cryptoLib_Random=${cryptoLib_Random}")
    endif()

    if(NOT cryptoLib_Kdf IN_LIST cryptoLibOptions_Kdf)
        message(FATAL_ERROR "cryptoLib_Kdf must be one of ${cryptoLibOptions_Kdf}")
    else()
        message(STATUS "Selected cryptoLib_Kdf=${cryptoLib_Kdf}")
    endif()

    if(NOT cryptoLib_MLKEM IN_LIST cryptoLibOptions_MLKEM)
        message(FATAL_ERROR "cryptoLib_MLKEM (${cryptoLib_MLKEM}) must be one of ${cryptoLibOptions_MLKEM}")
    else()
        message(STATUS "Selected cryptoLib_MLKEM=${cryptoLib_MLKEM}")
    endif()

    if(NOT cryptoLib_MLDSA IN_LIST cryptoLibOptions_MLDSA)
        message(FATAL_ERROR "cryptoLib_MLDSA (${cryptoLib_MLDSA}) must be one of ${cryptoLibOptions_MLDSA}")
    else()
        message(STATUS "Selected cryptoLib_MLDSA=${cryptoLib_MLDSA}")
    endif()

endfunction()

function(verify_cryptolibs_exist do_add_subdir)
    # REQUIRED:
    #   * TPM_CMAKE_CORE_FOLDER
    #
    # Validate relevant folders actually exist.  The USER_CRYPTO_FOLDER is
    # taken over the built-in. A missing folder is fatal.
    # call add_subdirectory on winning folders if requested.
    set(default_crypto_dir ${TPM_CMAKE_CORE_FOLDER}/cryptolibs/implementations)

    set(tpm_crypto_libset ${cryptoLib_Symmetric} ${cryptoLib_Hash} ${cryptoLib_Random} ${cryptoLib_Kdf} ${cryptoLib_RSA} ${cryptoLib_ECC} ${cryptoLib_MLKEM} ${cryptoLib_MLDSA}) # for use in this function
    list(REMOVE_DUPLICATES tpm_crypto_libset)

    foreach(cryptodir ${tpm_crypto_libset})
        message(NOTICE "Looking for Crypto Library [${cryptodir}].")
        set(winner ${default_cryptoLib_Dir}/${cryptodir})
        set(winner_is_built_in TRUE)

        if(EXISTS "${user_cryptoLib_Dir}/${cryptodir}")
            set(winner "${user_cryptoLib_Dir}/${cryptodir}")
            set(winner_is_built_in FALSE)
        endif()

        if (NOT EXISTS "${winner}")
            message(FATAL_ERROR "Directory ${winner} referenced by crypto selections does not exist!")
        elseif (NOT EXISTS "${winner}/CMakeLists.txt")
            message(FATAL_ERROR "Directory ${winner} referenced by crypto selections does not contain CMakeLists.txt!")
        else()
            message(STATUS "Providing Crypto Library [${cryptodir}] from directory [${winner}] referenced by crypto selections.")
        endif()

        if(winner_is_built_in)
            set(binary_dir "")
        else()
            set(binary_dir cryptolib_${cryptodir})
        endif()

        if(do_add_subdir)
            add_subdirectory(${winner} ${binary_dir})
        endif()
    endforeach()

    # check that expected crypto targets now exist
    if(do_add_subdir)
        if (NOT TARGET Tpm_CryptoLib_Hash_${cryptoLib_Hash})
            message(FATAL_ERROR "cryptoLib_Hash didn't provide expected target: Tpm_CryptoLib_Hash_${cryptoLib_Hash}")
        endif()
        if (NOT TARGET Tpm_CryptoLib_Symmetric_${cryptoLib_Symmetric})
            message(FATAL_ERROR "cryptoLib_Symmetric didn't provide expected target: Tpm_CryptoLib_Hash_${cryptoLib_Symmetric}")
        endif()
        if (NOT TARGET Tpm_CryptoLib_Random_${cryptoLib_Random})
            message(FATAL_ERROR "cryptoLib_Random didn't provide expected target: Tpm_CryptoLib_Random_${cryptoLib_Random}")
        endif()
        if (NOT TARGET Tpm_CryptoLib_Kdf_${cryptoLib_Kdf})
            message(FATAL_ERROR "cryptoLib_Kdf didn't provide expected target: Tpm_CryptoLib_Kdf_${cryptoLib_Kdf}")
        endif()
        if (NOT TARGET Tpm_CryptoLib_RSA_${cryptoLib_RSA})
            message(FATAL_ERROR "cryptoLib_RSA didn't provide expected target: Tpm_CryptoLib_RSA_${cryptoLib_RSA}")
        endif()
        if (NOT TARGET Tpm_CryptoLib_ECC_${cryptoLib_ECC})
            message(FATAL_ERROR "cryptoLib_ECC didn't provide expected target: Tpm_CryptoLib_ECC_${cryptoLib_ECC}")
        endif()
        if (NOT TARGET Tpm_CryptoLib_MLKEM_${cryptoLib_MLKEM})
            message(FATAL_ERROR "cryptoLib_MLKEM didn't provide expected target: Tpm_CryptoLib_MLKEM_${cryptoLib_MLKEM}")
        endif()
        if (NOT TARGET Tpm_CryptoLib_MLDSA_${cryptoLib_MLDSA})
            message(FATAL_ERROR "cryptoLib_MLDSA didn't provide expected target: Tpm_CryptoLib_MLDSA_${cryptoLib_MLDSA}")
        endif()
    endif()
endfunction()

function(tpm_verify_options)
    # validate expected parameters are set

    verify_tpm_crypto_options_allowed()

    # verify crypto folders, but don't add_subdir yet, configuration must
    # exist first.
    verify_cryptolibs_exist(FALSE)
endfunction()

function(process_tpm_crypto_options)

    target_compile_definitions(TpmConfiguration INTERFACE
        HASH_LIB=${cryptoLib_Hash}
        SYM_LIB=${cryptoLib_Symmetric}
        RAND_LIB=${cryptoLib_Random}
        KDF_LIB=${cryptoLib_Kdf}
        RSA_LIB=${cryptoLib_RSA}
        ECC_LIB=${cryptoLib_ECC}
        MLKEM_LIB=${cryptoLib_MLKEM}
        MLDSA_LIB=${cryptoLib_MLDSA}
    )

    # process add_subdirectory for each crypto library
    verify_cryptolibs_exist(TRUE)

endfunction()
