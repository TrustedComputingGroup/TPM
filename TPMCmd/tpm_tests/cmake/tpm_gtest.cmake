
function(setup_tpm_test_target target_name_to_configure)

    target_link_libraries(${target_name_to_configure}
        PRIVATE
        GTest::gtest_main)

    target_link_libraries(${target_name_to_configure}
        PUBLIC
        tpm_tests_util)

    target_include_directories(${target_name_to_configure} PRIVATE
        "$<BUILD_INTERFACE:${OSSL_INCLUDE_DIR}>"
        "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../../tpm/include>"
        "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../../tpm/include/private>"
        "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../../tpm/include/private/prototypes>"
        "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../../tpm/include/platform_interface>"
        "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../../tpm/include/platform_interface/prototypes>"
        "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../../tpm/cryptolibs/implementations/TpmBigNum>"
        "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../../tpm/cryptolibs/implementations/TpmBigNum/include>"
        )

    target_include_directories(${target_name_to_configure} INTERFACE Tpm_CryptoLib_Ossl_Headers)

    target_include_directories(${target_name_to_configure}
        PUBLIC
        "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>"
        "$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}/TpmBigNum>"
    )

    #Link libraries
    set(link_targets
        TpmConfiguration::TpmConfiguration
        Tpm_Public_Headers::Tpm_Public_Headers
        Tpm_PlatformLib::Tpm_PlatformLib
        Tpm_Platform_Interface::Tpm_Platform_Interface
        TpmVendorCommands_Handlers::TpmVendorCommands_Handlers
        Tpm_CryptoLib_RSA_${cryptoLib_RSA}::Tpm_CryptoLib_RSA_${cryptoLib_RSA}
        Tpm_CryptoLib_ECC_${cryptoLib_ECC}::Tpm_CryptoLib_ECC_${cryptoLib_ECC}
        Tpm_CryptoLib_Common::Tpm_CryptoLib_Common
        Tpm_CryptoLib_Random_RandRef
        Tpm_CryptoLib_Kdf_KdfRef
        Tpm_CryptoLib_MLKEM_${cryptoLib_MLKEM}
        Tpm_CryptoLib_MLDSA_${cryptoLib_MLDSA}
        Tpm_CoreLib::Tpm_CoreLib
    )

    if(TARGET Tpm_CryptoLib_Symmetric_${cryptoLib_Symmetric})
        list(APPEND link_targets Tpm_CryptoLib_Symmetric_${cryptoLib_Symmetric})
    elseif(cryptoLib_Symmetric STREQUAL "Ossl" AND TARGET Tpm_CryptoLib_BnMath_Ossl::Tpm_CryptoLib_BnMath_Ossl)
        list(APPEND link_targets Tpm_CryptoLib_BnMath_Ossl::Tpm_CryptoLib_BnMath_Ossl)
    endif()

    if(TARGET Tpm_CryptoLib_Hash_${cryptoLib_Hash})
        list(APPEND link_targets Tpm_CryptoLib_Hash_${cryptoLib_Hash})
    elseif(cryptoLib_Hash STREQUAL "Ossl" AND TARGET Tpm_CryptoLib_BnMath_Ossl::Tpm_CryptoLib_BnMath_Ossl)
        list(APPEND link_targets Tpm_CryptoLib_BnMath_Ossl::Tpm_CryptoLib_BnMath_Ossl)
    endif()

    if(TARGET Tpm_CryptoLib_Math_TpmBigNum OR TARGET Tpm_CryptoLib_Math_TpmBigNum::Tpm_CryptoLib_Math_TpmBigNum)
        list(APPEND link_targets Tpm_CryptoLib_Math_TpmBigNum::Tpm_CryptoLib_Math_TpmBigNum)
    endif()

    if(TARGET Tpm_CryptoLib_Math_TpmBigNum_TestSupport OR TARGET Tpm_CryptoLib_Math_TpmBigNum_TestSupport::Tpm_CryptoLib_Math_TpmBigNum_TestSupport)
        list(APPEND link_targets Tpm_CryptoLib_Math_TpmBigNum_TestSupport::Tpm_CryptoLib_Math_TpmBigNum_TestSupport)
    endif()

    if(WIN32)
        # Also pull in these additional libraries for Windows
        target_link_libraries(${target_name_to_configure} PRIVATE
                Ws2_32.lib
                Rpcrt4.lib
        )
    elseif(APPLE)
        # Nothing to do specifically for apple compilers
    else() # not WIN32 or APPLE
        # MSVC and Apple ld support cycles but not --start-group, so we need to not pass these flags.
        # using LINK_GROUP would be better, but requires CMake 3.24
        set(link_targets
            -Wl,--start-group
            ${link_targets}
            -Wl,--end-group
        )
    endif()

    target_link_libraries(${target_name_to_configure} INTERFACE Tpm_CryptoLib_Ossl_Headers::Tpm_CryptoLib_Ossl_Headers)
    target_link_libraries(${target_name_to_configure} PUBLIC ${link_targets})

    # SymCrypt requires the final executable to supply an environment.
    if(TARGET Tpm_SymCrypt_Environment)
        target_link_libraries(${target_name_to_configure} PRIVATE
                Tpm_SymCrypt_Environment
        )
    endif()

    target_link_directories(${target_name_to_configure} PRIVATE ${WIN_LIBCRYPTO_PATH})

    # include ${target_name_to_configure}
    install(TARGETS ${target_name_to_configure}
            LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
            ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
            RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    )

    # copy OSSL dll into same folder as the target from this project.
    # this also creates a dummy source file to ensure the DLL is copied before the
    # EXE target is satisfied.  Otherwise there is a race condition between
    # gtest_discover_tests and the DLL copy, and the DLL copy is required
    # for the discovery to succeed.
    message(DEBUG "adding target to copy ${WIN_LIBCRYPTO_PATH}/${OSSL_DLL_source_filename} to ${target_name_to_configure} folder")
    add_custom_command(
        OUTPUT ${target_name_to_configure}_dummy.c
        COMMAND ${CMAKE_COMMAND} -E copy ${WIN_LIBCRYPTO_PATH}/${OSSL_DLL_source_filename} $<TARGET_FILE_DIR:${target_name_to_configure}>/${OSSL_DLL_source_filename}
        COMMAND ${CMAKE_COMMAND} -E copy ${CMAKE_CURRENT_FUNCTION_LIST_DIR}/_dummy.c ${target_name_to_configure}_dummy.c
        DEPENDS ${WIN_LIBCRYPTO_PATH}/${OSSL_DLL_source_filename}
        VERBATIM
    )

endfunction()