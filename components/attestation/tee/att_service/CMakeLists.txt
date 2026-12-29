# ATT_CONFIG_DIR comes from tee_project.cmake. att_config.cmake lists only the selected modules.
if(NOT CMAKE_BUILD_EARLY_EXPANSION)
    include("${ATT_CONFIG_DIR}/att_config.cmake")
endif()

idf_component_register(SRCS "att_service.c" "att_boot.c" "att_device.c" "att_token.c" "att_cbor.c"
                            "image_hash.c" "log_shim.c" "att_runtime.c" "att_sha256.c"
                            ${ATT_MODULE_SRCS}
                       PRIV_INCLUDE_DIRS "../.." "${ATT_CONFIG_DIR}"
                       PRIV_REQUIRES main esp_app_format bootloader_support efuse mbedtls nvs_flash
                                     tee_flash_mgr tee_sec_storage)
idf_component_get_property(mbedtls_dir mbedtls COMPONENT_DIR)
set_source_files_properties(att_sha256.c PROPERTIES INCLUDE_DIRECTORIES
    "${mbedtls_dir}/mbedtls/tf-psa-crypto/drivers/builtin/src;${mbedtls_dir}/mbedtls/tf-psa-crypto/core")
# Entry point into TEE startup, see att_boot.c
target_link_libraries(${COMPONENT_LIB} INTERFACE "-Wl,--wrap=esp_tee_flash_set_running_ree_partition")
if(ATT_RUNTIME)
    # Entry points into TEE startup and the TEE interrupt, see att_hw.c
    foreach(symbol esp_tee_global_interrupt_handler esp_tee_configure_region_protection)
        target_link_libraries(${COMPONENT_LIB} INTERFACE "-Wl,--wrap=${symbol}")
    endforeach()
endif()
# log_shim.c is only needed by liblog, which the linker searches later.
target_link_libraries(${COMPONENT_LIB} INTERFACE "-u esp_log_vprint_func")

# --- Less RAM and flash ---

# Services that ESPHome does not use. Without them the REE cannot reach the key storage either.
foreach(service
        esp_tee_sec_storage_clear_key esp_tee_sec_storage_gen_key
        esp_tee_sec_storage_ecdsa_sign esp_tee_sec_storage_ecdsa_get_pubkey esp_tee_sec_storage_ecdsa_sign_pbkdf2
        esp_tee_sec_storage_aead_encrypt esp_tee_sec_storage_aead_decrypt
        esp_hmac_calculate esp_hmac_jtag_enable esp_hmac_jtag_disable
        esp_ds_sign esp_ds_start_sign esp_ds_is_busy esp_ds_finish_sign
        esp_ds_encrypt_params esp_ds_encrypt_params_using_key_type)
    target_link_libraries(${COMPONENT_LIB} INTERFACE
        "-Wl,--wrap=_ss_${service}" "-Wl,--defsym=__wrap__ss_${service}=att_service_removed")
endforeach()
target_link_libraries(${COMPONENT_LIB} INTERFACE "-u att_service_removed")

if(NOT CMAKE_BUILD_EARLY_EXPANSION)
    # The TEE holds at most two keys at a time, the default is 32 slots.
    target_compile_definitions(tfpsacrypto PRIVATE MBEDTLS_PSA_KEY_SLOT_COUNT=8)

    idf_component_get_property(main_lib main COMPONENT_LIB)
    idf_component_get_property(main_dir main COMPONENT_DIR)
    get_target_property(main_binary_dir ${main_lib} BINARY_DIR)
    idf_build_get_property(python PYTHON)
    add_custom_target(att_trim_linker_script VERBATIM
        COMMAND ${python} "${CMAKE_CURRENT_LIST_DIR}/trim_linker_script.py" "${main_binary_dir}/ld/esp_tee.ld")
    add_dependencies(att_trim_linker_script esp_tee_ld)
    add_dependencies(${COMPONENT_LIB} att_trim_linker_script)
endif()
