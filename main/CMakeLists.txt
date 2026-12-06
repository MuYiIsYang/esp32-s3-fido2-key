idf_component_register(
    SRCS
        "main.c"
        "cbor_mini.c"
        "fido_crypto.c"
        "fido_storage.c"
        "fido_ui.c"
        "fido_admin_wifi.c"
        "ctaphid.c"
        "ctap2.c"
    INCLUDE_DIRS "."
)
