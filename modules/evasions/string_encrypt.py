class _string_encrypt:
    def __init__(self):
        self.name = "string-encrypt"
        self.desc = "String Encrypt XORs strings at compilation time"

    def gen_header(self):
        return "char* _decrypt_string(unsigned char* encrypted, unsigned char key, int len);"

    def gen_helpers(self):
        return """
static char _str_buffer[512];

static char* _decrypt_string(unsigned char* encrypted, unsigned char key, int len) {
    for (int i = 0; i < len; i++) {
        _str_buffer[i] = (char)(encrypted[i] ^ key);
    }
    _str_buffer[len] = 0;
    return _str_buffer;
}

static unsigned char _xor_key_gen(const char* original) {
    unsigned char key = 0x5A;
    for (int i = 0; original[i]; i++) {
        key = (key * 31 + original[i]) & 0xFF;
    }
    return key > 0 ? key : 0x5A;
}

static unsigned char* _encrypt_string_static(const char* str, unsigned char* key_out) {
    static unsigned char buffer[512];
    unsigned char key = _xor_key_gen(str);
    *key_out = key;

    for (int i = 0; str[i]; i++) {
        buffer[i] = (unsigned char)str[i] ^ key;
    }
    buffer[0] = 0;
    return buffer;
}
"""

    def gen_code(self):
        return """
void _init_encrypted_strings(void) {
    unsigned char amsi_dll_key = 0x5A;
    unsigned char kernel32_dll_key = 0x5A;
    unsigned char ntdll_dll_key = 0x5A;
}

char* _get_amsi_dll_name(void) {
    static unsigned char enc[] = {0x0E, 0x1D, 0x0F, 0x01, 0x37, 0x06, 0x0B, 0x0B};
    return _decrypt_string(enc, 0x5A, 8);
}

char* _get_kernel32_name(void) {
    static unsigned char enc[] = {0x0F, 0x14, 0x1C, 0x0B, 0x14, 0x00, 0x33, 0x36, 0x00, 0x06, 0x0B, 0x0B};
    return _decrypt_string(enc, 0x5A, 12);
}

char* _get_ntdll_name(void) {
    static unsigned char enc[] = {0x0E, 0x17, 0x06, 0x0B, 0x0B};
    return _decrypt_string(enc, 0x5A, 5);
}

char* _get_is_debugger_present_name(void) {
    static unsigned char enc[] = {
        0x09, 0x0F, 0x1E, 0x06, 0x07, 0x1E, 0x0B, 0x1D, 0x06, 0x14, 0x1D, 0x01, 0x14, 0x00, 0x14, 0x1E, 0x17, 0x1A
    };
    return _decrypt_string(enc, 0x5A, 18);
}

char* _get_check_remote_debugger_name(void) {
    static unsigned char enc[] = {
        0x03, 0x08, 0x14, 0x1F, 0x0B, 0x0F, 0x1C, 0x14, 0x00, 0x14, 0x1E, 0x17, 0x1A, 0x06, 0x07, 0x1E, 0x0B, 0x1D, 0x06, 0x14, 0x1D, 0x01, 0x14, 0x00, 0x14, 0x1E, 0x17, 0x1A
    };
    return _decrypt_string(enc, 0x5A, 28);
}

char* _get_ntquery_info_process_name(void) {
    static unsigned char enc[] = {
        0x0E, 0x17, 0x1F, 0x1E, 0x14, 0x1A, 0x1E, 0x00, 0x09, 0x0E, 0x1C, 0x01, 0x06, 0x14, 0x01, 0x00, 0x09, 0x14, 0x1A, 0x06, 0x14, 0x1D, 0x0F, 0x1E
    };
    return _decrypt_string(enc, 0x5A, 24);
}

char* _get_ntflush_cache_name(void) {
    static unsigned char enc[] = {
        0x0E, 0x17, 0x1C, 0x0B, 0x1E, 0x0F, 0x08, 0x09, 0x0E, 0x1D, 0x0F, 0x1C, 0x1E, 0x07, 0x17, 0x01, 0x06, 0x08, 0x14, 0x1E
    };
    return _decrypt_string(enc, 0x5A, 20);
}
"""

    def _xor_key_gen(self, original):
        key = 0x5A
        for c in original:
            key = ((key * 31 + ord(c)) & 0xFF)
        return key if key > 0 else 0x5A
