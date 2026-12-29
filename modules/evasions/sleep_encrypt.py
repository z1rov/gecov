class _sleep_encrypt:
    def __init__(self):
        self.name = "sleep-encrypt"
        self.desc = "Sleep Encrypt: encrypts memory during sleep with rotating XOR key"

    def gen_header(self):
        return "void _sleep_encrypted(unsigned long ms);"

    def gen_helpers(self):
        return """
static unsigned long _get_image_base(void) {
    #if defined(_WIN64)
    void* peb = (void*)__readgsqword(0x60);
    #else
    void* peb = (void*)__readfsdword(0x30);
    #endif

    if (!peb) return 0;
    return *(unsigned long*)((unsigned char*)peb + 0x10);
}

static unsigned char* _find_text_section(unsigned long base) {
    unsigned char* dos_hdr = (unsigned char*)base;
    unsigned int e_lfanew = *(unsigned int*)(dos_hdr + 0x3C);
    if (e_lfanew > 1024) return 0;

    unsigned char* nt_hdr = dos_hdr + e_lfanew;
    unsigned short num_sections = *(unsigned short*)(nt_hdr + 6);
    unsigned char* sec_hdr = nt_hdr + 24 + 96;

    for (unsigned short i = 0; i < num_sections; i++) {
        unsigned char* current_sec = sec_hdr + (i * 40);
        if (current_sec[0] == '.' && current_sec[1] == 't' && current_sec[2] == 'e' && current_sec[3] == 'x' && current_sec[4] == 't') {
            unsigned long va = *(unsigned int*)(current_sec + 12);
            return (unsigned char*)(base + va);
        }
    }
    return 0;
}

static unsigned long _get_text_size(unsigned long base) {
    unsigned char* dos_hdr = (unsigned char*)base;
    unsigned int e_lfanew = *(unsigned int*)(dos_hdr + 0x3C);
    if (e_lfanew > 1024) return 0;

    unsigned char* nt_hdr = dos_hdr + e_lfanew;
    unsigned short num_sections = *(unsigned short*)(nt_hdr + 6);
    unsigned char* sec_hdr = nt_hdr + 24 + 96;

    for (unsigned short i = 0; i < num_sections; i++) {
        unsigned char* current_sec = sec_hdr + (i * 40);
        if (current_sec[0] == '.' && current_sec[1] == 't' && current_sec[2] == 'e' && current_sec[3] == 'x' && current_sec[4] == 't') {
            return *(unsigned int*)(current_sec + 8);
        }
    }
    return 0;
}

static void _encrypt_buffer(unsigned char* buffer, unsigned long size, unsigned long key) {
    unsigned long state = key;
    for (unsigned long i = 0; i < size; i++) {
        state = (state * 1103515245 + 12345) & 0x7fffffff;
        buffer[i] ^= (unsigned char)(state & 0xFF);
    }
}

static unsigned long _random_seed(void) {
    return (unsigned long)__rdtsc();
}
"""

    def gen_code(self):
        return """
void _sleep_encrypted(unsigned long ms) {
    unsigned long base = _get_image_base();
    if (!base) return;

    unsigned char* text_ptr = _find_text_section(base);
    if (!text_ptr) return;

    unsigned long text_size = _get_text_size(base);
    if (!text_size) return;

    unsigned long key = _random_seed();

    _encrypt_buffer(text_ptr, text_size, key);

    Sleep(ms);

    _encrypt_buffer(text_ptr, text_size, key);
}
"""
