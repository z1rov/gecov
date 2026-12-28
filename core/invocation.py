class _invocation_embedded:
    def __init__(self):
        self.name = "embedded"
        self.desc = "Direct syscall instruction embedded in stub"

    def gen_header(self):
        return ""

    def gen_code(self):
        return """
static inline unsigned long _do_syscall(unsigned long ssn, void* arg1, void* arg2, void* arg3, void* arg4, void* arg5, void* arg6) {
    unsigned long result = 0;
    __asm__ (
        "movl %1, %%eax\\n\\t"
        "syscall\\n\\t"
        "movl %%eax, %0\\n\\t"
        : "=r" (result)
        : "r" (ssn)
        : "eax"
    );
    return result;
}
"""


class _invocation_indirect:
    def __init__(self):
        self.name = "indirect"
        self.desc = "Jump to syscall;ret gadget in ntdll"

    def gen_header(self):
        return "void* _find_gadget(void* ntdll, unsigned char target_ssn);"

    def gen_code(self):
        return """
void* _find_gadget(void* ntdll, unsigned char target_ssn) {
    if (!ntdll) return 0;

    unsigned char* base = (unsigned char*)ntdll;
    unsigned char* text_start = base + 0x1000;
    unsigned char* text_end = base + 0x100000;

    for (unsigned char* ptr = text_start; ptr < text_end - 2; ptr++) {
        if (ptr[0] == 0x0F && ptr[1] == 0x05 && ptr[2] == 0xC3) {
            unsigned char* check = ptr - 2;
            if (check >= text_start && check[0] == 0xB8 && check[1] == target_ssn) {
                return (void*)ptr;
            }
        }
    }

    return 0;
}
"""


class _invocation_randomized:
    def __init__(self):
        self.name = "randomized"
        self.desc = "Random syscall;ret gadget from pool for each call"

    def gen_header(self):
        return "void** _build_gadget_pool(void* ntdll, unsigned int* count);"

    def gen_code(self):
        return """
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
"""


class _invocation_egg:
    def __init__(self):
        self.name = "egg"
        self.desc = "Egg marker replaced at runtime with syscall instruction"

    def gen_header(self):
        return "void _replace_egg_marker(void* base, unsigned char target_egg, unsigned char target_ssn);"

    def gen_code(self):
        return """
void _replace_egg_marker(void* base, unsigned char target_egg, unsigned char target_ssn) {
    if (!base) return;

    unsigned char* ptr = (unsigned char*)base;
    unsigned char* end = ptr + 0x100000;

    while (ptr < end) {
        if (ptr[0] == 0xEB && ptr[1] == target_egg) {
            ptr[0] = 0x0F;
            ptr[1] = 0x05;
        }
        ptr++;
    }
}
"""


class _invocation_callstack:
    def __init__(self):
        self.name = "callstack"
        self.desc = "Full call stack spoofing via RBP frame fabrication"

    def gen_header(self):
        return "void _spoof_stack(void* return_addr);"

    def gen_code(self):
        return """
void _spoof_stack(void* return_addr) {
    __asm__ (
        "pushq %rbp\\n\\t"
        "movq %rsp, %rbp\\n\\t"
        "pushq %0\\n\\t"
        :
        : "r" (return_addr)
    );
}
"""
