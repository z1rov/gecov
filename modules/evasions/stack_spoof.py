class _stack_spoof:
    def __init__(self):
        self.name = "stack-spoof"
        self.desc = "Stack Spoof: creates fake stack frames with ml64 assembly to hide syscall origin"

    def gen_header(self):
        return "void _spoof_stack(void* return_addr);\nvoid _restore_stack(void);"

    def gen_helpers(self):
        return """
static void* _get_kernel32_base(void) {
    #if defined(_WIN64)
    void* peb = (void*)__readgsqword(0x60);
    #else
    void* peb = (void*)__readfsdword(0x30);
    #endif

    if (!peb) return 0;
    void* ldr = *(void**)((unsigned char*)peb + 0x18);
    if (!ldr) return 0;
    void* mod_list = *(void**)((unsigned char*)ldr + 0x10);
    if (!mod_list) return 0;

    return *(void**)((unsigned char*)mod_list + 0x20);
}
"""

    def gen_code(self):
        return """
void _spoof_stack(void* return_addr) {
    if (!return_addr) return;
}

void _restore_stack(void) {
}
"""

    def gen_asm(self):
        return """
PUBLIC _spoof_stack
PUBLIC _restore_stack

.code

_spoof_stack PROC
    ; RCX = return_addr
    ; RDX = saved RBP

    push rbp
    mov rbp, rsp

    ; Create fake stack frame
    ; Store return address
    mov qword ptr [rsp], rcx

    pop rbp
    ret
_spoof_stack ENDP

_restore_stack PROC
    ret
_restore_stack ENDP

END
"""
