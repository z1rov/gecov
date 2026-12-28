class _hide_threads:
    def __init__(self):
        self.name = "hide-threads"
        self.desc = "Hide Threads removes threads from debugger visibility"

    def gen_header(self):
        return "int _hide_current_thread(void);"

    def gen_helpers(self):
        return """
static int _get_current_thread_id(void) {
    int tid = 0;
    __asm__ (
        "call _get_tid\\n\\t"
        "jmp skip_tid\\n\\t"
        "_get_tid:\\n\\t"
        "movl %%fs:0x24, %%eax\\n\\t"
        "movl %%eax, %0\\n\\t"
        "ret\\n\\t"
        "skip_tid:\\n\\t"
        : "=r" (tid)
    );
    return tid;
}

typedef int (NTAPI *fn_set_thread_info)(void*, int, void*, unsigned long);

static fn_set_thread_info _get_ntset_thread_info(void) {
    void* ntdll = GetModuleHandleA("ntdll.dll");
    if (!ntdll) return 0;

    return (fn_set_thread_info)GetProcAddress((HMODULE)ntdll, "NtSetInformationThread");
}

static void* _get_current_process(void) {
    return (void*)-1;
}

static void* _get_current_thread_handle(void) {
    void* handle = 0;
    typedef void* (NTAPI *fn_get_current)(void);
    fn_get_current get_current = (fn_get_current)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtCurrentThread");
    if (get_current) handle = get_current();
    if (!handle) handle = GetCurrentThread();
    return handle;
}
"""

    def gen_code(self):
        return """
int _hide_current_thread(void) {
    fn_set_thread_info set_info = _get_ntset_thread_info();
    if (!set_info) return 0;

    void* thread_handle = _get_current_thread_handle();
    if (!thread_handle) return 0;

    int hide_flag = 1;
    int status = set_info(thread_handle, 0x11, &hide_flag, sizeof(hide_flag));

    if (status < 0) {
        int hide_flag_alt = 0x11;
        status = set_info(thread_handle, 0x11, &hide_flag_alt, 1);
    }

    return status >= 0 ? 1 : 0;
}

int _hide_all_threads(void) {
    typedef int (NTAPI *fn_get_threads)(void*, void*, unsigned long, unsigned long*);
    fn_get_threads get_threads = (fn_get_threads)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtGetNextThread");

    if (!get_threads) {
        _hide_current_thread();
        return 1;
    }

    void* process = _get_current_process();
    void* thread = 0;

    while (1) {
        void* next_thread = 0;
        int status = get_threads(process, thread, 0, &next_thread);

        if (status < 0 || !next_thread) break;

        fn_set_thread_info set_info = _get_ntset_thread_info();
        if (set_info) {
            int hide_flag = 1;
            set_info(next_thread, 0x11, &hide_flag, sizeof(hide_flag));
        }

        if (thread) {
            typedef int (NTAPI *fn_close)(void*);
            fn_close close_fn = (fn_close)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtClose");
            if (close_fn) close_fn(thread);
        }

        thread = next_thread;
    }

    if (thread) {
        typedef int (NTAPI *fn_close)(void*);
        fn_close close_fn = (fn_close)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtClose");
        if (close_fn) close_fn(thread);
    }

    return 1;
}

int _unhide_threads(void) {
    fn_set_thread_info set_info = _get_ntset_thread_info();
    if (!set_info) return 0;

    void* thread = _get_current_thread_handle();
    if (!thread) return 0;

    int unhide_flag = 0;
    int status = set_info(thread, 0x11, &unhide_flag, sizeof(unhide_flag));

    return status >= 0 ? 1 : 0;
}
"""
