#pragma once
#include <windows.h>
#include <stdlib.h>
#include <string.h>

int _patch_amsi(void);
int _patch_etw(void);
int _unhook_ntdll(void);
int _check_debug(void);
void _sleep_encrypted(unsigned long ms);
void _spoof_stack(void* return_addr);
char* _decrypt_string(unsigned char* encrypted, unsigned char key, int len);
int _stomp_module(const char* target_dll, void* payload, unsigned long payload_size);
int _hide_current_thread(void);
int _resolve_ssn(void* ntdll, const char* func_name, unsigned short* ssn);
void** _build_gadget_pool(void* ntdll, unsigned int* count);