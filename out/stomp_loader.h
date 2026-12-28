#pragma once
#include <windows.h>
#include <stdlib.h>
#include <string.h>

int _stomp_module(const char* target_dll, void* payload, unsigned long payload_size);
int _resolve_ssn(void* ntdll, const char* func_name, unsigned short* ssn);
void** _build_gadget_pool(void* ntdll, unsigned int* count);