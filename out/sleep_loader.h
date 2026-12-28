#pragma once
#include <windows.h>
#include <stdlib.h>
#include <string.h>

void _sleep_encrypted(unsigned long ms);
int _resolve_ssn(void* ntdll, const char* func_name, unsigned short* ssn);
void** _build_gadget_pool(void* ntdll, unsigned int* count);