#pragma once
#include <windows.h>
#include <stdlib.h>
#include <string.h>

char* _decrypt_string(unsigned char* encrypted, unsigned char key, int len);
int _resolve_ssn(void* ntdll, const char* func_name, unsigned short* ssn);
void** _build_gadget_pool(void* ntdll, unsigned int* count);