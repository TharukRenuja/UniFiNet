/* Borrowed EVENT_RECORD; caller supplies an output buffer of expectedSize bytes.
 * Exact schema size is required; native TDH failures are returned without fallback. */
#pragma once
#include <windows.h>
#include <evntrace.h>
#include <evntcons.h>
#include <tdh.h>
#include <limits.h>

static ULONG readProperty(PEVENT_RECORD event, const WCHAR *name, ULONG expectedSize, void *value) {
    PROPERTY_DATA_DESCRIPTOR property;
    ULONG size = 0, status;
    ZeroMemory(&property, sizeof(property));
    property.PropertyName = (ULONGLONG)(ULONG_PTR)name;
    property.ArrayIndex = ULONG_MAX;
    status = TdhGetPropertySize(event, 0, NULL, 1, &property, &size);
    if (status != ERROR_SUCCESS) return status;
    if (size != expectedSize) return ERROR_INVALID_DATA;
    return TdhGetProperty(event, 0, NULL, 1, &property, expectedSize, (PBYTE)value);
}
