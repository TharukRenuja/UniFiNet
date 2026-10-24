/* Opt-in ETW lifecycle proof; counts callbacks without reading event data. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wmistr.h>
#include <evntrace.h>
#include <evntcons.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

struct proofProperties {
    EVENT_TRACE_PROPERTIES properties;
    WCHAR name[64];
};
static const WCHAR sessionName[] = L"unifinet traffic lifecycle proof";
static const GUID sessionGuid = {0xa0723a69, 0x9b8c, 0x481c, {0xa0, 0xd8, 0x3d, 0x27, 0x06, 0xb9, 0xc4, 0x25}};
static void prepare(struct proofProperties *buffer) {
    ZeroMemory(buffer, sizeof(*buffer));
    buffer->properties.Wnode.BufferSize = (ULONG)sizeof(*buffer);
    buffer->properties.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    buffer->properties.Wnode.ClientContext = 1;
    buffer->properties.Wnode.Guid = sessionGuid;
    buffer->properties.LoggerNameOffset = (ULONG)offsetof(struct proofProperties, name);
    buffer->properties.LogFileMode = EVENT_TRACE_SYSTEM_LOGGER_MODE | EVENT_TRACE_REAL_TIME_MODE;
    buffer->properties.EnableFlags = EVENT_TRACE_FLAG_NETWORK_TCPIP | EVENT_TRACE_FLAG_NO_SYSCONFIG;
    buffer->properties.BufferSize = 16;
    buffer->properties.MinimumBuffers = 2;
    buffer->properties.MaximumBuffers = 8;
    buffer->properties.FlushTimer = 1;
}
static void printStats(const char *phase, const EVENT_TRACE_PROPERTIES *properties) {
    printf("%s bufferSizeKb=%lu minimumBuffers=%lu maximumBuffers=%lu buffers=%lu "
        "eventsLost=%lu logBuffersLost=%lu realTimeBuffersLost=%lu\n",
        phase, properties->BufferSize, properties->MinimumBuffers,
        properties->MaximumBuffers, properties->NumberOfBuffers,
        properties->EventsLost, properties->LogBuffersLost, properties->RealTimeBuffersLost);
}
struct consumerState {
    TRACEHANDLE handle;
    volatile LONG records;
};
/* Static lifetime remains valid even on a failed worker join; no borrowed event is retained. */
static struct consumerState consumer;
static void WINAPI onEvent(PEVENT_RECORD event) {
    struct consumerState *state = (struct consumerState *)event->UserContext;
    InterlockedIncrement(&state->records);
}
static DWORD WINAPI consume(LPVOID value) {
    struct consumerState *state = (struct consumerState *)value;
    return ProcessTrace(&state->handle, 1, NULL, NULL);
}
int main(int argc, char **argv) {
    struct proofProperties first, second, query;
    TRACEHANDLE owned = 0, other = 0;
    EVENT_TRACE_LOGFILEW logfile;
    HANDLE worker = NULL;
    DWORD workerStatus = ERROR_SUCCESS;
    ULONG status, collision, stopped, closeStatus = ERROR_INVALID_HANDLE;
    int result = 1;
    consumer.handle = INVALID_PROCESSTRACE_HANDLE;
    if (argc != 2 || strcmp(argv[1], "--run") != 0) {
        fputs("Explicit --run required on a disposable Windows machine; no session started.\n", stderr);
        return 2;
    }
    prepare(&first);
    status = StartTraceW(&owned, sessionName, &first.properties);
    printf("start=%lu\n", status);
    if (status != ERROR_SUCCESS) return 1; /* Never stop/attach after failed creation. */
    ZeroMemory(&logfile, sizeof(logfile));
    logfile.LoggerName = (LPWSTR)sessionName;
    logfile.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    logfile.EventRecordCallback = onEvent;
    logfile.Context = &consumer;
    consumer.handle = OpenTraceW(&logfile);
    if (consumer.handle == INVALID_PROCESSTRACE_HANDLE) {
        printf("openConsumer=%lu\n", GetLastError());
        goto cleanup;
    }
    worker = CreateThread(NULL, 0, consume, &consumer, 0, NULL);
    if (worker == NULL) {
        printf("startWorker=%lu\n", GetLastError());
        goto cleanup;
    }
    prepare(&second);
    collision = StartTraceW(&other, sessionName, &second.properties);
    printf("collision=%lu\n", collision);
    if (collision == ERROR_SUCCESS) {
        /* Unexpected success still creates an owned resource which must be released. */
        status = ControlTraceW(other, NULL, &second.properties, EVENT_TRACE_CONTROL_STOP);
        printf("unexpectedSessionStop=%lu\n", status);
        goto cleanup;
    }
    if (collision != ERROR_ALREADY_EXISTS) goto cleanup;
    prepare(&query);
    status = ControlTraceW(owned, NULL, &query.properties, EVENT_TRACE_CONTROL_QUERY);
    printf("query=%lu\n", status);
    if (status != ERROR_SUCCESS) goto cleanup;
    printStats("queryStats", &query.properties);
    if (!(query.properties.LogFileMode & EVENT_TRACE_SYSTEM_LOGGER_MODE) ||
        !(query.properties.LogFileMode & EVENT_TRACE_REAL_TIME_MODE) ||
        !(query.properties.EnableFlags & EVENT_TRACE_FLAG_NETWORK_TCPIP)) goto cleanup;
    result = 0;
cleanup:
    prepare(&query);
    stopped = ControlTraceW(owned, NULL, &query.properties, EVENT_TRACE_CONTROL_STOP);
    printf("stop=%lu\n", stopped);
    if (stopped != ERROR_SUCCESS) result = 1;
    else printStats("stopStats", &query.properties);
    if (consumer.handle != INVALID_PROCESSTRACE_HANDLE) {
        closeStatus = CloseTrace(consumer.handle);
        printf("closeConsumer=%lu\n", closeStatus);
        if (closeStatus != ERROR_SUCCESS && closeStatus != ERROR_CTX_CLOSE_PENDING) result = 1;
    }
    if (worker != NULL) {
        status = WaitForSingleObject(worker, 5000);
        printf("workerWait=%lu\n", status);
        if (status != WAIT_OBJECT_0) {
            if (status == WAIT_FAILED) printf("workerWaitError=%lu\n", GetLastError());
            fputs("Consumer did not join; terminating failed proof, not claiming cleanup.\n", stderr);
            ExitProcess(1);
        }
        if (!GetExitCodeThread(worker, &workerStatus)) {
            printf("workerStatusError=%lu\n", GetLastError());
            result = 1;
        } else {
            printf("workerStatus=%lu callbackRecords=%ld\n", workerStatus,
                (long)InterlockedCompareExchange(&consumer.records, 0, 0));
            if (workerStatus == ERROR_INVALID_HANDLE &&
                (closeStatus == ERROR_SUCCESS || closeStatus == ERROR_CTX_CLOSE_PENDING)) {
                /* Owned CloseTrace can race the worker's initial ProcessTrace call. */
                puts("workerStartupCancelled=true; no processing readiness claim");
            } else if (workerStatus != ERROR_SUCCESS && workerStatus != ERROR_CANCELLED) result = 1;
        }
        if (!CloseHandle(worker)) {
            printf("closeWorkerError=%lu\n", GetLastError());
            result = 1;
        }
    }
    prepare(&query);
    status = ControlTraceW(0, sessionName, &query.properties, EVENT_TRACE_CONTROL_QUERY);
    printf("afterStopQuery=%lu\n", status);
    if (status != ERROR_WMI_INSTANCE_NOT_FOUND) result = 1;
    puts(result == 0 ? "lifecycle passed; traffic/crash behavior unverified" : "lifecycle failed");
    return result;
}
