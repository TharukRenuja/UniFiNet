/* Opt-in ETW lifecycle/schema proof; only selected network metadata is decoded. */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <wmistr.h>
#include <evntrace.h>
#include <evntcons.h>
#include <tdh.h>
#include <limits.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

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
struct schemaEntry {
    GUID provider;
    USHORT eventId, flags, dataLength;
    UCHAR version, opcode;
    ULONGLONG events;
};
struct consumerState {
    TRACEHANDLE handle;
    volatile LONG records;
    struct schemaEntry schemas[64];
    ULONG schemaCount;
    ULONGLONG schemaOverflowEvents;
    ULONGLONG ownUdpSendRequests, ownUdpReceiveRequests, unsupportedUdpEvents, pidDecodeErrors;
    ULONG lastPidDecodeError, lastEndpointDecodeError;
    volatile LONG fixtureReady;
    ULONG expectedSourceAddress, expectedDestinationAddress;
    USHORT expectedSourcePort, expectedDestinationPort;
    ULONGLONG matchedUdpSend, matchedUdpReceive, endpointDecodeErrors;
    ULONGLONG sendNativeSize, receiveNativeSize, sizeDecodeErrors;
    ULONG lastSizeDecodeError;
};
/* Static lifetime remains valid even on a failed worker join; no borrowed event is retained. */
static struct consumerState consumer;
static const GUID udpProvider = {0xbf3a50c5, 0xa9c9, 0x4988, {0xa0, 0x05, 0x2d, 0xf0, 0xb7, 0xc8, 0x0f, 0x80}};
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
static void countOwnedTuple(PEVENT_RECORD event, struct consumerState *state, UCHAR opcode) {
    ULONG sourceAddress = 0, destinationAddress = 0, status, nativeSize = 0;
    USHORT sourcePort = 0, destinationPort = 0;
    ULONGLONG *total;
    if (InterlockedCompareExchange(&state->fixtureReady, 0, 0) != 1) return;
    status = readProperty(event, L"saddr", (ULONG)sizeof(sourceAddress), &sourceAddress);
    if (status == ERROR_SUCCESS) status = readProperty(event, L"daddr", (ULONG)sizeof(destinationAddress), &destinationAddress);
    if (status == ERROR_SUCCESS) status = readProperty(event, L"sport", (ULONG)sizeof(sourcePort), &sourcePort);
    if (status == ERROR_SUCCESS) status = readProperty(event, L"dport", (ULONG)sizeof(destinationPort), &destinationPort);
    if (status != ERROR_SUCCESS) {
        ++state->endpointDecodeErrors;
        state->lastEndpointDecodeError = status;
        return;
    }
    /* Compare raw native network-order scalars; no guessed byte swap or address normalization. */
    if (sourceAddress != state->expectedSourceAddress || destinationAddress != state->expectedDestinationAddress ||
        sourcePort != state->expectedSourcePort || destinationPort != state->expectedDestinationPort) return;
    if (opcode == 10) ++state->matchedUdpSend;
    else ++state->matchedUdpReceive;
    total = opcode == 10 ? &state->sendNativeSize : &state->receiveNativeSize;
    status = readProperty(event, L"size", (ULONG)sizeof(nativeSize), &nativeSize);
    if (status == ERROR_SUCCESS && ULLONG_MAX - *total < nativeSize) status = ERROR_ARITHMETIC_OVERFLOW;
    if (status != ERROR_SUCCESS) {
        ++state->sizeDecodeErrors;
        state->lastSizeDecodeError = status;
        return;
    }
    *total += nativeSize; /* Native size-field sum, not application payload or wire-byte normalization. */
}
static void countRequestPid(PEVENT_RECORD event, struct consumerState *state) {
    ULONG pid = 0, status;
    UCHAR opcode = event->EventHeader.EventDescriptor.Opcode;
    if (!IsEqualGUID(&event->EventHeader.ProviderId, &udpProvider)) return;
    if (event->EventHeader.EventDescriptor.Version != 2 || (opcode != 10 && opcode != 11)) {
        ++state->unsupportedUdpEvents;
        return;
    }
    status = readProperty(event, L"PID", (ULONG)sizeof(pid), &pid);
    if (status != ERROR_SUCCESS) {
        ++state->pidDecodeErrors;
        state->lastPidDecodeError = status;
        return;
    }
    /* The schema's request PID is used, never the event header's logging-thread PID. */
    if (pid != GetCurrentProcessId()) return;
    if (opcode == 10) ++state->ownUdpSendRequests;
    else ++state->ownUdpReceiveRequests;
    countOwnedTuple(event, state, opcode);
}
static void WINAPI onEvent(PEVENT_RECORD event) {
    struct consumerState *state = (struct consumerState *)event->UserContext;
    ULONG index;
    struct schemaEntry *entry;
    InterlockedIncrement(&state->records);
    countRequestPid(event, state);
    for (index = 0; index < state->schemaCount; ++index) {
        entry = &state->schemas[index];
        if (IsEqualGUID(&entry->provider, &event->EventHeader.ProviderId) &&
            entry->eventId == event->EventHeader.EventDescriptor.Id &&
            entry->version == event->EventHeader.EventDescriptor.Version &&
            entry->opcode == event->EventHeader.EventDescriptor.Opcode &&
            entry->flags == event->EventHeader.Flags && entry->dataLength == event->UserDataLength) {
            ++entry->events;
            return;
        }
    }
    if (state->schemaCount == 64) {
        ++state->schemaOverflowEvents;
        return;
    }
    entry = &state->schemas[state->schemaCount++];
    entry->provider = event->EventHeader.ProviderId;
    entry->eventId = event->EventHeader.EventDescriptor.Id;
    entry->version = event->EventHeader.EventDescriptor.Version;
    entry->opcode = event->EventHeader.EventDescriptor.Opcode;
    entry->flags = event->EventHeader.Flags;
    entry->dataLength = event->UserDataLength;
    entry->events = 1;
}
static void checkSchemas(void) {
    struct consumerState state;
    EVENT_RECORD event;
    ULONG index;
    ZeroMemory(&state, sizeof(state));
    ZeroMemory(&event, sizeof(event));
    event.UserContext = &state;
    event.UserDataLength = 17; /* No event-data buffer: the callback must not read it. */
    for (index = 0; index < 65; ++index) {
        event.EventHeader.EventDescriptor.Id = (USHORT)index;
        onEvent(&event);
    }
    event.EventHeader.EventDescriptor.Id = 0;
    onEvent(&event);
    assert(state.schemaCount == 64 && state.schemaOverflowEvents == 1);
    assert(state.schemas[0].events == 2 && state.records == 66);
    assert(state.schemas[0].dataLength == 17);
    ZeroMemory(&state, sizeof(state));
    onEvent(&event);
    event.EventHeader.EventDescriptor.Version = 1;
    onEvent(&event);
    event.EventHeader.EventDescriptor.Opcode = 10;
    onEvent(&event);
    event.EventHeader.Flags = 1;
    onEvent(&event);
    event.UserDataLength = 18;
    onEvent(&event);
    event.EventHeader.ProviderId.Data1 = 1;
    onEvent(&event);
    event.EventHeader.EventDescriptor.Id = 1;
    onEvent(&event);
    assert(state.schemaCount == 7 && state.records == 7 && state.schemaOverflowEvents == 0);
}
static void printSchemas(const struct consumerState *state) {
    ULONG index;
    printf("schemaCount=%lu schemaOverflowEvents=%llu\n", state->schemaCount,
        (unsigned long long)state->schemaOverflowEvents);
    for (index = 0; index < state->schemaCount; ++index) {
        const struct schemaEntry *entry = &state->schemas[index];
        const GUID *id = &entry->provider;
        printf("provider=%08lx-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x "
            "eventId=%u version=%u opcode=%u flags=%u dataLength=%u events=%llu\n",
            (unsigned long)id->Data1, (unsigned)id->Data2, (unsigned)id->Data3,
            (unsigned)id->Data4[0], (unsigned)id->Data4[1], (unsigned)id->Data4[2], (unsigned)id->Data4[3],
            (unsigned)id->Data4[4], (unsigned)id->Data4[5], (unsigned)id->Data4[6], (unsigned)id->Data4[7],
            (unsigned)entry->eventId, (unsigned)entry->version, (unsigned)entry->opcode,
            (unsigned)entry->flags, (unsigned)entry->dataLength, (unsigned long long)entry->events);
    }
}
static DWORD WINAPI consume(LPVOID value) {
    struct consumerState *state = (struct consumerState *)value;
    return ProcessTrace(&state->handle, 1, NULL, NULL);
}
static int loopbackWorkload(void) {
    WSADATA startup;
    SOCKET receiver = INVALID_SOCKET, sender = INVALID_SOCKET;
    struct sockaddr_in address, expected, source;
    int length, sourceLength, received, status;
    DWORD timeout = 1000;
    char bytes[2] = {0, 0};
    int passed = 0;
    status = WSAStartup(MAKEWORD(2, 2), &startup);
    if (status != 0) { printf("winsockStartup=%d\n", status); return 0; }
    receiver = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (receiver == INVALID_SOCKET) goto nativeFailure;
    sender = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sender == INVALID_SOCKET) goto nativeFailure;
    ZeroMemory(&address, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(receiver, (const struct sockaddr *)&address, (int)sizeof(address)) == SOCKET_ERROR ||
        bind(sender, (const struct sockaddr *)&address, (int)sizeof(address)) == SOCKET_ERROR) goto nativeFailure;
    length = (int)sizeof(address);
    if (getsockname(receiver, (struct sockaddr *)&address, &length) == SOCKET_ERROR) goto nativeFailure;
    length = (int)sizeof(expected);
    if (getsockname(sender, (struct sockaddr *)&expected, &length) == SOCKET_ERROR) goto nativeFailure;
    consumer.expectedSourceAddress = expected.sin_addr.s_addr;
    consumer.expectedDestinationAddress = address.sin_addr.s_addr;
    consumer.expectedSourcePort = expected.sin_port;
    consumer.expectedDestinationPort = address.sin_port;
    InterlockedExchange(&consumer.fixtureReady, 1); /* Publish once before traffic; callback acquires it. */
    if (setsockopt(receiver, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout, (int)sizeof(timeout)) == SOCKET_ERROR ||
        setsockopt(sender, SOL_SOCKET, SO_SNDTIMEO, (const char *)&timeout, (int)sizeof(timeout)) == SOCKET_ERROR ||
        connect(sender, (const struct sockaddr *)&address, (int)sizeof(address)) == SOCKET_ERROR ||
        send(sender, "M", 1, 0) == SOCKET_ERROR) goto nativeFailure;
    sourceLength = (int)sizeof(source);
    received = recvfrom(receiver, bytes, (int)sizeof(bytes), 0, (struct sockaddr *)&source, &sourceLength);
    if (received == SOCKET_ERROR) goto nativeFailure;
    if (received != 1 || bytes[0] != 'M' || sourceLength != (int)sizeof(source) ||
        source.sin_family != expected.sin_family || source.sin_port != expected.sin_port ||
        source.sin_addr.s_addr != expected.sin_addr.s_addr) {
        fputs("Unexpected loopback fixture datagram\n", stderr);
        goto finish;
    }
    passed = 1;
    goto finish;
nativeFailure:
    printf("loopbackNativeError=%d\n", WSAGetLastError());
finish:
    if (sender != INVALID_SOCKET && closesocket(sender) == SOCKET_ERROR) {
        printf("closeSenderError=%d\n", WSAGetLastError()); passed = 0;
    }
    if (receiver != INVALID_SOCKET && closesocket(receiver) == SOCKET_ERROR) {
        printf("closeReceiverError=%d\n", WSAGetLastError()); passed = 0;
    }
    if (WSACleanup() == SOCKET_ERROR) {
        printf("winsockCleanupError=%d\n", WSAGetLastError()); passed = 0;
    }
    printf("loopbackUdpFixture=%s\n", passed ? "passed" : "failed");
    return passed;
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
    checkSchemas();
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
    if (!loopbackWorkload()) goto cleanup;
    Sleep(1200); /* Allow one flush interval; callback count is checked after join. */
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
            printSchemas(&consumer); /* Only after worker join: callback owns this table. */
            printf("ownUdpSendRequests=%llu ownUdpReceiveRequests=%llu unsupportedUdpEvents=%llu "
                "pidDecodeErrors=%llu lastPidDecodeError=%lu\n",
                (unsigned long long)consumer.ownUdpSendRequests,
                (unsigned long long)consumer.ownUdpReceiveRequests,
                (unsigned long long)consumer.unsupportedUdpEvents,
                (unsigned long long)consumer.pidDecodeErrors, consumer.lastPidDecodeError);
            printf("matchedUdpSend=%llu matchedUdpReceive=%llu endpointDecodeErrors=%llu lastEndpointDecodeError=%lu\n",
                (unsigned long long)consumer.matchedUdpSend, (unsigned long long)consumer.matchedUdpReceive,
                (unsigned long long)consumer.endpointDecodeErrors, consumer.lastEndpointDecodeError);
            printf("nativeSizeBasis=windowsUdpIpV2Size sendNativeSize=%llu receiveNativeSize=%llu "
                "sizeDecodeErrors=%llu lastSizeDecodeError=%lu\n",
                (unsigned long long)consumer.sendNativeSize, (unsigned long long)consumer.receiveNativeSize,
                (unsigned long long)consumer.sizeDecodeErrors, consumer.lastSizeDecodeError);
            if (consumer.sizeDecodeErrors != 0) result = 1;
            if (consumer.matchedUdpSend == 0 || consumer.matchedUdpReceive == 0 || consumer.endpointDecodeErrors != 0) {
                fputs("Own loopback UDP tuple evidence incomplete\n", stderr);
                result = 1;
            }
            if (consumer.ownUdpSendRequests == 0 || consumer.ownUdpReceiveRequests == 0 ||
                consumer.pidDecodeErrors != 0) {
                fputs("Own-process UDP request PID evidence incomplete\n", stderr);
                result = 1;
            }
            if (consumer.records <= 0) {
                fputs("No callbacks observed; event delivery was not demonstrated\n", stderr);
                result = 1;
            }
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
