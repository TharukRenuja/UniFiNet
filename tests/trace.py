"""Mocked TDH checks against actual proof code; no Windows ABI or runtime proof."""
from pathlib import Path
import subprocess
import tempfile

nativeShim = r'''
#include <stdint.h>
#include <string.h>
#include <wchar.h>
#include <assert.h>
#include <limits.h>
typedef uint8_t UCHAR;
typedef uint16_t USHORT;
typedef uint32_t ULONG;
typedef int32_t LONG;
typedef uint64_t ULONGLONG;
typedef uintptr_t ULONG_PTR;
typedef uint64_t TRACEHANDLE;
typedef unsigned char *PBYTE;
typedef wchar_t WCHAR;
typedef struct { uint32_t Data1; uint16_t Data2, Data3; uint8_t Data4[8]; } GUID;
typedef struct { USHORT Id; UCHAR Version, Opcode; } descriptor;
typedef struct { GUID ProviderId; descriptor EventDescriptor; USHORT Flags; ULONG ProcessId; } header;
typedef struct { header EventHeader; USHORT UserDataLength; void *UserContext; } EVENT_RECORD;
typedef EVENT_RECORD *PEVENT_RECORD;
typedef struct { ULONGLONG PropertyName; ULONG ArrayIndex, Reserved; } PROPERTY_DATA_DESCRIPTOR;
#define ZeroMemory(pointer,count) memset(pointer,0,count)
#define IsEqualGUID(first,second) (memcmp(first,second,sizeof(GUID))==0)
#ifdef ULONG_MAX
#undef ULONG_MAX
#endif
#define ULONG_MAX UINT32_MAX
#define ERROR_SUCCESS 0
#define ERROR_INVALID_DATA 13
#define ERROR_ARITHMETIC_OVERFLOW 534
static ULONG propertySize=4, requestPid=42, sizeError=0, readError=0, queries=0, reads=0;
static ULONG sourceAddress=0x0100007f, destinationAddress=0x0100007f, endpointReadError=0;
static USHORT sourcePort=0x1234, destinationPort=0x5678;
static int endpointSizeWrong=0;
static ULONG nativeSize=29, nativeSizeBytes=4, nativeSizeReadError=0;
static ULONG GetCurrentProcessId(void) { return 42; }
static LONG InterlockedCompareExchange(volatile LONG *value,LONG replacement,LONG expected) {
    LONG previous=*value; if(previous==expected) *value=replacement; return previous;
}
static ULONG mockPropertySize(PROPERTY_DATA_DESCRIPTOR *property) {
    const wchar_t *name=(const wchar_t *)(uintptr_t)property->PropertyName;
    if(wcscmp(name,L"PID")==0) return propertySize;
    if(wcscmp(name,L"size")==0) return nativeSizeBytes;
    if(endpointSizeWrong) return 1;
    if(wcscmp(name,L"saddr")==0 || wcscmp(name,L"daddr")==0) return 4;
    assert(wcscmp(name,L"sport")==0 || wcscmp(name,L"dport")==0);
    return 2;
}
static ULONG TdhGetPropertySize(PEVENT_RECORD event,ULONG contexts,void *context,ULONG count,PROPERTY_DATA_DESCRIPTOR *property,ULONG *size) {
    (void)event; assert(contexts==0 && context==0 && count==1);
    assert(property->ArrayIndex==UINT32_MAX && property->Reserved==0);
    ++queries; *size=mockPropertySize(property); return sizeError;
}
static ULONG TdhGetProperty(PEVENT_RECORD event,ULONG contexts,void *context,ULONG count,PROPERTY_DATA_DESCRIPTOR *property,ULONG size,PBYTE bytes) {
    const wchar_t *name=(const wchar_t *)(uintptr_t)property->PropertyName;
    const void *value=0;
    ULONG error=readError;
    (void)event;assert(contexts==0 && context==0 && count==1 && size==mockPropertySize(property));
    ++reads;
    if(wcscmp(name,L"PID")==0) value=&requestPid;
    else if(wcscmp(name,L"size")==0) { value=&nativeSize; if(!error) error=nativeSizeReadError; }
    else {
        if(!error) error=endpointReadError;
        if(wcscmp(name,L"saddr")==0) value=&sourceAddress;
        else if(wcscmp(name,L"daddr")==0) value=&destinationAddress;
        else if(wcscmp(name,L"sport")==0) value=&sourcePort;
        else { assert(wcscmp(name,L"dport")==0); value=&destinationPort; }
    }
    if(!error) memcpy(bytes,value,size);
    return error;
}
'''

checks = r'''
int main(void) {
    struct consumerState state={0}; EVENT_RECORD event={0};
    ULONG before;
    event.EventHeader.ProviderId=udpProvider;
    event.EventHeader.EventDescriptor.Version=2;event.EventHeader.EventDescriptor.Opcode=10;
    event.EventHeader.ProcessId=999;
    countRequestPid(&event,&state);assert(state.ownUdpSendRequests==1);
    event.EventHeader.EventDescriptor.Opcode=11;
    countRequestPid(&event,&state);assert(state.ownUdpReceiveRequests==1);
    requestPid=77;event.EventHeader.ProcessId=42;
    countRequestPid(&event,&state);assert(state.ownUdpReceiveRequests==1);
    propertySize=8;before=reads;
    countRequestPid(&event,&state);assert(reads==before && state.pidDecodeErrors==1 && state.lastPidDecodeError==13);
    propertySize=4;sizeError=1168;
    countRequestPid(&event,&state);assert(reads==before && state.pidDecodeErrors==2 && state.lastPidDecodeError==1168);
    sizeError=0;readError=5;
    countRequestPid(&event,&state);assert(state.pidDecodeErrors==3 && state.lastPidDecodeError==5);
    before=queries;event.EventHeader.EventDescriptor.Version=1;
    countRequestPid(&event,&state);assert(queries==before && state.unsupportedUdpEvents==1);
    event.EventHeader.EventDescriptor.Version=2;event.EventHeader.EventDescriptor.Opcode=26;
    countRequestPid(&event,&state);assert(queries==before && state.unsupportedUdpEvents==2);
    event.EventHeader.ProviderId.Data1=0;
    countRequestPid(&event,&state);assert(queries==before && state.unsupportedUdpEvents==2);
    ZeroMemory(&state,sizeof(state));
    requestPid=42;propertySize=4;sizeError=0;readError=0;
    event.EventHeader.ProviderId=udpProvider;event.EventHeader.EventDescriptor.Version=2;
    event.EventHeader.EventDescriptor.Opcode=10;
    before=queries;countRequestPid(&event,&state);
    assert(queries==before+1 && state.matchedUdpSend==0);
    state.expectedSourceAddress=sourceAddress;state.expectedDestinationAddress=destinationAddress;
    state.expectedSourcePort=sourcePort;state.expectedDestinationPort=destinationPort;
    state.fixtureReady=1;
    countRequestPid(&event,&state);assert(state.matchedUdpSend==1 && state.sendNativeSize==29);
    event.EventHeader.EventDescriptor.Opcode=11;
    countRequestPid(&event,&state);assert(state.matchedUdpReceive==1 && state.receiveNativeSize==29);
    ++sourceAddress;
    countRequestPid(&event,&state);assert(state.matchedUdpReceive==1);
    --sourceAddress;++destinationPort;
    countRequestPid(&event,&state);assert(state.matchedUdpReceive==1);
    --destinationPort;requestPid=77;before=queries;
    countRequestPid(&event,&state);assert(queries==before+1 && state.matchedUdpReceive==1);
    requestPid=42;endpointReadError=5;
    countRequestPid(&event,&state);assert(state.endpointDecodeErrors==1 && state.lastEndpointDecodeError==5);
    endpointReadError=0;endpointSizeWrong=1;before=reads;
    countRequestPid(&event,&state);assert(reads==before+1 && state.endpointDecodeErrors==2 && state.lastEndpointDecodeError==13);
    endpointSizeWrong=0;nativeSizeReadError=1168;
    countRequestPid(&event,&state);assert(state.sizeDecodeErrors==1 && state.lastSizeDecodeError==1168 && state.receiveNativeSize==29);
    nativeSizeReadError=0;nativeSizeBytes=8;
    countRequestPid(&event,&state);assert(state.sizeDecodeErrors==2 && state.lastSizeDecodeError==13 && state.receiveNativeSize==29);
    nativeSizeBytes=4;nativeSize=0;
    countRequestPid(&event,&state);assert(state.sizeDecodeErrors==2 && state.receiveNativeSize==29);
    state.receiveNativeSize=ULLONG_MAX-1;nativeSize=2;
    countRequestPid(&event,&state);assert(state.sizeDecodeErrors==3 && state.lastSizeDecodeError==ERROR_ARITHMETIC_OVERFLOW && state.receiveNativeSize==ULLONG_MAX-1);
    return 0;
}
'''


def main():
    source = (Path(__file__).parent / "native" / "trace.c").read_text()
    # Extract the real helper; changing its boundaries must fail instead of testing a copy.
    logic = source[source.index("struct schemaEntry {"):source.index("static void WINAPI onEvent")]
    logic = logic.replace("static struct consumerState consumer;", "")
    helper = (Path(__file__).parent.parent / "native" / "windows" / "property.h").read_text()
    helper = helper[helper.index("static ULONG readProperty("):]
    logic = helper + logic
    with tempfile.TemporaryDirectory(prefix="unifinet-pid-check-") as folder:
        testPath = Path(folder)
        sourcePath = testPath / "check.c"
        executablePath = testPath / "check"
        sourcePath.write_text(nativeShim + logic + checks)
        subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", str(sourcePath), "-o", str(executablePath)], check=True, timeout=30)
        subprocess.run([str(executablePath)], check=True, timeout=10)
    print("PID/tuple/native-size checks passed with mocked TDH; not native Windows proof")


if __name__ == "__main__":
    main()
