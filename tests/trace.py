"""Mocked TDH checks against actual proof code; no Windows ABI or runtime proof."""
from pathlib import Path
import subprocess
import tempfile

nativeShim = r'''
#include <stdint.h>
#include <string.h>
#include <wchar.h>
#include <assert.h>
typedef uint8_t UCHAR;
typedef uint16_t USHORT;
typedef uint32_t ULONG;
typedef int32_t LONG;
typedef uint64_t ULONGLONG;
typedef uintptr_t ULONG_PTR;
typedef uint64_t TRACEHANDLE;
typedef unsigned char *PBYTE;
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
static ULONG propertySize=4, requestPid=42, sizeError=0, readError=0, queries=0, reads=0;
static ULONG GetCurrentProcessId(void) { return 42; }
static ULONG TdhGetPropertySize(PEVENT_RECORD event,ULONG contexts,void *context,ULONG count,PROPERTY_DATA_DESCRIPTOR *property,ULONG *size) {
    (void)event; assert(contexts==0 && context==0 && count==1);
    assert(property->ArrayIndex==UINT32_MAX && property->Reserved==0);
    assert(wcscmp((const wchar_t *)(uintptr_t)property->PropertyName,L"PID")==0);
    ++queries; *size=propertySize; return sizeError;
}
static ULONG TdhGetProperty(PEVENT_RECORD event,ULONG contexts,void *context,ULONG count,PROPERTY_DATA_DESCRIPTOR *property,ULONG size,PBYTE bytes) {
    (void)event;(void)property;assert(contexts==0 && context==0 && count==1 && size==4);
    ++reads; if(!readError) memcpy(bytes,&requestPid,4); return readError;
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
    return 0;
}
'''


def main():
    source = (Path(__file__).parent / "native" / "trace.c").read_text()
    # Extract the real helper; changing its boundaries must fail instead of testing a copy.
    logic = source[source.index("struct schemaEntry {"):source.index("static void WINAPI onEvent")]
    logic = logic.replace("static struct consumerState consumer;", "")
    with tempfile.TemporaryDirectory(prefix="unifinet-pid-check-") as folder:
        testPath = Path(folder)
        sourcePath = testPath / "check.c"
        executablePath = testPath / "check"
        sourcePath.write_text(nativeShim + logic + checks)
        subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", str(sourcePath), "-o", str(executablePath)], check=True, timeout=30)
        subprocess.run([str(executablePath)], check=True, timeout=10)
    print("Request-PID selection/error checks passed with mocked TDH; not native Windows proof")


if __name__ == "__main__":
    main()
