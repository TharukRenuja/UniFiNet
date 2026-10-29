#import "protocols.h"
// Referencing each protocol keeps Clang's extended XPC method metadata in the linked object.
Protocol *unifinetReportRequestsProtocol(void) { return @protocol(unifinetReportRequests1); }
Protocol *unifinetReportResponsesProtocol(void) { return @protocol(unifinetReportResponses1); }
