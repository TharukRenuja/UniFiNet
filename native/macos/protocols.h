#import <Foundation/Foundation.h>
#include <stdint.h>
@protocol unifinetReportRequests1
- (void)requestReports:(uint64_t)requestId limit:(uint32_t)limit;
@end
@protocol unifinetReportResponses1
- (void)deliverReports:(uint64_t)requestId status:(uint32_t)status data:(NSData * _Nullable)data;
@end
Protocol * _Nonnull unifinetReportRequestsProtocol(void);
Protocol * _Nonnull unifinetReportResponsesProtocol(void);
