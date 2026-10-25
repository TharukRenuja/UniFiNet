// SDK reference contract only. No listener, connection or endpoint is activated.
#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
@protocol unifinetReportRequests1
- (void)requestReports:(uint64_t)requestId limit:(uint32_t)limit;
@end
@protocol unifinetReportResponses1
- (void)deliverReports:(uint64_t)requestId status:(uint32_t)status data:(NSData * _Nullable)data;
@end
int main(void) {
    @autoreleasepool {
        NSXPCInterface *requests = [NSXPCInterface interfaceWithProtocol:@protocol(unifinetReportRequests1)];
        NSXPCInterface *responses = [NSXPCInterface interfaceWithProtocol:@protocol(unifinetReportResponses1)];
        SEL selector = @selector(deliverReports:status:data:);
        [responses setClasses:[NSSet setWithObject:[NSData class]] forSelector:selector argumentIndex:2 ofReply:NO];
        NSSet<Class> *allowed = [responses classesForSelector:selector argumentIndex:2 ofReply:NO];
        assert([allowed count] == 1 && [allowed containsObject:[NSData class]]);
        assert([requests protocol] == @protocol(unifinetReportRequests1));
        assert(protocol_getMethodDescription(@protocol(unifinetReportRequests1), @selector(requestReports:limit:), YES, YES).name != NULL);
        assert(protocol_getMethodDescription(@protocol(unifinetReportResponses1), selector, YES, YES).name != NULL);
        puts("Native reference interface metadata checked; no endpoint activated.");
    }
    return 0;
}
