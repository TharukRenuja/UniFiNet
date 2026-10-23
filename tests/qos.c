#include <winsock2.h>
#include <windows.h>
#include <qos2.h>
#include <stddef.h>
_Static_assert(sizeof(QOS_FLOWRATE_OUTGOING)==16,"flow rate ABI");
_Static_assert(offsetof(QOS_FLOWRATE_OUTGOING,ShapingBehavior)==8,"shaping field");
_Static_assert(offsetof(QOS_FLOWRATE_OUTGOING,Reason)==12,"reason field");
_Static_assert(QOSShapeOnly==0 && QOSFlowRateNotApplicable==0 && QOS_NON_ADAPTIVE_FLOW==2,"flow constants");
int main(void) {return 0;}
