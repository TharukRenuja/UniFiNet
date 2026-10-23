#include <stddef.h>
#if defined(__linux__)
#include <linux/tcp.h>
_Static_assert(TCP_INFO == 11, "TCP_INFO option");
_Static_assert(offsetof(struct tcp_info, tcpi_state) == 0, "state");
_Static_assert(offsetof(struct tcp_info, tcpi_rtt) == 68, "rtt");
_Static_assert(offsetof(struct tcp_info, tcpi_bytes_received) == 128, "received");
_Static_assert(offsetof(struct tcp_info, tcpi_bytes_sent) == 200, "sent");
_Static_assert(offsetof(struct tcp_info, tcpi_bytes_retrans) == 208, "retransmitted");
#elif defined(__APPLE__)
#include <netinet/tcp.h>
_Static_assert(TCP_CONNECTION_INFO == 0x106, "TCP_CONNECTION_INFO option");
_Static_assert(sizeof(struct tcp_connection_info) == 112, "public native size");
_Static_assert(offsetof(struct tcp_connection_info, tcpi_state) == 0, "state");
_Static_assert(offsetof(struct tcp_connection_info, tcpi_srtt) == 44, "rtt");
_Static_assert(offsetof(struct tcp_connection_info, tcpi_txbytes) == 64, "sent");
_Static_assert(offsetof(struct tcp_connection_info, tcpi_txretransmitbytes) == 72, "retransmitted");
_Static_assert(offsetof(struct tcp_connection_info, tcpi_rxbytes) == 88, "received");
#elif defined(_WIN32)
#include <winsock2.h>
#include <mstcpip.h>
_Static_assert(sizeof(TCP_INFO_v0) == 88, "v0 native size");
_Static_assert(offsetof(TCP_INFO_v0, State) == 0, "state");
_Static_assert(offsetof(TCP_INFO_v0, RttUs) == 20, "rtt");
_Static_assert(offsetof(TCP_INFO_v0, BytesOut) == 48, "sent");
_Static_assert(offsetof(TCP_INFO_v0, BytesIn) == 56, "received");
_Static_assert(offsetof(TCP_INFO_v0, BytesRetrans) == 68, "retransmitted");
#else
#error Unsupported native fixture target
#endif
int main(void) { return 0; }
